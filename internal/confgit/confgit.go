// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package confgit keeps the tenant's configuration in a local git
// repository, config.git under the data directory, so every change has
// a history, a diff and later a restore (docs/decisions/CONFIG-GIT.md,
// #29). The JSON stores stay the source of truth: after a change the
// engine or the CLI exports a normalized snapshot of inputs,
// sourcetypes, dashboards, users, roles and the SSO settings, minus
// secrets and activity fields, and commits it with the actor as the
// author and the audit line's request id in the message. Git is shelled
// out to with a fixed environment and arguments only; a failure to
// commit is logged and reported on the Health page, never blocks the
// change, and the next commit picks the change up.
package confgit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
	"github.com/Wimanaconda/logline/internal/state"
)

const (
	// DirName is the bare repository under the data directory.
	DirName = "config.git"
	// StatusFile is the outcome of the last commit, under the data
	// directory, for doctor and the Health page.
	StatusFile = "config-git-status.json"
	// Branch is the one branch the history is on.
	Branch = "main"
	// lockName is the file taken while a commit is written, so the CLI
	// and the engine cannot interleave.
	lockName = "commit.lock"
	// lockStale is how old a lock file is before it is taken over: a
	// commit never runs that long, so an older lock was left by a crash.
	lockStale = 2 * time.Minute
	// lockWait is how long a writer waits for another's commit.
	lockWait = 10 * time.Second
)

// ErrUnavailable means git is not installed, so nothing is committed;
// the stores still work.
var ErrUnavailable = errors.New("git is not installed")

// Options opens a repository.
type Options struct {
	// DataDir holds the repository, its status file and, on the files
	// backend, the stores.
	DataDir string
	// State holds the stores the history exports and restores; nil is
	// the files backend in DataDir.
	State  state.Store
	Logger *slog.Logger
	// Git is the git binary; "" looks for "git" on the path.
	Git string
	// Hostname goes into the first commit; "" asks the OS.
	Hostname string
	// Leader says whether this engine leads its cluster: every engine
	// commits the shared configuration into its own history, the leader
	// alone pushes to the mirror (docs/CLUSTER.md). nil is a single host.
	Leader func() bool
	now    func() time.Time
}

// Repo is the configuration repository.
type Repo struct {
	st               state.Store
	dir, gitDir, git string
	hostname         string
	logger           *slog.Logger
	now              func() time.Time
	leader           func() bool
	unavailable      error

	mu       sync.Mutex // one commit at a time in this process
	pending  []Change   // changes not yet committed (D29-8)
	headTree map[string]string
	lastErr  string
	wake     chan struct{}
	status   Status

	// The mirror (remote.go): its state, the status file as last seen
	// (another process, the CLI, may set or remove the mirror), whether
	// the head is not on it yet, and the backoff after a failed push.
	remote      RemoteStatus
	remoteStamp string
	pushDue     bool
	nextPush    time.Time
	backoff     time.Duration
}

// Open opens the repository, creating it with a first commit of the
// configuration as it is when there is none. Without git on the machine
// the repository is unavailable: Err says so, the status file records
// it, and every commit fails with ErrUnavailable.
func Open(ctx context.Context, opt Options) (*Repo, error) {
	r := &Repo{st: opt.State, dir: opt.DataDir, gitDir: filepath.Join(opt.DataDir, DirName), hostname: opt.Hostname, logger: opt.Logger, now: opt.now, leader: opt.Leader, wake: make(chan struct{}, 1)}
	if r.st == nil {
		st, err := state.OpenFiles(opt.DataDir)
		if err != nil {
			return nil, err
		}
		r.st = st
	}
	if r.logger == nil {
		r.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.hostname == "" {
		r.hostname, _ = os.Hostname() // best effort: "" reads as an unnamed host
	}
	git := opt.Git
	if git == "" {
		git = "git"
	}
	path, err := exec.LookPath(git)
	if err != nil {
		r.unavailable = ErrUnavailable
		r.status = Status{At: r.now(), Error: ErrUnavailable.Error() + "; the configuration is not versioned"}
		r.writeStatus()
		return r, nil
	}
	r.git = path
	if _, err := os.Stat(filepath.Join(r.gitDir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if err := r.init(ctx); err != nil {
			return nil, err
		}
		if err := r.CommitNow(ctx, Change{Event: "config.import", Target: r.hostname, Via: "import"}); err != nil {
			return nil, fmt.Errorf("first commit: %w", err)
		}
	} else if err != nil {
		return nil, err
	} else {
		r.refreshStatus(ctx)
	}
	if err := r.writeGlobalConfig(); err != nil {
		r.logger.Warn("cannot write the configuration repository's git config", "err", err.Error())
	}
	r.mu.Lock()
	r.loadRemote(ctx)
	r.mu.Unlock()
	return r, nil
}

// writeGlobalConfig writes the "global" git configuration every git
// command of this package reads, at $XDG_CONFIG_HOME/git/config under
// the repository (env puts it there, so no other git reads it). The
// same settings go on the command line; this file is for the git
// processes a local-path mirror starts on the other side, which do not
// inherit command-line configuration: the ownership check must accept
// a mirror the administrator named (the CLI runs as root and the
// engine as its own user), and the mirror's hooks never run.
func (r *Repo) writeGlobalConfig() error {
	want := "# Written by logline for the git commands it runs; the repository is " + filepath.ToSlash(r.gitDir) + ".\n" +
		"[safe]\n\tdirectory = *\n" +
		"[core]\n\thooksPath = " + filepath.ToSlash(filepath.Join(r.gitDir, "no-hooks")) + "\n" +
		"[gc]\n\tautoDetach = false\n"
	path := filepath.Join(r.gitDir, "git", "config")
	if have, err := os.ReadFile(path); err == nil && string(have) == want { // #nosec G304 -- the history's own git config
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(path, []byte(want), 0o644); err != nil {
		return err
	}
	r.fixOwner()
	return nil
}

// Err is why the repository is unavailable, or nil.
func (r *Repo) Err() error { return r.unavailable }

// Dir is the repository's path, for stock git and the docs.
func (r *Repo) Dir() string { return r.gitDir }

// init creates the bare repository with no hooks and no templates.
func (r *Repo) init(ctx context.Context) error {
	if err := os.MkdirAll(r.gitDir, 0o700); err != nil {
		return err
	}
	if _, err := r.runRaw(ctx, nil, "init", "--bare", "--quiet", "--template=", "--initial-branch="+Branch, r.gitDir); err != nil {
		return err
	}
	r.fixOwner()
	r.logger.Info("configuration repository created", "dir", r.gitDir)
	return nil
}

// env is git's environment: no system or user configuration, HOME in
// the data directory, no prompts, and the author and committer of the
// commit being written.
func (r *Repo) env(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if strings.HasPrefix(k, "GIT_") || k == "HOME" || k == "XDG_CONFIG_HOME" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_CONFIG_NOSYSTEM=1", "HOME="+r.dir, "XDG_CONFIG_HOME="+r.gitDir, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C", "TZ=UTC")
	return append(env, extra...)
}

// run runs git against the repository.
func (r *Repo) run(ctx context.Context, stdin io.Reader, env []string, args ...string) (string, error) {
	full := []string{"--git-dir=" + r.gitDir, "-c", "safe.directory=" + filepath.ToSlash(r.gitDir), "-c", "core.hooksPath=" + filepath.ToSlash(filepath.Join(r.gitDir, "no-hooks")), "-c", "gc.autoDetach=false"}
	return r.exec(ctx, stdin, env, append(full, args...)...)
}

// runRaw runs git without the repository flags, for init.
func (r *Repo) runRaw(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	return r.exec(ctx, stdin, nil, args...)
}

func (r *Repo) exec(ctx context.Context, stdin io.Reader, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.git, args...) // #nosec G204 -- git, the installed binary, with arguments the history builds, without a shell
	cmd.Env = r.env(env...)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		sub := ""
		for i := 0; i < len(args); i++ {
			if args[i] == "-c" {
				i++ // its value
				continue
			}
			if !strings.HasPrefix(args[i], "-") {
				sub = args[i]
				break
			}
		}
		return out.String(), &gitError{sub: sub, stderr: strings.TrimSpace(errb.String()), err: err}
	}
	return out.String(), nil
}

// gitError is a failed git command: the subcommand, the line of stderr
// that says why, and the whole of stderr for callers that look further.
type gitError struct {
	sub, stderr string
	err         error
}

// Error is the line of stderr that says why: the transport's reason
// when there is one (ssh and the server speak before git's own
// "fatal: Could not read from remote repository"), else git's first
// fatal or error line, else the first line.
func (e *gitError) Error() string {
	var lines []string
	for _, line := range strings.Split(e.stderr, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return fmt.Sprintf("git %s: %v", e.sub, e.err)
	}
	for _, phrase := range []string{"Permission denied", "Host key verification failed", "dubious ownership", "non-fast-forward", "Repository not found", "does not appear to be a git repository", "Could not resolve", "Connection refused", "Connection timed out", "No route to host", "Network is unreachable"} {
		for _, line := range lines {
			if strings.Contains(line, phrase) {
				return "git " + e.sub + ": " + line
			}
		}
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "fatal:") || strings.HasPrefix(line, "error:") {
			return "git " + e.sub + ": " + line
		}
	}
	return "git " + e.sub + ": " + lines[0]
}

func (e *gitError) Unwrap() error { return e.err }

// lock takes the commit lock; the returned function releases it. A
// lock older than lockStale was left behind and is taken over.
func (r *Repo) lock() (func(), error) {
	path := filepath.Join(r.gitDir, lockName)
	deadline := r.now().Add(lockWait)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- the history's own lock file, O_EXCL
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid()) // best effort: the pid is informational
			f.Close()
			return func() { os.Remove(path) }, nil // best effort: a lock left behind is taken over after lockStale
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("lock: %w", err)
		}
		if st, err := os.Stat(path); err == nil && r.now().Sub(st.ModTime()) > lockStale {
			r.logger.Warn("taking over a stale commit lock", "path", path, "age", r.now().Sub(st.ModTime()).Round(time.Second))
			os.Remove(path) // best effort: the retry reports a lock still there
			continue
		}
		if r.now().After(deadline) {
			return nil, errors.New("another commit is in progress (" + path + ")")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// fixOwner gives everything git wrote to the data directory's owner,
// so a commit from `sudo logline ...` leaves a repository the engine,
// running unprivileged, can still write.
func (r *Repo) fixOwner() { r.fixOwnerOf(r.gitDir) }

// fixOwnerOf is fixOwner for another tree the engine must write: a
// local-path mirror the CLI, as root, has just pushed to.
func (r *Repo) fixOwnerOf(root string) {
	if os.Geteuid() != 0 {
		return
	}
	filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error { // best effort: a failure here is reported by doctor's perms check
		if err == nil {
			fsutil.MatchDirOwner(path, r.dir) // best effort: same
		}
		return nil
	})
}
