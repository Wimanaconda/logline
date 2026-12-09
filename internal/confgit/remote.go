// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/fsutil"
)

// The remote is a push-only mirror (D29-10): an SSH URL reached with a
// deploy key the engine generates and a host key the administrator
// confirms once, or a local path. The engine pushes after each commit
// in the background, retrying with a backoff, and never force-pushes;
// when the remote has commits this repository does not, pushing stops
// and the Health page says so. Pulling configuration from the remote
// is not part of this: it would make the remote a second source of
// truth.

const (
	remoteName     = "origin"
	deployKeyFile  = "deploy_key"
	knownHostsFile = "known_hosts"
	// RemoteStatusFile is the mirror's state, in the repository.
	RemoteStatusFile = "remote-status.json"
	pushBackoffMin   = time.Minute
	pushBackoffMax   = time.Hour
)

// RemoteStatus is remote-status.json: the mirror and the last push.
type RemoteStatus struct {
	URL string `json:"url,omitempty"`
	// PublicKey is the deploy key's public half, to add to the git
	// server with write access.
	PublicKey string `json:"public_key,omitempty"`
	// HostKey is the fingerprint of the server's pinned host key.
	HostKey     string    `json:"host_key,omitempty"`
	LastPush    time.Time `json:"last_push,omitzero"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	// Pushed is the commit the remote has.
	Pushed string `json:"pushed,omitempty"`
	Error  string `json:"error,omitempty"`
	// Diverged means the remote has commits this repository does not,
	// so pushing has stopped rather than force.
	Diverged bool `json:"diverged,omitempty"`
}

// HostKey is one key a git server presented.
type HostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// HostKeyError says the server's host key is not pinned yet and must be
// confirmed with one of the fingerprints it presented.
type HostKeyError struct {
	Host string
	Keys []HostKey
}

func (e *HostKeyError) Error() string {
	fps := make([]string, 0, len(e.Keys))
	for _, k := range e.Keys {
		fps = append(fps, k.Type+" "+k.Fingerprint)
	}
	return fmt.Sprintf("the host key of %s is not known yet; it presents %s. Check the fingerprint against what the git server publishes, then confirm it with --accept-host-key <fingerprint>", e.Host, strings.Join(fps, ", "))
}

// remoteURL is a parsed remote: an SSH URL or a local path.
type remoteURL struct {
	raw  string
	ssh  bool
	host string
	port int
}

// hostPattern is the host as a known_hosts line names it.
func (u remoteURL) hostPattern() string {
	if u.port != 22 {
		return "[" + u.host + "]:" + strconv.Itoa(u.port)
	}
	return u.host
}

// parseRemoteURL accepts git@host:org/repo.git, ssh://git@host[:port]/org/repo.git
// and an absolute local path (or file:///path).
func parseRemoteURL(raw string) (remoteURL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return remoteURL{}, errors.New("the remote URL is empty")
	}
	if strings.HasPrefix(raw, "file://") {
		raw = strings.TrimPrefix(raw, "file://")
	}
	switch {
	case strings.HasPrefix(raw, "ssh://"):
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.Path == "" || u.Path == "/" {
			return remoteURL{}, errors.New("an SSH URL is ssh://git@host[:port]/org/repo.git")
		}
		port := 22
		if p := u.Port(); p != "" {
			if port, err = strconv.Atoi(p); err != nil || port <= 0 || port > 65535 {
				return remoteURL{}, errors.New("the SSH URL's port is not a port")
			}
		}
		if strings.HasPrefix(u.Hostname(), "-") {
			return remoteURL{}, errors.New("the SSH URL's host cannot start with -")
		}
		return remoteURL{raw: raw, ssh: true, host: u.Hostname(), port: port}, nil
	case strings.Contains(raw, "://"):
		return remoteURL{}, errors.New("the remote must be an SSH URL (git@host:org/repo.git or ssh://...) or an absolute local path; the mirror is pushed with a deploy key")
	case strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) || (runtime.GOOS == "windows" && len(raw) > 2 && raw[1] == ':'):
		return remoteURL{raw: raw}, nil
	}
	if i := strings.Index(raw, ":"); i > 0 && !strings.Contains(raw[:i], "/") {
		host := raw[:i]
		if at := strings.Index(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		if host == "" || raw[i+1:] == "" {
			return remoteURL{}, errors.New("an SSH remote is git@host:org/repo.git")
		}
		if strings.HasPrefix(host, "-") || strings.HasPrefix(raw, "-") {
			// git refuses such a host itself; ssh-keyscan would read it
			// as an option.
			return remoteURL{}, errors.New("an SSH remote's host cannot start with -")
		}
		return remoteURL{raw: raw, ssh: true, host: host, port: 22}, nil
	}
	return remoteURL{}, errors.New("the remote must be an SSH URL (git@host:org/repo.git or ssh://...) or an absolute local path")
}

func (r *Repo) deployKeyPath() string    { return filepath.Join(r.gitDir, deployKeyFile) }
func (r *Repo) knownHostsPath() string   { return filepath.Join(r.gitDir, knownHostsFile) }
func (r *Repo) remoteStatusPath() string { return filepath.Join(r.gitDir, RemoteStatusFile) }

// ReadRemoteStatus reads the mirror's state under a data directory; no
// file means no remote.
func ReadRemoteStatus(dataDir string) (RemoteStatus, error) {
	var st RemoteStatus
	err := fsutil.ReadJSONInside(dataDir, filepath.Join(DirName, RemoteStatusFile), &st, 4<<20) // doctor reads it as root (F-417-8)
	if errors.Is(err, os.ErrNotExist) {
		return RemoteStatus{}, nil
	}
	return st, err
}

// loadRemote reads the mirror's state, at open and whenever the status
// file changed under another process; git's configuration is the
// authority on the URL. Caller holds r.mu.
func (r *Repo) loadRemote(ctx context.Context) {
	r.remoteStamp = r.remoteFileStamp()
	st, err := ReadRemoteStatus(r.dir)
	if err != nil {
		r.logger.Warn("cannot read the configuration mirror's status", "path", r.remoteStatusPath(), "err", err.Error())
	}
	if out, err := r.run(ctx, nil, nil, "remote", "get-url", remoteName); err == nil {
		st.URL = strings.TrimSpace(out)
	} else {
		st.URL = ""
	}
	if pub, err := r.publicKey(); err == nil {
		st.PublicKey = pub
	}
	r.remote = st
	if st.URL != "" && st.Pushed != r.status.Head {
		r.pushDue = true
	}
}

func (r *Repo) writeRemoteStatus() {
	if err := fsutil.WriteJSON(r.remoteStatusPath(), r.remote, 0o640); err != nil {
		r.logger.Warn("cannot write the configuration mirror's status", "path", r.remoteStatusPath(), "err", err.Error())
	}
	r.remoteStamp = r.remoteFileStamp()
}

// remoteFileStamp identifies the status file's current contents
// cheaply: its size and modification time, or "" when it is absent.
func (r *Repo) remoteFileStamp() string {
	fi, err := os.Stat(r.remoteStatusPath())
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
}

// syncRemote reloads the mirror's state when another process (the CLI
// beside the engine) set, removed or pushed it. Caller holds r.mu.
func (r *Repo) syncRemote(ctx context.Context) {
	if r.unavailable != nil || r.remoteFileStamp() == r.remoteStamp {
		return
	}
	r.loadRemote(ctx)
}

// Remote is the mirror's state.
func (r *Repo) Remote() RemoteStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.syncRemote(ctx)
	return r.remote
}

// SetRemote points the mirror at url, generating the deploy key the
// first time, pinning an SSH server's host key when acceptHostKey
// names one of the fingerprints it presents (a *HostKeyError lists
// them otherwise), and pushes once. A push that fails is in the
// returned status, not the error: the key may not be on the server yet.
func (r *Repo) SetRemote(ctx context.Context, rawURL, acceptHostKey string) (RemoteStatus, error) {
	if r.unavailable != nil {
		return RemoteStatus{}, r.unavailable
	}
	u, err := parseRemoteURL(rawURL)
	if err != nil {
		return RemoteStatus{}, err
	}
	pub, err := r.ensureDeployKey()
	if err != nil {
		return RemoteStatus{}, err
	}
	hostKey := ""
	if u.ssh {
		if hostKey, err = r.pinHostKey(ctx, u, acceptHostKey); err != nil {
			return RemoteStatus{PublicKey: pub}, err
		}
	}
	if _, err := r.run(ctx, nil, nil, "remote", "get-url", remoteName); err == nil {
		_, err = r.run(ctx, nil, nil, "remote", "set-url", remoteName, u.raw)
	} else {
		_, err = r.run(ctx, nil, nil, "remote", "add", remoteName, u.raw)
	}
	if err != nil {
		return RemoteStatus{PublicKey: pub}, err
	}
	r.fixOwner()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remote = RemoteStatus{URL: u.raw, PublicKey: pub, HostKey: hostKey}
	r.pushDue, r.nextPush, r.backoff = true, time.Time{}, 0
	r.writeRemoteStatus()
	r.logger.Info("configuration mirror set", "url", u.raw)
	r.push(ctx) // best effort: the outcome is in the status
	return r.remote, nil
}

// RemoveRemote forgets the mirror and the pinned host key. The deploy
// key stays, so setting the remote again needs no new key on the
// server.
func (r *Repo) RemoveRemote(ctx context.Context) error {
	if r.unavailable != nil {
		return r.unavailable
	}
	if _, err := r.run(ctx, nil, nil, "remote", "get-url", remoteName); err == nil {
		if _, err := r.run(ctx, nil, nil, "remote", "remove", remoteName); err != nil {
			return err
		}
	}
	for _, p := range []string{r.knownHostsPath(), r.remoteStatusPath()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	pub := r.remote.PublicKey
	r.remote = RemoteStatus{PublicKey: pub}
	r.remoteStamp = ""
	r.pushDue = false
	r.logger.Info("configuration mirror removed")
	return nil
}

// Push pushes the history to the mirror now.
func (r *Repo) Push(ctx context.Context) error {
	if r.unavailable != nil {
		return r.unavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.push(ctx)
}

// push is Push with r.mu held: one push, the status updated.
func (r *Repo) push(ctx context.Context) error {
	if r.remote.URL == "" {
		return errors.New("no remote is set")
	}
	head, err := r.head(ctx)
	if err != nil {
		return err
	}
	r.remote.LastAttempt = r.now()
	if head == "" {
		r.remote.Error = ""
		r.writeRemoteStatus()
		return nil
	}
	// The outbound allow-list (docs/OUTBOUND.md): git dials the mirror
	// itself, so it is asked here first.
	if u, perr := parseRemoteURL(r.remote.URL); perr == nil && u.ssh {
		if err := egress.Check(egress.PurposeConfGit, u.host); err != nil {
			r.remote.Error = err.Error()
			r.writeRemoteStatus()
			return err
		}
	}
	_, err = r.run(ctx, nil, []string{"GIT_SSH_COMMAND=" + r.sshCommand()}, "push", "--quiet", remoteName, "refs/heads/"+Branch+":refs/heads/"+Branch)
	if err != nil {
		var ge *gitError
		stderr := err.Error()
		if errors.As(err, &ge) {
			stderr = ge.stderr
		}
		r.remote.Error = err.Error()
		r.remote.Diverged = strings.Contains(stderr, "non-fast-forward") || strings.Contains(stderr, "fetch first") || strings.Contains(stderr, "[rejected]")
		if r.remote.Diverged {
			r.remote.Error = "the remote has commits this host does not; pushing has stopped rather than overwrite them. Make the remote's branch a parent of this history (or empty it), then run `logline config remote set` again"
		}
		r.writeRemoteStatus()
		return errors.New(r.remote.Error)
	}
	r.remote.Error, r.remote.Diverged = "", false
	r.remote.LastPush, r.remote.Pushed = r.now(), head
	r.pushDue, r.backoff = false, 0
	r.writeRemoteStatus()
	if u, perr := parseRemoteURL(r.remote.URL); perr == nil && !u.ssh {
		// A local mirror is the engine's to write: the objects the CLI
		// (root) just pushed must not stop the engine's next push.
		r.fixOwnerOf(u.raw)
	}
	return nil
}

// pushIfDue is the worker's push: after a new commit, with a backoff
// after a failure, and not at all once the remote has diverged.
func (r *Repo) pushIfDue(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.syncRemote(ctx)
	if r.remote.URL == "" || !r.pushDue || r.remote.Diverged || r.now().Before(r.nextPush) {
		return
	}
	if r.leader != nil && !r.leader() {
		return // the leader pushes; this engine's commits wait for its turn
	}
	if err := r.push(ctx); err != nil {
		if r.remote.Diverged {
			r.logger.Error("configuration mirror: "+err.Error(), "url", r.remote.URL)
			return
		}
		if r.backoff == 0 {
			r.backoff = pushBackoffMin
			r.logger.Warn("configuration mirror: push failed; retrying with a backoff", "url", r.remote.URL, "err", err.Error())
		} else {
			r.backoff = min(r.backoff*2, pushBackoffMax)
		}
		r.nextPush = r.now().Add(r.backoff)
		return
	}
	r.logger.Info("configuration pushed", "url", r.remote.URL, "commit", r.remote.Pushed[:12])
}

// sshCommand is how git reaches the mirror: the deploy key alone, the
// pinned host key alone, no prompts.
func (r *Repo) sshCommand() string {
	return fmt.Sprintf("ssh -i '%s' -o UserKnownHostsFile='%s' -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15", filepath.ToSlash(r.deployKeyPath()), filepath.ToSlash(r.knownHostsPath()))
}

// ensureDeployKey returns the deploy key's public half, generating an
// ed25519 key the first time.
func (r *Repo) ensureDeployKey() (string, error) {
	if pub, err := r.publicKey(); err == nil {
		return pub, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "logline configuration history")
	if err != nil {
		return "", err
	}
	if err := fsutil.WriteAtomic(r.deployKeyPath(), pem.EncodeToMemory(block), 0o600); err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " logline@" + r.hostname + "\n"
	if err := fsutil.WriteAtomic(r.deployKeyPath()+".pub", []byte(line), 0o644); err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// publicKey reads the deploy key's public half.
func (r *Repo) publicKey() (string, error) {
	b, err := os.ReadFile(r.deployKeyPath() + ".pub")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// pinHostKey makes sure the server's host key is in the repository's
// known_hosts: already there, or presented by ssh-keyscan and confirmed
// by its fingerprint.
func (r *Repo) pinHostKey(ctx context.Context, u remoteURL, accept string) (string, error) {
	if data, err := os.ReadFile(r.knownHostsPath()); err == nil {
		for _, k := range parseKnownHosts(data) {
			if k.host == u.hostPattern() {
				return k.fingerprint, nil
			}
		}
	}
	if err := egress.Check(egress.PurposeConfGit, u.host); err != nil {
		return "", err
	}
	args := []string{"-T", "10"}
	if u.port != 22 {
		args = append(args, "-p", strconv.Itoa(u.port))
	}
	// "--" ends the options: the host is never read as one.
	scan := exec.CommandContext(ctx, "ssh-keyscan", append(args, "--", u.host)...) // #nosec G204 -- ssh-keyscan with the host and port as separate arguments after "--", without a shell
	out, err := scan.Output()
	if len(out) == 0 {
		if err != nil {
			return "", fmt.Errorf("cannot read %s's host key: %v (is the host reachable, and ssh-keyscan installed?)", u.host, err)
		}
		return "", fmt.Errorf("%s presented no host key", u.host)
	}
	keys := parseKnownHosts(out)
	if len(keys) == 0 {
		return "", fmt.Errorf("%s presented no host key", u.host)
	}
	if accept == "" {
		he := &HostKeyError{Host: u.host}
		for _, k := range keys {
			he.Keys = append(he.Keys, HostKey{Type: k.keyType, Fingerprint: k.fingerprint})
		}
		return "", he
	}
	for _, k := range keys {
		if strings.EqualFold(k.fingerprint, strings.TrimSpace(accept)) {
			f, err := os.OpenFile(r.knownHostsPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return "", err
			}
			_, err = f.WriteString(k.line + "\n")
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return "", err
			}
			fsutil.MatchDirOwner(r.knownHostsPath(), r.dir) // best effort: fixOwner after the remote is added covers it too
			return k.fingerprint, nil
		}
	}
	fps := make([]string, 0, len(keys))
	for _, k := range keys {
		fps = append(fps, k.keyType+" "+k.fingerprint)
	}
	return "", fmt.Errorf("%s is none of %s's host keys (%s)", accept, u.host, strings.Join(fps, ", "))
}

// knownHost is one known_hosts or ssh-keyscan line.
type knownHost struct {
	host, keyType, fingerprint, line string
}

func parseKnownHosts(data []byte) []knownHost {
	var out []knownHost
	rest := data
	for len(rest) > 0 {
		_, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		rest = next
		if len(hosts) == 0 {
			continue
		}
		out = append(out, knownHost{host: hosts[0], keyType: key.Type(), fingerprint: ssh.FingerprintSHA256(key), line: hosts[0] + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))})
	}
	return out
}
