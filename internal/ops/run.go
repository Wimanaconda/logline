// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/install"
)

// RunJob runs the job in dir (`logline ops-run <dir>`, as root in its own
// unit): exe with the job's arguments, its standard input empty, its
// output into the job's files as it comes, LOGLINE_ACTOR naming the
// account that asked so the command's own audit lines do too. Then the
// secrets removed, the end in the audit log under p, and last the
// result, which is what marks the job ended.
func RunJob(ctx context.Context, p install.Paths, dir, exe string, env []string) error {
	var job Job
	if err := readJSON(filepath.Join(dir, "job.json"), &job); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "result.json")); err == nil {
		return errors.New("the job has ended already")
	}
	defer removeSecrets(dir)
	logf, err := os.OpenFile(filepath.Join(dir, "output.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- a fixed name in the job's own directory
	if err != nil {
		return err
	}
	defer logf.Close()
	outf, err := os.OpenFile(filepath.Join(dir, "stdout"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- a fixed name in the job's own directory
	if err != nil {
		return err
	}
	defer outf.Close()
	log := &lockedWriter{w: logf}
	tail := &tailWriter{}
	cmd := exec.CommandContext(ctx, exe, job.Args...) // #nosec G204 -- this binary again, with the arguments the operation's table built, without a shell
	cmd.Env = append(append(append(os.Environ(), env...), jobFileEnv(dir)...), "LOGLINE_ACTOR="+job.Actor)
	cmd.Stdout = io.MultiWriter(outf, log, tail)
	cmd.Stderr = io.MultiWriter(log, tail)
	runErr := cmd.Run()
	// result.json says the job ended, and the engine shows it so the
	// moment it is there: the secrets go and the end is audited first.
	removeSecrets(dir)
	res := result{Ended: time.Now().UTC(), OK: runErr == nil}
	if runErr != nil {
		res.Exit = -1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			res.Exit = ee.ExitCode()
		}
		res.Error = tail.errorLine()
		if res.Error == "" {
			res.Error = runErr.Error()
		}
	}
	ev := auth.AuditEvent{Event: "ops." + job.Op, Actor: job.Actor, Via: "ui", Target: job.Title, OK: res.OK, Error: res.Error, RequestID: job.RequestID,
		Details: map[string]any{"job": job.ID, "command": job.Command, "params": job.Params, "exit": res.Exit, "seconds": int(res.Ended.Sub(job.Started).Seconds())}}
	install.AuditRootEvent(p, &install.Sys{Log: &install.Log{Out: io.Discard}, Rehearsal: p.Root != "/"}, ev)
	return writeJSON(filepath.Join(dir, "result.json"), res)
}

// jobFileEnv is the release server and the proxies the helper gave a
// release step (envFile), the names in PassEnv alone.
func jobFileEnv(dir string) []string {
	data, err := os.ReadFile(filepath.Join(dir, envFile)) // #nosec G304 -- a fixed name in the job's own directory
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		k, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		for _, allowed := range PassEnv {
			if k == allowed {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// lockedWriter serializes the two streams into one file.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// tailWriter keeps the last few KiB of output, for the line that says
// why the command failed.
type tailWriter struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailWriter) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, b...)
	if len(t.buf) > 8192 {
		t.buf = t.buf[len(t.buf)-8192:]
	}
	return len(b), nil
}

// errorLine is the CLI's "error: ..." line, the last one, without the
// prefix; "" when there is none.
func (t *tailWriter) errorLine() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var last string
	sc := bufio.NewScanner(bytes.NewReader(t.buf))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); strings.HasPrefix(line, "error: ") {
			last = strings.TrimPrefix(line, "error: ")
		}
	}
	return last
}

// RunJobCmd is `logline ops-run <dir>`: the helper's units call it.
func RunJobCmd(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: logline ops-run <job directory> (started by the root helper)")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("ops-run is the root helper's: it runs as root")
	}
	p := install.Paths{Root: "/"}
	dir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if filepath.Dir(dir) != Dir(p) || !ValidID(filepath.Base(dir)) {
		return fmt.Errorf("%s is not a job under %s", dir, Dir(p))
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return RunJob(context.Background(), p, dir, exe, nil)
}
