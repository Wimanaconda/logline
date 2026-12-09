// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// Log writes to the terminal and to install.log. Every command the
// installer runs is logged with its exact arguments, and every failure with
// the exact error, so a bug report is the log. The file also gets the
// run's phases with their timing: `== phase: <name>` as each begins, with
// how long the previous one took, and `== done in <d>` or `== failed in
// <phase> after <d>: <error>` at the end (Finish).
type Log struct {
	Out  io.Writer
	file *os.File

	start      time.Time
	phase      string
	phaseStart time.Time
	phases     []PhaseTime
}

// PhaseTime is how long one phase of a run took.
type PhaseTime struct {
	Name       string `json:"name"`
	DurationMS int64  `json:"duration_ms"`
}

// Timing is what Finish reports about a run.
type Timing struct {
	Started  time.Time
	Elapsed  time.Duration
	Phases   []PhaseTime
	FailedIn string // the phase a failed run was in, "" otherwise
}

// Open starts logging to path (appending) under a header naming the
// command (`logline install`, `logline backup`...); errors opening the
// file are reported but do not stop the run.
func (l *Log) Open(path, command string) {
	if l.start.IsZero() {
		l.start = time.Now()
	}
	if l.file != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640); err == nil { // #nosec G304 -- install.log, the installer's own
			l.file = f
			fmt.Fprintf(f, "\n==== logline %s %s\n", command, l.start.UTC().Format(time.RFC3339))
			return
		} else {
			l.Warnf("cannot open %s: %v (continuing without the file log)", path, err)
		}
	}
}

// Close closes the file log.
func (l *Log) Close() {
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}

func (l *Log) line(prefix, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if l.Out != nil {
		fmt.Fprintf(l.Out, "%s%s\n", prefix, msg)
	}
	l.fileLine("%s%s", prefix, msg)
}

// fileLine writes to install.log only.
func (l *Log) fileLine(format string, args ...any) {
	if l.file != nil {
		fmt.Fprintf(l.file, "%s %s\n", time.Now().UTC().Format("15:04:05"), fmt.Sprintf(format, args...))
	}
}

// Step announces a step on the terminal and starts a phase of that name
// in install.log.
func (l *Log) Step(name string) {
	l.Phase(name)
	if l.Out != nil {
		fmt.Fprintf(l.Out, "==> %s\n", name)
	}
}

// Phase starts a phase: install.log gets `== phase: <name>` with how long
// the previous phase took; the terminal is not told (Step does both).
func (l *Log) Phase(name string) {
	now := time.Now()
	if l.start.IsZero() {
		l.start = now
	}
	prev := l.endPhase(now)
	l.phase, l.phaseStart = name, now
	if prev != "" {
		l.fileLine("== phase: %s (%s)", name, prev)
	} else {
		l.fileLine("== phase: %s", name)
	}
}

// endPhase closes the current phase and says how long it took.
func (l *Log) endPhase(now time.Time) string {
	if l.phase == "" {
		return ""
	}
	d := now.Sub(l.phaseStart)
	l.phases = append(l.phases, PhaseTime{Name: l.phase, DurationMS: d.Milliseconds()})
	s := fmt.Sprintf("%s took %s", l.phase, d.Round(time.Millisecond))
	l.phase = ""
	return s
}

// Finish ends the run: install.log gets `== done in <d>` or `== failed in
// <phase> after <d>: <error>`, the file is closed, and the timing is
// returned for the install summary. The terminal is not told; the
// commands print their own last line.
func (l *Log) Finish(err error) Timing {
	now := time.Now()
	if l.start.IsZero() {
		l.start = now
	}
	t := Timing{Started: l.start, Elapsed: now.Sub(l.start)}
	if err != nil {
		t.FailedIn = l.phase
	}
	if last := l.endPhase(now); last != "" {
		l.fileLine("== %s", last)
	}
	t.Phases = l.phases
	switch {
	case err == nil:
		l.fileLine("== done in %s", t.Elapsed.Round(time.Millisecond))
	case t.FailedIn != "":
		l.fileLine("== failed in %s after %s: %v", t.FailedIn, t.Elapsed.Round(time.Millisecond), err)
	default:
		l.fileLine("== failed after %s: %v", t.Elapsed.Round(time.Millisecond), err)
	}
	l.Close()
	return t
}

// Infof logs a line under the current step.
func (l *Log) Infof(format string, args ...any) { l.line("    ", format, args...) }

// Warnf logs a warning.
func (l *Log) Warnf(format string, args ...any) { l.line("    warning: ", format, args...) }

// Cmdf logs a command about to run.
func (l *Log) Cmdf(name string, args []string) {
	l.line("    $ ", "%s", shellJoin(name, args))
}

func shellJoin(name string, args []string) string {
	parts := []string{name}
	for _, a := range args {
		if strings.ContainsAny(a, " \t'\"$") || a == "" {
			a = strconv.Quote(a)
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// Sys runs commands and changes ownership. In a rehearsal (install under a
// scratch root) nothing that touches the host runs; files are still
// written so the generated configuration can be inspected and tested.
type Sys struct {
	Log       *Log
	Rehearsal bool
}

// Run executes a command, logging it and its output on failure. The
// returned error names the command and includes stderr.
func (s *Sys) Run(ctx context.Context, name string, args ...string) (string, error) {
	s.Log.Cmdf(name, args)
	if s.Rehearsal {
		s.Log.Infof("(rehearsal: not run)")
		return "", nil
	}
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- the installer's own programs with the arguments it builds, never through a shell
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if msg != "" {
			return out.String(), fmt.Errorf("%s: %v: %s", shellJoin(name, args), err, msg)
		}
		return out.String(), fmt.Errorf("%s: %v", shellJoin(name, args), err)
	}
	return out.String(), nil
}

// RunStderr is Run for a tool that reports a failure on stderr with exit
// status 0 (keeper-client): it also returns what the command wrote to
// stderr when it succeeded.
func (s *Sys) RunStderr(ctx context.Context, name string, args ...string) (stdout, stderr string, err error) {
	s.Log.Cmdf(name, args)
	if s.Rehearsal {
		s.Log.Infof("(rehearsal: not run)")
		return "", "", nil
	}
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- the installer's own programs with the arguments it builds, never through a shell
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if msg != "" {
			return out.String(), errb.String(), fmt.Errorf("%s: %v: %s", shellJoin(name, args), err, msg)
		}
		return out.String(), errb.String(), fmt.Errorf("%s: %v", shellJoin(name, args), err)
	}
	return out.String(), errb.String(), nil
}

// Quiet runs a command without logging, for probes.
func (s *Sys) Quiet(ctx context.Context, name string, args ...string) (string, error) {
	if s.Rehearsal {
		return "", errors.New("rehearsal")
	}
	out, err := exec.CommandContext(ctx, name, args...).Output() // #nosec G204 -- the installer's own programs with the arguments it builds, never through a shell
	return strings.TrimSpace(string(out)), err
}

// EnsureUser creates a system user and group of the same name.
func (s *Sys) EnsureUser(ctx context.Context, name string) error {
	if _, err := user.Lookup(name); err == nil {
		s.Log.Infof("user %s exists", name)
		return nil
	}
	if s.Rehearsal {
		s.Log.Infof("would create system user %s", name)
		return nil
	}
	_, err := s.Run(ctx, "useradd", "--system", "--user-group", "--no-create-home",
		"--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--comment", "Logline "+name, name)
	return err
}

// Dir creates a directory with mode and ownership. Mode is applied even
// when the directory exists, so a re-run repairs permissions.
func (s *Sys) Dir(path string, mode os.FileMode, owner, group string) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	if s.Rehearsal {
		return nil
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return s.Chown(path, owner, group)
}

// Chown sets the owner and group by name; empty means root.
func (s *Sys) Chown(path, owner, group string) error {
	if s.Rehearsal {
		return nil
	}
	uid, gid, err := ids(owner, group)
	if err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

// ids resolves an owner and a group to numeric ids; empty means root.
// Only Linux has numeric ids (Windows has SIDs), and only Linux chowns.
func ids(owner, group string) (int, int, error) {
	uid, gid := 0, 0
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return 0, 0, err
		}
		if uid, err = strconv.Atoi(u.Uid); err != nil {
			return 0, 0, fmt.Errorf("user %s has a non-numeric uid %q", owner, u.Uid)
		}
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return 0, 0, err
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return 0, 0, fmt.Errorf("group %s has a non-numeric gid %q", group, g.Gid)
		}
	}
	return uid, gid, nil
}

// WriteFile writes a file atomically with mode and ownership, logging the
// path. Unchanged content is still rewritten (cheap) so permissions are
// repaired on re-runs.
func (s *Sys) WriteFile(path string, data []byte, mode os.FileMode, owner, group string) error {
	s.Log.Infof("write %s", path)
	if err := fsutil.WriteAtomic(path, data, mode); err != nil {
		return err
	}
	if s.Rehearsal {
		return nil
	}
	uid, gid, err := ids(owner, group)
	if err != nil {
		return err
	}
	// Through a descriptor: a link swapped in after the write fails
	// rather than redirecting root (system_inside.go).
	return setOwnerNoFollow(path, mode, uid, gid)
}

// Systemctl runs systemctl with the arguments.
func (s *Sys) Systemctl(ctx context.Context, args ...string) error {
	_, err := s.Run(ctx, "systemctl", args...)
	return err
}

// UnitActive reports whether a unit is active, false in a rehearsal.
func (s *Sys) UnitActive(ctx context.Context, unit string) bool {
	out, _ := s.Quiet(ctx, "systemctl", "is-active", unit) // best effort: a probe; systemctl failing reads as not active
	return out == "active"
}

// UnitExists reports whether a unit file is known to systemd.
func (s *Sys) UnitExists(ctx context.Context, unit string) bool {
	out, _ := s.Quiet(ctx, "systemctl", "show", "-p", "LoadState", "--value", unit) // best effort: a probe; systemctl failing reads as not loaded
	return out == "loaded"
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
