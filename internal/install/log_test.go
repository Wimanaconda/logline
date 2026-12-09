// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The file log gets a header naming the command, one `== phase:` line per
// phase with how long the previous one took, and a last line saying how
// the run ended; the terminal gets only the step lines it always had.
func TestLogPhases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "install.log")
	var term strings.Builder
	l := &Log{Out: &term}
	l.Open(path, "backup")
	l.Phase("ClickHouse backup")
	l.Step("Archiving the files")
	l.Infof("archiving /etc/logline")
	tm := l.Finish(nil)
	got := read(t, path)
	for _, want := range []string{"==== logline backup ", "== phase: ClickHouse backup\n", "== phase: Archiving the files (ClickHouse backup took ", "    archiving /etc/logline", "== Archiving the files took ", "== done in "} {
		if !strings.Contains(got, want) {
			t.Errorf("install.log lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "failed") || strings.Contains(term.String(), "== ") {
		t.Errorf("a failure line, or a phase line on the terminal:\n%s\n%s", got, term.String())
	}
	if len(tm.Phases) != 2 || tm.Phases[0].Name != "ClickHouse backup" || tm.Phases[1].Name != "Archiving the files" || tm.FailedIn != "" || tm.Elapsed < 0 {
		t.Errorf("timing %+v", tm)
	}
	if term.String() != "==> Archiving the files\n    archiving /etc/logline\n" {
		t.Errorf("terminal:\n%s", term.String())
	}

	// A failure names the phase it happened in.
	l = &Log{Out: io.Discard}
	l.Open(path, "restore")
	l.Step("Verifying")
	l.Step("Swapping in the restored files")
	tm = l.Finish(errors.New("disk full"))
	got = read(t, path)
	if !strings.Contains(got, "== failed in Swapping in the restored files after ") || !strings.HasSuffix(strings.TrimSpace(got), ": disk full") || tm.FailedIn != "Swapping in the restored files" {
		t.Errorf("the failure line (timing %+v):\n%s", tm, got)
	}

	// Without a file the timing is still kept, and nothing panics.
	l = &Log{}
	l.Phase("a")
	if tm := l.Finish(nil); len(tm.Phases) != 1 || tm.Phases[0].Name != "a" {
		t.Errorf("timing without a file: %+v", tm)
	}
}

// A rehearsal install writes every step as a phase and ends the log with
// the run's duration.
func TestInstallLogPhases(t *testing.T) {
	root := t.TempDir()
	inst := New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small"}, "test")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	got := read(t, inst.Paths().InstallLog())
	for _, want := range []string{"==== logline install ", "== phase: Looking at this host\n", "== phase: Preflight (Looking at this host took ", "== phase: Master key (Directories took ", "== phase: Doctor (", "== Doctor took ", "== done in "} {
		if !strings.Contains(got, want) {
			t.Errorf("install.log lacks %q:\n%s", want, got)
		}
	}
	// A run that fails names the phase.
	inst = New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small", Addr: "no-port"}, "test")
	if err := inst.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "preflight failed") {
		t.Fatalf("a malformed --addr: %v", err)
	}
	got = read(t, inst.Paths().InstallLog())
	if !strings.Contains(got, "== failed in Preflight after ") || !strings.Contains(got, ": preflight failed") {
		t.Errorf("install.log after the failure:\n%s", got[strings.LastIndex(got, "==== "):])
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
