// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestResetFoldersOfAnEarlierInstall (F-417-16, D417-28): the macOS
// agent's folders made before the install, writable by anyone, get the
// install's modes again; a link left in place of bin is removed and a
// folder made there, and what it led to is untouched; a state folder
// that is not there is not made (the agent makes it); a second run
// changes nothing.
func TestResetFoldersOfAnEarlierInstall(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	home, outside := t.TempDir(), t.TempDir()
	if err := os.Chmod(home, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := resetFolders(home, darwinFolders); err != nil {
		t.Fatal(err)
	}
	mode := func(p string) os.FileMode {
		t.Helper()
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode()
	}
	if m := mode(home); m.Perm() != 0o755 {
		t.Errorf("the home: %v", m)
	}
	if m := mode(filepath.Join(home, "bin")); !m.IsDir() || m.Perm() != 0o755 {
		t.Errorf("bin: %v", m)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("the link's target changed: %v %v", entries, err)
	}
	if _, err := os.Lstat(filepath.Join(home, "state")); !os.IsNotExist(err) {
		t.Errorf("a state folder was made: %v", err)
	}
	// An existing state folder and bin, both open to anyone.
	if err := os.Mkdir(filepath.Join(home, "state"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(home, "bin"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "bin", "logline-agent"), []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := resetFolders(home, darwinFolders); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{home: 0o755, filepath.Join(home, "bin"): 0o755, filepath.Join(home, "state"): 0o700} {
		if m := mode(p); m.Perm() != want {
			t.Errorf("%s: %v, want %v", p, m.Perm(), want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(home, "bin", "logline-agent")); string(b) != "program" {
		t.Error("the program in a real bin folder was removed")
	}
	// A file in place of state is replaced by a folder.
	if err := os.RemoveAll(filepath.Join(home, "state")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state"), nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := resetFolders(home, darwinFolders); err != nil {
		t.Fatal(err)
	}
	if m := mode(filepath.Join(home, "state")); !m.IsDir() || m.Perm() != 0o700 {
		t.Errorf("state after a file there: %v", m)
	}
}

// TestPlaceBuildResetsModes: a home and versions folder an earlier
// install or an operator left open to anyone are 0755 after placeBuild.
func TestPlaceBuildResetsModes(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "versions"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o777); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(t.TempDir(), "self")
	if err := os.WriteFile(self, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := placeBuild(home, self, "1.0.0", os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{home, filepath.Join(home, "versions")} {
		st, err := os.Lstat(p)
		if err != nil || st.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
}
