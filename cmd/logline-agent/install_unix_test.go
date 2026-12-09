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

func owner(t *testing.T, path string) (int, int) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return int(st.Uid), int(st.Gid)
}

// A link the agent's account left in place of the temporary file is
// removed, not written through.
func TestCopyFileInRefusesALinkAsTheTemporaryFile(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "logline-agent.new")); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src, filepath.Join(dir, "logline-agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("the link's target was written: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "logline-agent")); string(b) != "program" {
		t.Fatalf("the copy: %q", b)
	}
}

// A link in place of versions (the agent's account owns the home) is
// refused rather than followed out of it.
func TestPlaceBuildRefusesALinkedVersions(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(home, "versions")); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(t.TempDir(), "self")
	if err := os.WriteFile(self, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if err := placeBuild(home, self, "1.0.0", uid, gid); err == nil {
		t.Fatal("a versions link out of the home was followed")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("written outside the home: %v", entries)
	}
	// Without the link the build is placed and current names it.
	if err := os.Remove(filepath.Join(home, "versions")); err != nil {
		t.Fatal(err)
	}
	if err := placeBuild(home, self, "1.0.0", uid, gid); err != nil {
		t.Fatal(err)
	}
	if l, err := os.Readlink(filepath.Join(home, "current")); err != nil || l != filepath.Join("versions", "1.0.0") {
		t.Fatalf("current: %q %v", l, err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "current", "logline-agent")); string(b) != "program" {
		t.Fatalf("the build: %q", b)
	}
}

// chownTree changes a link itself and never what it points at; giving a
// tree to another account needs root.
func TestChownTreeLeavesLinkTargets(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("giving files to another account needs root")
	}
	dir, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "bin", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := chownTree(dir, 4321, 4321); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Join(dir, "bin"), filepath.Join(dir, "bin", "link"), filepath.Join(dir, "dirlink")} {
		if u, g := owner(t, p); u != 4321 || g != 4321 {
			t.Errorf("%s: %d:%d, want 4321:4321", p, u, g)
		}
	}
	for _, p := range []string{victim, outside} {
		if u, _ := owner(t, p); u == 4321 {
			t.Errorf("%s, a link's target, was given away", p)
		}
	}
	// And back to root, as an install without --run-as-user does.
	if err := chownTree(dir, 0, 0); err != nil {
		t.Fatal(err)
	}
	if u, g := owner(t, filepath.Join(dir, "bin")); u != 0 || g != 0 {
		t.Errorf("bin: %d:%d after the reset", u, g)
	}
}
