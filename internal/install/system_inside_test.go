// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package install

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNoFollowOwnership: what root chowns and chmods where the engine's
// user writes never reaches through a link: a link in the tree is
// chowned itself (a dangling one too, which os.Chown fails on), a link at
// the end of a path keeps its target's mode, a directory swapped for a
// link out of the root is refused, and a file written then swapped for a
// link is refused.
func TestNoFollowOwnership(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	base := t.TempDir()
	root := filepath.Join(base, "engine")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(root, "sub"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "shadow")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mode := func(p string) os.FileMode {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "audit.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "sub", "planted")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "missing"), filepath.Join(root, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "swapped")); err != nil {
		t.Fatal(err)
	}

	if err := chownTree(root, uid, gid); err != nil {
		t.Fatalf("the walk followed a link: %v", err)
	}
	if err := ownInside(root, filepath.Join(root, "sub", "audit.log"), 0o640, uid, gid); err != nil || mode(filepath.Join(root, "sub", "audit.log")) != 0o640 {
		t.Fatalf("a file inside: %v", err)
	}
	if err := ownInside(root, filepath.Join(root, "sub", "planted"), 0o644, uid, gid); err != nil {
		t.Fatalf("a link at the end: %v", err)
	}
	if mode(secret) != 0o600 {
		t.Fatalf("the link's target outside was chmodded: %v", mode(secret))
	}
	if err := ownInside(root, filepath.Join(root, "swapped", "shadow"), 0o644, uid, gid); err == nil || mode(secret) != 0o600 {
		t.Fatalf("a directory swapped for a link out of the root: %v, %v", err, mode(secret))
	}
	if err := ownInside(root, secret, 0o644, uid, gid); err == nil {
		t.Fatal("a path outside the root was taken")
	}
	if err := setOwnerNoFollow(filepath.Join(root, "sub", "planted"), 0o644, uid, gid); err == nil || mode(secret) != 0o600 {
		t.Fatalf("a written file swapped for a link: %v, %v", err, mode(secret))
	}
	if err := setOwnerNoFollow(filepath.Join(root, "sub", "audit.log"), 0o600, uid, gid); err != nil || mode(filepath.Join(root, "sub", "audit.log")) != 0o600 {
		t.Fatalf("a written file: %v", err)
	}
}

// TestDirInside: a directory where the engine's user writes is made and
// owned without leaving the root (DirInside). One that is missing is
// made with its mode; a link in its place, out of the root or inside it,
// is chowned itself and what it points at keeps its mode; a path outside
// the root, and the root itself, are refused.
func TestDirInside(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	base := t.TempDir()
	root := filepath.Join(base, "engine")
	outside := filepath.Join(base, "etc")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dirInside := func(path string, mode os.FileMode) error {
		if err := mkdirInside(root, path, mode); err != nil {
			return err
		}
		return ownInside(root, path, mode, uid, gid)
	}
	mode := func(p string) os.FileMode {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode() & (os.ModePerm | os.ModeSetgid)
	}
	made := filepath.Join(root, "vector")
	if err := dirInside(made, 0o750|os.ModeSetgid); err != nil || mode(made) != 0o750|os.ModeSetgid {
		t.Fatalf("made: %v, %v", err, mode(made))
	}
	if err := os.Symlink(outside, filepath.Join(root, "audit")); err != nil {
		t.Fatal(err)
	}
	dirInside(filepath.Join(root, "audit"), 0o700) // best effort: refused, or the link chowned itself; the target keeps its mode either way
	if mode(outside) != 0o755 {
		t.Fatalf("a link out of the root: the target became %v", mode(outside))
	}
	if err := os.Symlink("vector", filepath.Join(root, "inner")); err != nil {
		t.Fatal(err)
	}
	if err := dirInside(filepath.Join(root, "inner"), 0o700); err != nil || mode(made) != 0o750|os.ModeSetgid {
		t.Fatalf("a link inside: %v, %v", err, mode(made))
	}
	if err := dirInside(outside, 0o700); err == nil {
		t.Fatal("a path outside the root was taken")
	}
	if err := dirInside(root, 0o700); err == nil {
		t.Fatal("the root itself was taken")
	}
}
