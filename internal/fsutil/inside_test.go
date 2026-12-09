// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// symlinkOrSkip makes a link, or skips where the account may not
// (Windows without the privilege).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
}

// TestReadInside: a regular file reads; a missing one is ErrNotExist; a
// file over the size, a directory, a link at the end of the name (inside
// or out) and a name that leaves the directory are refused, and what a
// link points at is never read.
func TestReadInside(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadInside(dir, "status.json", 1<<10); err != nil || string(b) != `{"ok":true}` {
		t.Fatalf("a regular file: %q %v", b, err)
	}
	if _, err := ReadInside(dir, "missing.json", 1<<10); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := ReadInside(dir, "status.json", 4); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the size: %v", err)
	}
	if _, err := ReadInside(dir, "sub", 1<<10); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory: %v", err)
	}
	if _, err := ReadInside(dir, "../"+filepath.Base(outside)+"/secret", 1<<10); err == nil {
		t.Error("a name that leaves the directory was read")
	}
	var mj struct{ OK bool }
	if err := ReadJSONInside(dir, "status.json", &mj, 1<<10); err != nil || !mj.OK {
		t.Errorf("ReadJSONInside: %+v %v", mj, err)
	}
	if err := ReadJSONInside(dir, "missing.json", &mj, 1<<10); err != nil {
		t.Errorf("ReadJSONInside of a missing file: %v", err)
	}
	symlinkOrSkip(t, secret, filepath.Join(dir, "out.json"))
	symlinkOrSkip(t, filepath.Join(dir, "status.json"), filepath.Join(dir, "in.json"))
	for _, name := range []string{"out.json", "in.json"} {
		b, err := ReadInside(dir, name, 1<<10)
		if err == nil || strings.Contains(string(b), "TOPSECRET") || strings.Contains(err.Error(), "TOPSECRET") {
			t.Errorf("a link %s: %q %v", name, b, err)
		}
		if err := ReadJSONInside(dir, name, &mj, 1<<10); err == nil {
			t.Errorf("ReadJSONInside of a link %s was taken", name)
		}
	}
	// A link on the way that leaves the directory is refused too.
	symlinkOrSkip(t, outside, filepath.Join(dir, "away"))
	if b, err := ReadInside(dir, filepath.Join("away", "secret"), 1<<10); err == nil {
		t.Errorf("read through a link out of the directory: %q", b)
	}
}
