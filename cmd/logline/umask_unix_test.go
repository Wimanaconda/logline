// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A strict umask from the shell must not make the installer's folders
// root-only: under 077 a folder made with 0755 came out 0700 and the
// service users could not enter /opt/logline.
func TestSystemUmaskUndoesAStrictOne(t *testing.T) {
	old := unix.Umask(0o077)
	t.Cleanup(func() { unix.Umask(old) })

	if prev := systemUmask(); prev != 0o077 {
		t.Fatalf("systemUmask answered %#o, want the 077 it replaced", prev)
	}
	dir := filepath.Join(t.TempDir(), "opt", "logline", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Dir(dir)} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o755 {
			t.Errorf("%s is %#o, want 0755", d, got)
		}
	}
	// An explicit private mode stays private.
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o600 {
		t.Errorf("secret is %#o, want 0600", fi.Mode().Perm())
	}
}
