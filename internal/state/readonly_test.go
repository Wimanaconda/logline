// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/state"
)

// TestFilesReadOnly is the store doctor opens as root (F-417-8): it reads
// what the files store wrote, with the same versions, lists the same
// names, refuses writes and removals, reads a missing directory as an
// empty store, and refuses a document that is a link, never reading or
// listing what it points at.
func TestFilesReadOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "engine")
	rw, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := rw.Write("saved.json", []byte(`[{"name":"a"}]`), state.Any)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write("lookups/hosts.json", []byte(`{}`), state.Any); err != nil {
		t.Fatal(err)
	}
	ro := state.OpenFilesReadOnly(dir)
	data, rv, err := ro.Read("saved.json")
	if err != nil || string(data) != `[{"name":"a"}]` || rv != v {
		t.Fatalf("read: %q %q %v (want version %q)", data, rv, err, v)
	}
	if sv, err := ro.Stat("saved.json"); err != nil || sv != v {
		t.Fatalf("stat: %q %v", sv, err)
	}
	if sv, err := ro.Stat("nothing.json"); err != nil || sv != state.Absent {
		t.Fatalf("stat of a missing document: %q %v", sv, err)
	}
	if _, _, err := ro.Read("nothing.json"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("a missing document: %v", err)
	}
	names, err := ro.List("")
	if err != nil || strings.Join(names, ",") != "lookups/hosts.json,saved.json" {
		t.Fatalf("list: %v %v", names, err)
	}
	if _, err := ro.Write("saved.json", []byte("[]"), state.Any); !errors.Is(err, state.ErrReadOnly) {
		t.Fatalf("a write: %v", err)
	}
	if err := ro.Remove("saved.json"); !errors.Is(err, state.ErrReadOnly) {
		t.Fatalf("a removal: %v", err)
	}
	if names, err := state.OpenFilesReadOnly(filepath.Join(t.TempDir(), "none")).List(""); err != nil || len(names) != 0 {
		t.Fatalf("a missing directory: %v %v", names, err)
	}
	if _, err := os.Stat(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("the read-only store made its directory")
	}

	secret := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "users.json")); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
	if err := os.Symlink(filepath.Dir(secret), filepath.Join(dir, "away")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"users.json", "away/shadow"} {
		data, _, err := ro.Read(name)
		if err == nil || strings.Contains(string(data), "TOPSECRET") || strings.Contains(err.Error(), "TOPSECRET") {
			t.Errorf("a link %s: %q %v", name, data, err)
		}
	}
	if names, err := ro.List(""); err != nil || strings.Join(names, ",") != "lookups/hosts.json,saved.json" {
		t.Fatalf("list with links: %v %v", names, err)
	}
}
