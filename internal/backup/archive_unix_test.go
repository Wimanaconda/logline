// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package backup

import (
	"bytes"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO planted in a tree is skipped, never opened for a blocking read.
func TestWriteSkipsFIFO(t *testing.T) {
	dir := t.TempDir()
	makeTree(t, dir, map[string]string{"a": "x"})
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	m := &Manifest{Name: "t"}
	go func() { done <- Write(&bytes.Buffer{}, m, []Tree{{Name: "engine", Dir: dir}}) }()
	select {
	case err := <-done:
		if err != nil || len(m.Skipped) != 1 || m.Skipped[0] != "engine/pipe" {
			t.Fatalf("%v %v", err, m.Skipped)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write blocked on a FIFO")
	}
	// openRegular refuses one that appears where a file was listed.
	if _, _, ok, err := openRegular(filepath.Join(dir, "pipe")); ok || err != nil {
		t.Fatalf("openRegular on a FIFO: ok=%v err=%v", ok, err)
	}
}
