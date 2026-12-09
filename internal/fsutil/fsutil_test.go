// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestWriteAtomicWhileRead: a reader holding the file open does not make
// the write fail. On Windows the rename over an open file is refused
// until the reader closes it, so the writer waits; elsewhere it succeeds
// at once.
func TestWriteAtomicWhileRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "doc.json")
	if err := WriteAtomic(path, []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- WriteAtomic(path, []byte("two"), 0o640) }()
	time.Sleep(50 * time.Millisecond)
	f.Close()
	if err := <-done; err != nil {
		t.Fatalf("write while the file was open for reading: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "two" {
		t.Fatalf("read back %q, %v", got, err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".doc.json.*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// TestReadFileWhileReplaced: a reader never fails while a writer keeps
// replacing the file. On Windows the open is refused for the moment of
// each rename, and ReadFile waits it out.
func TestReadFileWhileReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "doc.json")
	if err := WriteAtomic(path, []byte("0"), 0o640); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	wrote := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				wrote <- nil
				return
			default:
			}
			if err := WriteAtomic(path, []byte("x"), 0o640); err != nil {
				wrote <- err
				return
			}
		}
	}()
	for i := 0; i < 500; i++ {
		if _, err := ReadFile(path); err != nil {
			close(stop)
			<-wrote
			t.Fatalf("read %d while the file was being replaced: %v", i, err)
		}
	}
	close(stop)
	if err := <-wrote; err != nil {
		t.Fatalf("write: %v", err)
	}
}
