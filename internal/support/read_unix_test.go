// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package support

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of a part neither holds the helper nor goes in the
// bundle.
func TestBundleSkipsFIFO(t *testing.T) {
	p, _, _ := rehearsal(t)
	part := filepath.Join(p.VectorConfig(), "vector.yaml")
	if err := os.Remove(part); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(part, 0o600); err != nil {
		t.Skipf("cannot make a FIFO here: %v", err)
	}
	done := make(chan *Manifest, 1)
	go func() {
		var out bytes.Buffer
		m, err := Write(context.Background(), &out, Options{Paths: p, Parts: []string{PartConfig}})
		if err != nil {
			t.Error(err)
		}
		done <- m
	}()
	select {
	case m := <-done:
		if m == nil || m.Has("vector/vector.yaml") || !strings.Contains(strings.Join(m.Missing, "\n"), "vector/vector.yaml: not a regular file") {
			t.Errorf("%+v", m)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the bundle waited on a FIFO")
	}
}
