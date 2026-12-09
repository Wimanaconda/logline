// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vector

import (
	"os"
	"path/filepath"
	"testing"
)

// Installed takes the binary the environment names and nothing else: no
// PATH lookup, no Docker.
func TestInstalled(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "vector")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOGLINE_VECTOR_BINARY", bin)
	r, err := Installed()
	if err != nil || r.Binary != bin {
		t.Fatalf("with the variable: %+v %v", r, err)
	}
	t.Setenv("LOGLINE_VECTOR_BINARY", filepath.Join(t.TempDir(), "missing"))
	if _, err := os.Stat(InstalledPath); err == nil {
		t.Skip("a Vector is installed on this host")
	}
	if r, err := Installed(); err == nil {
		t.Errorf("found %s with nothing installed", r.Describe())
	}
}
