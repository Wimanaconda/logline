// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hostmem

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadTotal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(path, []byte("MemFree:  100 kB\nMemTotal:       2048000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTotal(path); got != 2048000*1024 {
		t.Errorf("total %d", got)
	}
	if got := readTotal(filepath.Join(dir, "none")); got != 0 {
		t.Errorf("missing file: %d", got)
	}
	if err := os.WriteFile(path, []byte("MemTotal: x kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTotal(path); got != 0 {
		t.Errorf("bad line: %d", got)
	}
}
