// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMkdirAllOwned makes the missing directories of a path, and
// nothing goes wrong when they are there already.
func TestMkdirAllOwned(t *testing.T) {
	base := t.TempDir()
	deep := filepath.Join(base, "guard", "history", "x")
	for i := 0; i < 2; i++ {
		if err := MkdirAllOwned(deep, 0o750); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	if st, err := os.Stat(deep); err != nil || !st.IsDir() {
		t.Fatalf("%s is not a directory: %v", deep, err)
	}
}
