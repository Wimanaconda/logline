// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestMkdirAllOwnedAsRoot: a directory root makes under the engine's
// takes the engine's owner and group, every level of it, so the engine
// can still open and list it (#448: `sudo logline storage guard set`
// left guard/history owned by root, and every reader of the state
// store failed to list it).
func TestMkdirAllOwnedAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	base := t.TempDir()
	const uid, gid = 4242, 4343
	if err := os.Chown(base, uid, gid); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(base, "guard", "history")
	if err := MkdirAllOwned(deep, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(base, "guard"), deep} {
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		sys := st.Sys().(*syscall.Stat_t)
		if sys.Uid != uid || sys.Gid != gid {
			t.Errorf("%s is %d:%d, want %d:%d", d, sys.Uid, sys.Gid, uid, gid)
		}
	}
}
