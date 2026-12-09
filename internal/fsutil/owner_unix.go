// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsutil

import (
	"os"
	"syscall"
)

// matchDirOwner makes a file written by root belong to its directory's
// owner and group, so `sudo logline users ...` does not leave files the
// engine, running unprivileged, can no longer read.
func matchDirOwner(path, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (sys.Uid == 0 && sys.Gid == 0) {
		return nil
	}
	return os.Chown(path, int(sys.Uid), int(sys.Gid))
}

// matchDirOwnerFile is matchDirOwner through the file's descriptor, for
// a file just made inside an os.Root: the directory's owner and group
// when root writes, so the accounts that own the directory read it.
func matchDirOwnerFile(f *os.File, dir os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	sys, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || (sys.Uid == 0 && sys.Gid == 0) {
		return nil
	}
	return f.Chown(int(sys.Uid), int(sys.Gid))
}
