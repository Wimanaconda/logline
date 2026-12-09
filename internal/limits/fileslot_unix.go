// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package limits

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// ownLikeParent gives a directory root made its parent's owner, so the
// engine's user can take a slot after root's first search made them.
func ownLikeParent(dir string) {
	if os.Geteuid() != 0 {
		return
	}
	st, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(dir, int(sys.Uid), int(sys.Gid)) // best effort: root's own searches lock either way
	}
}

// tryLock takes an exclusive lock on path without waiting; ok is false
// when another process holds it. The file takes its directory's owner,
// so root and the engine's user share the slots.
func tryLock(path string) (release func(), ok bool, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o660) // #nosec G304 -- a slot's lock file under the data directory
	if err != nil {
		return nil, false, err
	}
	if st, err := os.Stat(filepath.Dir(path)); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			_ = f.Chown(int(sys.Uid), int(sys.Gid)) // best effort: a root-owned lock still locks; the engine's user may then not open it
		}
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN) // best effort: closing the file drops the lock anyway
		f.Close()
	}, true, nil
}
