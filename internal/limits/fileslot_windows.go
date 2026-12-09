// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package limits

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// ownLikeParent has nothing to do: ownership is the Unix hosts' concern.
func ownLikeParent(string) {}

// tryLock takes an exclusive lock on path without waiting; ok is false
// when another holder has it. Windows is a development platform here;
// the lock makes the slots behave as on a host.
func tryLock(path string) (release func(), ok bool, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o660) // #nosec G304 -- a slot's lock file under the data directory
	if err != nil {
		return nil, false, err
	}
	ol := new(windows.Overlapped)
	h := windows.Handle(f.Fd())
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol); err != nil {
		f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() {
		_ = windows.UnlockFileEx(h, 0, 1, 0, ol) // best effort: closing the file drops the lock anyway
		f.Close()
	}, true, nil
}
