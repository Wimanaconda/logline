// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package install

import (
	"errors"
	"os"
)

// DiskFree is only implemented for Linux, the one platform Logline
// installs on. Rehearsals elsewhere skip the disk check.
func DiskFree(path string) (free, total int64, err error) {
	return 0, 0, errors.New("disk usage is only known on linux")
}

// DeviceOf is only implemented for Linux.
func DeviceOf(path string) (uint64, error) {
	return 0, errors.New("devices are only known on linux")
}

// ownerOf is only implemented for Linux.
func ownerOf(os.FileInfo) (int, bool) { return 0, false }
