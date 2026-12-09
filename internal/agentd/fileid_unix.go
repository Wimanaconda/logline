// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package agentd

import (
	"fmt"
	"os"
	"syscall"
)

// fileKey is a file's identity, the same across renames: its device and
// inode.
func fileKey(path string) (string, os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return path, fi, nil
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), fi, nil
}

// openShared opens a file to read; on Unix nothing stops a writer or a
// rotation from renaming or removing it while it is open.
func openShared(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- a log file the agent's group configuration names, read-only: reading it is the agent's job
}
