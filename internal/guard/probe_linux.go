// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package guard

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// statFS reads the filesystem holding path: its device as the key, and
// df's figures.
func statFS(path string) (key string, total, used, avail int64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return "", 0, 0, 0, err
	}
	bs := int64(st.Bsize)
	total = int64(st.Blocks) * bs
	used = (int64(st.Blocks) - int64(st.Bfree)) * bs
	avail = int64(st.Bavail) * bs
	var s unix.Stat_t
	if err := unix.Stat(path, &s); err != nil {
		return "path:" + path, total, used, avail, nil
	}
	return fmt.Sprintf("dev:%d:%d", unix.Major(uint64(s.Dev)), unix.Minor(uint64(s.Dev))), total, used, avail, nil
}
