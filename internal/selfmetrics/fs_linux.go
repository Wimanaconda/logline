// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package selfmetrics

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// filesystem returns the free and total bytes of the filesystem holding
// path and its block device as "major:minor", the key of /proc/diskstats.
func filesystem(path string) (free, total int64, dev string, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, "", err
	}
	bs := int64(st.Bsize)
	var s unix.Stat_t
	if err := unix.Stat(path, &s); err == nil {
		dev = fmt.Sprintf("%d:%d", unix.Major(uint64(s.Dev)), unix.Minor(uint64(s.Dev)))
	}
	return int64(st.Bavail) * bs, int64(st.Blocks) * bs, dev, nil
}
