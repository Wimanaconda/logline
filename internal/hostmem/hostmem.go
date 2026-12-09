// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package hostmem reads the host's memory size, for the limits that are
// sized from it: how many passwords are hashed at once (internal/auth)
// and how many bytes of request bodies the HEC front holds (internal/hec).
package hostmem

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
)

var total = sync.OnceValue(func() int64 { return readTotal("/proc/meminfo") })

// Total is the host's memory in bytes from /proc/meminfo, read once; 0
// where it cannot be read (not Linux), and callers fall back to a fixed
// value.
func Total() int64 { return total() }

func readTotal(path string) int64 {
	fh, err := os.Open(path) // #nosec G304 -- a fixed path under /proc, or a test's file
	if err != nil {
		return 0
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kb <= 0 {
			return 0
		}
		return kb * 1024
	}
	return 0
}
