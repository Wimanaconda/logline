// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"bufio"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// hostInfo is the distribution's name, the kernel and the memory.
func hostInfo() (osVersion, kernel string, memMB int) {
	if f, err := os.Open("/etc/os-release"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
				osVersion = strings.Trim(v, `"`)
			}
		}
		f.Close()
	}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		kernel = unix.ByteSliceToString(u.Release[:])
	}
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) == nil {
		memMB = int(uint64(si.Totalram) * uint64(si.Unit) >> 20)
	}
	return
}
