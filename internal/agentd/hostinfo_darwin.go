// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import "golang.org/x/sys/unix"

// hostInfo is the macOS version, the kernel and the memory.
func hostInfo() (osVersion, kernel string, memMB int) {
	if v, err := unix.Sysctl("kern.osproductversion"); err == nil {
		osVersion = "macOS " + v
	}
	if v, err := unix.Sysctl("kern.osrelease"); err == nil {
		kernel = v
	}
	if m, err := unix.SysctlUint64("hw.memsize"); err == nil {
		memMB = int(m >> 20)
	}
	return
}
