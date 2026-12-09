// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// processCPUTime is the CPU the process has used, user and kernel.
func processCPUTime() time.Duration {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	ticks := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration((ticks(kernel) + ticks(user)) * 100) // 100-nanosecond intervals
}

// LowerPriority puts the agent in the below-normal priority class, so
// the host's own programs come first.
func LowerPriority() error {
	return windows.SetPriorityClass(windows.CurrentProcess(), windows.BELOW_NORMAL_PRIORITY_CLASS)
}

// keepOwner does nothing on Windows: a file written in a folder takes
// the folder's inherited permissions, which the installer set.
func keepOwner(string, os.FileInfo) {}
