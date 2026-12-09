// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// LowerPriority puts the agent below normal work: nice 10, and the
// best-effort I/O class at its lowest level, so the host's own programs
// come first for the CPU and the disk. Errors are returned for the log;
// the agent runs either way.
//
// On Linux both are a thread's, not the process's: every thread there is
// now is lowered, and the threads the runtime starts later inherit it from
// the thread that starts them. A unit's Nice= does the same from outside;
// this holds under any supervisor (OpenRC, a container, a shell).
func LowerPriority() error {
	tids := []int{0}
	if ents, err := os.ReadDir("/proc/self/task"); err == nil {
		tids = tids[:0]
		for _, e := range ents {
			if tid, err := strconv.Atoi(e.Name()); err == nil {
				tids = append(tids, tid)
			}
		}
	}
	const (
		ioprioWhoProcess = 1
		ioprioClassBE    = 2
		ioprioClassShift = 13
	)
	var first error
	for _, tid := range tids {
		if err := unix.Setpriority(unix.PRIO_PROCESS, tid, 10); err != nil && first == nil {
			first = err
		}
		if _, _, errno := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), uintptr(ioprioClassBE<<ioprioClassShift|7)); errno != 0 && first == nil {
			first = errno
		}
	}
	return first
}
