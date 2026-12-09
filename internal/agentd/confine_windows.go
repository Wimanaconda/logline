// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// jobobjectCPURateControl is JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.
type jobobjectCPURateControl struct {
	ControlFlags uint32
	CPURate      uint32
}

const (
	jobObjectCPURateControlInformation = 15
	jobCPURateControlEnable            = 0x1
	jobCPURateControlHardCap           = 0x4
)

// job is kept open for the process's life: closing it would end the
// limits.
var job windows.Handle

// Confine puts the agent in a job object with a hard memory ceiling and a
// hard CPU cap (a share of one core, as the systemd unit's CPUQuota), so
// a fault in the agent's own accounting cannot take more than Windows
// allows it (D118-6).
func Confine(memoryMB int, cpuPercent float64) error {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("job object: %w", err)
	}
	var ext windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	ext.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	ext.ProcessMemoryLimit = uintptr(memoryMB) << 20
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&ext)), uint32(unsafe.Sizeof(ext))); err != nil {
		windows.CloseHandle(h)
		return fmt.Errorf("job memory limit: %w", err)
	}
	// CpuRate is hundredths of a percent of the whole machine.
	rate := uint32(cpuPercent * 100 / float64(runtime.NumCPU()))
	if rate < 1 {
		rate = 1
	}
	cr := jobobjectCPURateControl{ControlFlags: jobCPURateControlEnable | jobCPURateControlHardCap, CPURate: rate}
	if _, err := windows.SetInformationJobObject(h, jobObjectCPURateControlInformation, uintptr(unsafe.Pointer(&cr)), uint32(unsafe.Sizeof(cr))); err != nil {
		windows.CloseHandle(h)
		return fmt.Errorf("job CPU cap: %w", err)
	}
	if err := windows.AssignProcessToJobObject(h, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(h)
		return fmt.Errorf("joining the job: %w", err)
	}
	job = h
	return nil
}
