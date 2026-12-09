// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package agentd

// Confine puts the agent under the operating system's own hard limits.
// On Linux the systemd unit (or OpenRC) sets them, and on macOS launchd,
// so the agent sets none itself.
func Confine(memoryMB int, cpuPercent float64) error { return nil }
