// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import "golang.org/x/sys/unix"

// LowerPriority puts the agent at nice 10.
func LowerPriority() error {
	return unix.Setpriority(unix.PRIO_PROCESS, 0, 10)
}
