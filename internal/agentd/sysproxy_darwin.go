// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"os/exec"
	"time"
)

// readSystemProxy reads macOS's system configuration with scutil, as a
// launchd daemon sees it (D-PX-18).
func readSystemProxy() (SystemProxy, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return SystemProxy{Source: "scutil"}, err
	}
	return parseScutil(string(out)), nil
}
