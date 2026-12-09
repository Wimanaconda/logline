// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !darwin

package agentd

import "os"

// readSystemProxy is Linux's machine proxy as a service sees it (D-PX-18):
// the proxy variables of the service's environment (a systemd drop-in's
// Environment= lines), else those of /etc/environment, which a service
// does not otherwise read.
func readSystemProxy() (SystemProxy, error) {
	return linuxSystemProxy(os.Getenv, "/etc/environment")
}
