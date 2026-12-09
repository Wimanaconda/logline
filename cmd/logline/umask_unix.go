// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "golang.org/x/sys/unix"

// systemUmask sets the process umask to 022 for the commands that make
// system folders and files (install, upgrade, restore) and answers the
// one it replaced. Those commands give every secret an explicit mode, but
// many folders and public files take their mode from os.MkdirAll and
// os.WriteFile, where a stricter umask inherited from the shell (077 from
// the one-line install script before logline-website#117, 027 on a
// hardened host) made /opt/logline root-only and ClickHouse could not
// start. A umask only removes bits, so 022 never widens an explicit mode.
func systemUmask() (previous int) {
	return unix.Umask(0o022)
}
