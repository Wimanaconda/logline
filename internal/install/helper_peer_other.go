// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package install

import (
	"errors"
	"net"
)

// socketPeer has no peer credentials to read where the helper does not
// run (it is a systemd service on Linux): every peer is refused.
func socketPeer(net.Conn) (uid, pid int, err error) {
	return -1, 0, errors.New("peer credentials are read on Linux only")
}
