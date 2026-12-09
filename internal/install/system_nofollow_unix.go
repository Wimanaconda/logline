// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package install

import (
	"os"
	"syscall"
)

// openNoFollow opens path for its descriptor alone, failing on a link at
// the end of the path (and not waiting on a FIFO).
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- opened without following a link at its end, and without waiting on a FIFO
}
