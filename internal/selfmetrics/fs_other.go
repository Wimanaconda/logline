// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package selfmetrics

import "errors"

// filesystem is only implemented for Linux, the one platform Logline
// installs on; elsewhere the disk events are left out.
func filesystem(path string) (free, total int64, dev string, err error) {
	return 0, 0, "", errors.New("not supported on this platform")
}
