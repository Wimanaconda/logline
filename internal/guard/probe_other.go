// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package guard

import "errors"

// statFS is only implemented for Linux, the one platform Logline
// installs on; elsewhere a path reads as an error and the guard has
// nothing to act on.
func statFS(path string) (key string, total, used, avail int64, err error) {
	return "", 0, 0, 0, errors.New("not supported on this platform")
}
