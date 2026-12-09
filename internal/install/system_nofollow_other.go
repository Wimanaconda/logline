// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package install

import "os"

// openNoFollow opens path; only Linux installs, so elsewhere it is a plain
// open for the builds and the tests.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- the builds for development and the tests; Linux opens without following a link
}
