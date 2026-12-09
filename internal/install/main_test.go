// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"path"
	"path/filepath"
	"testing"
)

// TestMain moves the package's temporary directories out of /tmp when
// that is where they would be (Linux CI). A path target may not lie in
// a directory the nightly backup's unit sees as private (privateDirs),
// and these tests set targets, and rehearse installs, under t.TempDir;
// on such a host every one of them would be refused for its location
// alone. The home directory keeps the paths short enough for the
// sockets the tests open.
func TestMain(m *testing.M) {
	os.Exit(runOutsidePrivateDirs(m))
}

func runOutsidePrivateDirs(m *testing.M) int {
	tmp := filepath.ToSlash(os.TempDir())
	private := false
	for _, d := range privateDirs {
		if under(path.Clean(tmp), d) {
			private = true
		}
	}
	if !private {
		return m.Run()
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return m.Run()
	}
	dir, err := os.MkdirTemp(home, ".lt")
	if err != nil {
		return m.Run()
	}
	defer os.RemoveAll(dir)      // best effort: the tests' own files
	_ = os.Setenv("TMPDIR", dir) // best effort: os.TempDir reads it; a failure leaves /tmp, which the tests then report
	return m.Run()
}
