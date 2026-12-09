// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package backup

import (
	"io/fs"
	"os"
)

func ownerNames(info fs.FileInfo) (string, string) { return "", "" }

func openRegular(path string) (*os.File, fs.FileInfo, bool, error) {
	f, err := os.Open(path) // #nosec G304 -- a file of the backup being made, on a development build
	if err != nil {
		return nil, nil, false, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, false, err
	}
	return f, info, true, nil
}
