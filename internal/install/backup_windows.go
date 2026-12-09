// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package install

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// errReadOnlyFS stands for the read-only file system error Windows does
// not have under that name; nothing returns it there.
var errReadOnlyFS = errors.New("read-only file system")

func lockFile(path string) (func(), error) { return func() {}, nil }

func rootOnly(info fs.FileInfo) error { return nil }

func appendNoFollow(dir, sub, name string, line []byte, mode uint32, uid, gid int) error {
	if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, sub, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, os.FileMode(mode)) // #nosec G304 -- a development build's stand-in for the backup's files
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(line)
	return err
}
