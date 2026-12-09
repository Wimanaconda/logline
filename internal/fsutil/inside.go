// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrNotRegular is a file that is a link, a directory, a device or a
// FIFO rather than a regular file: ReadInside reads none of them.
var ErrNotRegular = errors.New("not a regular file")

// ErrTooLarge is a file over the size ReadInside was given.
var ErrTooLarge = errors.New("larger than the size read")

// ReadInside reads name, a path relative to dir, as root reads a file
// another account may write (doctor run as root, F-417-8): inside an
// os.Root of dir, so a link on the way is followed only while it stays
// inside dir; a regular file only, so a link at the end, a FIFO or a
// device is ErrNotRegular, never read; opened without blocking, so a FIFO
// swapped in cannot hold the reader; the file opened must be the one
// looked at; and at most max bytes (more is ErrTooLarge). A missing file
// is an error satisfying errors.Is(err, os.ErrNotExist).
func ReadInside(dir, name string, max int64) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, fmt.Errorf("%s is not inside %s", name, dir)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return ReadIn(r, name, max)
}

// ReadIn is ReadInside on a root already open.
func ReadIn(r *os.Root, name string, max int64) ([]byte, error) {
	st, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", name, ErrNotRegular)
	}
	f, err := r.OpenFile(name, os.O_RDONLY|nonBlock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fst.Mode().IsRegular() || !os.SameFile(st, fst) {
		return nil, fmt.Errorf("%s: %w", name, ErrNotRegular)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: %w (%d bytes)", name, ErrTooLarge, max)
	}
	return data, nil
}
