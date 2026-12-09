// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The helper builds the bundle as root, and some parts live where the
// engine's user writes (the engine's data directory: the Vector
// configuration, the configuration history's status files). os.ReadFile
// follows a link, so a link planted there would have root read any file
// on the host into a bundle the engine then reads. Every part is read
// through readPart instead.

// maxPart bounds one part: the files a bundle carries are configuration
// and status, kilobytes; anything far larger is not one of them.
const maxPart = 64 << 20

// errNotRegular is a part that is a link, a directory, a device or a
// FIFO rather than a file: recorded as a miss, never read.
var errNotRegular = errors.New("not a regular file")

// readPart reads one part of the bundle: a regular file only, opened
// inside a root it cannot leave (the engine's data directory for a file
// in it, else the directory that holds it), so a link at the end of the
// path is refused and one on the way is followed only while it stays
// inside; opened without blocking, so a FIFO swapped in cannot hold the
// helper; and the file opened must be the one looked at.
func readPart(engineData, path string) ([]byte, error) {
	root := filepath.Dir(path)
	if within(engineData, path) {
		root = engineData
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	st, err := r.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := r.OpenFile(rel, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fst.Mode().IsRegular() || !os.SameFile(st, fst) {
		return nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPart+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPart {
		return nil, fmt.Errorf("larger than %d MiB", maxPart>>20)
	}
	return data, nil
}

// within says whether path is below dir.
func within(dir, path string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
