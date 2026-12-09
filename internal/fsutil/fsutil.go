// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package fsutil holds small file helpers shared by the stores.
package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// WriteAtomic writes a file so readers never see a partial write: the data
// goes to a temporary file in the same directory, which is then renamed
// over the target.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := matchDirOwner(tmpName, filepath.Dir(path)); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// rename replaces path with tmpName. On Windows a file another process
// or goroutine has open cannot be replaced ("Access is denied"), and a
// reader of a store file is open for a moment at most, so the rename is
// tried again for a short while there; elsewhere a rename over a file
// being read succeeds at once.
func rename(tmpName, path string) error {
	err := os.Rename(tmpName, path)
	if runtime.GOOS != "windows" {
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	for busy(err) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		err = os.Rename(tmpName, path)
	}
	return err
}

// ReadFile reads a file. On Windows a file being replaced by a rename
// (WriteAtomic) cannot be opened for that moment ("Access is denied"),
// so the open is tried again for a short while there, as rename does
// for a reader; elsewhere it is os.ReadFile.
func ReadFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the callers' own files; the helper's paths go through os.Root
	if runtime.GOOS != "windows" {
		return data, err
	}
	deadline := time.Now().Add(2 * time.Second)
	for busy(err) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		data, err = os.ReadFile(path) // #nosec G304 -- the callers' own files; the helper's paths go through os.Root
	}
	return data, err
}

// errSharingViolation is Windows' ERROR_SHARING_VIOLATION: the file is
// open in a way that does not share what was asked for, as a file is for
// the moment a rename replaces it.
const errSharingViolation = syscall.Errno(32)

// busy reports whether a Windows open or rename failed only because
// another handle has the file for a moment: "Access is denied" or a
// sharing violation. It is asked on Windows alone.
func busy(err error) bool {
	if errors.Is(err, fs.ErrPermission) {
		return true
	}
	var en syscall.Errno
	return errors.As(err, &en) && en == errSharingViolation
}

// MatchDirOwner makes a file or directory written by root belong to
// dir's owner and group; it does nothing when not root or when dir is
// root's own.
func MatchDirOwner(path, dir string) error { return matchDirOwner(path, dir) }

// MkdirAllOwned is os.MkdirAll for a directory under base: each
// directory it makes takes its parent's owner and group when root makes
// it, as a file written by root does, so a root command that writes a
// new document does not leave a directory the engine, running
// unprivileged, can no longer open (or list, which every reader of the
// state store does).
func MkdirAllOwned(path string, perm os.FileMode) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	parent := filepath.Dir(path)
	if parent != path {
		if err := MkdirAllOwned(parent, perm); err != nil {
			return err
		}
	}
	if err := os.Mkdir(path, perm); err != nil {
		if os.IsExist(err) {
			return nil
		}
		return err
	}
	return matchDirOwner(path, parent)
}
