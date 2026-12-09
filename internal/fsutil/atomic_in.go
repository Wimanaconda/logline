// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// WriteAtomicIn is WriteAtomic inside an os.Root, for root writing in a
// directory another account owns (Vector's configuration, F-417-11): the
// temporary file is made new beside name (O_EXCL: never through
// something already there), given mode and, when root writes, the
// directory's owner and group through its descriptor, then renamed over
// name inside r, which replaces a link there rather than writing where
// it leads. Nothing outside r is opened.
func WriteAtomicIn(r *os.Root, name string, data []byte, mode os.FileMode) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+"."+hex.EncodeToString(rnd[:]))
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		f.Close()
		_ = r.Remove(tmp) // best effort: the temporary file of a write that failed
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if dir, err := r.Stat(filepath.Dir(name)); err != nil {
		return fail(err)
	} else if err := matchDirOwnerFile(f, dir); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = r.Remove(tmp) // best effort: as above
		return err
	}
	if err := renameIn(r, tmp, name); err != nil {
		_ = r.Remove(tmp) // best effort: as above
		return err
	}
	return nil
}

// renameIn is rename inside a root, tried again for a moment on Windows
// as rename is.
func renameIn(r *os.Root, from, to string) error {
	err := r.Rename(from, to)
	if runtime.GOOS != "windows" {
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	for busy(err) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		err = r.Rename(from, to)
	}
	return err
}
