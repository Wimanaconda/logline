// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// Files is the data directory as it has always been: a document is the
// file of that name, written atomically, and its version is the file's
// modification time and size, which is what the stores compared before
// to notice a file something else rewrote (the CLI from a shell, a
// restore).
type Files struct {
	Dir string
	// readOnly is OpenFilesReadOnly's: reads inside an os.Root of Dir,
	// no writes.
	readOnly bool
}

// ErrReadOnly is a write to a store opened with OpenFilesReadOnly.
var ErrReadOnly = errors.New("the data directory is open for reading only")

// MaxReadOnlyDoc bounds one document read through OpenFilesReadOnly:
// the documents are configuration and state, kilobytes to megabytes.
const MaxReadOnlyDoc = 64 << 20

// OpenFilesReadOnly opens the data directory for reading alone, the way
// root reads a directory the engine's user writes (doctor, F-417-8,
// D417-26): every document inside an os.Root of dir, a regular file
// only (a link at the end of a name, a FIFO or a device is an error,
// never followed or waited on; a link on the way only while it stays
// inside dir), at most MaxReadOnlyDoc bytes; List does not walk into a
// link. Write and Remove return ErrReadOnly. Nothing is created: a
// missing directory reads as an empty store.
func OpenFilesReadOnly(dir string) *Files { return &Files{Dir: dir, readOnly: true} }

// root opens Dir for a read-only store's reads; nil, nil when it is
// missing.
func (f *Files) root() (*os.Root, error) {
	r, err := os.OpenRoot(f.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return r, err
}

// readConfined is Read for a read-only store.
func (f *Files) readConfined(name string) ([]byte, string, error) {
	r, err := f.root()
	if err != nil || r == nil {
		if err == nil {
			err = ErrNotFound
		}
		return nil, "", err
	}
	defer r.Close()
	rel := filepath.FromSlash(name)
	before, err := r.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	data, err := fsutil.ReadIn(r, rel, MaxReadOnlyDoc)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	return data, version(before), nil
}

// localDirs and localFiles are what lives in the data directory but is
// not tenant state: this host's own record (the audit log, the
// configuration history's repository), the rendered Vector
// configuration, ACME's account, and the files the installer and the
// engine write for doctor. List leaves them out, so Migrate does too.
var (
	localDirs  = map[string]bool{"audit": true, "config.git": true, "vector": true, "acme": true, "jobs": true}
	localFiles = map[string]bool{"config-git-status.json": true, "install-summary.json": true, "license-acceptance.json": true}
)

// privateDocs are written readable by the engine's user alone, as the
// stores wrote them: accounts and their hashes, sessions, API tokens,
// identity providers and the HEC tokens in inputs.json. The rest is
// group-readable, for the CLI run by a member of the engine's group.
func privateDoc(name string) bool {
	switch {
	case name == "users.json", name == "tokens.json", name == "sso.json", name == "inputs.json", strings.HasPrefix(name, "sessions/"),
		name == "agents.json", name == "agent-keys.json", // the agents' secret hashes, the keys' hashes
		name == "agent-ca.json": // the agents CA's private key
		return true
	}
	return false
}

// OpenFiles opens the data directory, creating it when missing.
func OpenFiles(dir string) (*Files, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("creating the data directory: %w", err)
	}
	return &Files{Dir: dir}, nil
}

func (f *Files) path(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	return filepath.Join(f.Dir, filepath.FromSlash(name)), nil
}

// version is a file's modification time and size, "" for none.
func version(st os.FileInfo) string {
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

func (f *Files) Read(name string) ([]byte, string, error) {
	path, err := f.path(name)
	if err != nil {
		return nil, "", err
	}
	if f.readOnly {
		return f.readConfined(name)
	}
	// The version must be the content's: stat, read, stat again, and
	// read again if the file moved under the read.
	for try := 0; ; try++ {
		before, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", ErrNotFound
		}
		if err != nil {
			return nil, "", err
		}
		data, err := fsutil.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", ErrNotFound
		}
		if err != nil {
			return nil, "", err
		}
		after, err := os.Stat(path)
		if err == nil && version(after) == version(before) || try == 3 {
			return data, version(before), nil
		}
	}
}

func (f *Files) Stat(name string) (string, error) {
	path, err := f.path(name)
	if err != nil {
		return "", err
	}
	if f.readOnly {
		r, err := f.root()
		if err != nil || r == nil {
			return Absent, err
		}
		defer r.Close()
		st, err := r.Lstat(filepath.FromSlash(name))
		if errors.Is(err, fs.ErrNotExist) {
			return Absent, nil
		}
		if err != nil {
			return "", err
		}
		return version(st), nil
	}
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Absent, nil
	}
	if err != nil {
		return "", err
	}
	return version(st), nil
}

func (f *Files) Write(name string, data []byte, expect string) (string, error) {
	path, err := f.path(name)
	if err != nil {
		return "", err
	}
	if f.readOnly {
		return "", fmt.Errorf("%s: %w", name, ErrReadOnly)
	}
	if expect != Any {
		cur, err := f.Stat(name)
		if err != nil {
			return "", err
		}
		if cur != expect {
			return "", fmt.Errorf("%s: %w", name, ErrConflict)
		}
	}
	if err := fsutil.MkdirAllOwned(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	mode := os.FileMode(0o640)
	if privateDoc(name) {
		mode = 0o600
	}
	if err := fsutil.WriteAtomic(path, data, mode); err != nil {
		return "", err
	}
	return f.Stat(name)
}

func (f *Files) Remove(name string) error {
	path, err := f.path(name)
	if err != nil {
		return err
	}
	if f.readOnly {
		return fmt.Errorf("%s: %w", name, ErrReadOnly)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (f *Files) List(prefix string) ([]string, error) {
	var names []string
	visit := func(rel string, d fs.DirEntry) error {
		if d.IsDir() {
			if localDirs[rel] || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		// Temporary files of an atomic write in progress, and what is
		// not a document, are not listed.
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") || localFiles[rel] || ValidName(rel) != nil {
			return nil
		}
		if strings.HasPrefix(rel, prefix) {
			names = append(names, rel)
		}
		return nil
	}
	var err error
	if f.readOnly {
		// Through the root's file system: a link is a link, never walked.
		var r *os.Root
		if r, err = f.root(); err != nil || r == nil {
			return nil, err
		}
		defer r.Close()
		err = fs.WalkDir(r.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if rel == "." {
				return nil
			}
			return visit(rel, d)
		})
	} else {
		err = filepath.WalkDir(f.Dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if path == f.Dir && errors.Is(err, fs.ErrNotExist) {
					return filepath.SkipAll
				}
				return err
			}
			rel, rerr := filepath.Rel(f.Dir, path)
			if rerr != nil || rel == "." {
				return nil
			}
			return visit(filepath.ToSlash(rel), d)
		})
	}
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func (f *Files) Close() error { return nil }
