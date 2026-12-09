// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/Wimanaconda/logline/internal/s3"
	"github.com/Wimanaconda/logline/internal/sftp"
)

// store is what the copy, the listing, the fetch and the retention need
// of a backup target, whatever kind it is. Keys are slash-separated and
// relative to the target's root (the bucket prefix, the directory):
// <name>.tar.gz for the archive and <name>/clickhouse/<path> for each
// file of the ClickHouse part. Every kind writes an object completely
// and checks it before it is visible under its key, so a copy that was
// cut short is never mistaken for a backup.
type store interface {
	Put(ctx context.Context, key string, body io.Reader, size int64, sha256Hex string) error
	// Head is the stored object's size; errStoreNotFound when there is none.
	Head(ctx context.Context, key string) (int64, error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	// Delete removes an object; one already gone is not an error.
	Delete(ctx context.Context, key string) error
	// List returns every object whose key starts with prefix, sorted by key.
	List(ctx context.Context, prefix string) ([]storeObject, error)
	Close() error
}

// storeObject is one stored object.
type storeObject struct {
	Key  string
	Size int64
}

// errStoreNotFound says the object is not in the store.
var errStoreNotFound = errors.New("not found")

// partialSuffix marks an object still being written by the path and
// sftp kinds; listings leave such files out.
const partialSuffix = ".partial"

// relKey checks a key stays under the root and returns it cleaned.
func relKey(key string) (string, error) {
	clean := path.Clean("/" + key)
	if clean == "/" {
		return "", fmt.Errorf("empty object key")
	}
	return clean[1:], nil
}

// s3Store is the bucket.
type s3Store struct{ c *s3.Client }

func (s s3Store) key(k string) string { return s.c.Config().Key(k) }

func (s s3Store) Put(ctx context.Context, key string, body io.Reader, size int64, sha string) error {
	_, err := s.c.Put(ctx, s.key(key), body, size, sha)
	return err
}

func (s s3Store) Head(ctx context.Context, key string) (int64, error) {
	o, err := s.c.Head(ctx, s.key(key))
	if errors.Is(err, s3.ErrNotFound) {
		return 0, fmt.Errorf("%w: %w", errStoreNotFound, err)
	}
	if err != nil {
		return 0, err
	}
	return o.Size, nil
}

func (s s3Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, _, err := s.c.Get(ctx, s.key(key))
	if errors.Is(err, s3.ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", errStoreNotFound, err)
	}
	return rc, err
}

func (s s3Store) Delete(ctx context.Context, key string) error { return s.c.Delete(ctx, s.key(key)) }

func (s s3Store) List(ctx context.Context, prefix string) ([]storeObject, error) {
	root := s.key("")
	objs, err := s.c.List(ctx, s.key(prefix))
	if err != nil {
		return nil, err
	}
	out := make([]storeObject, 0, len(objs))
	for _, o := range objs {
		out = append(out, storeObject{Key: strings.TrimPrefix(o.Key, root), Size: o.Size})
	}
	return out, nil
}

func (s s3Store) Close() error { return nil }

// pathStore is a directory on this host: a mounted share or a second
// disk. Objects are files under it, root 0600 in directories 0700,
// written next to their final name and renamed into place once the
// checksum matches.
type pathStore struct{ dir string }

// readOnlyTarget says what a read-only file system at a path target
// means: inside the nightly backup's sandbox, that the unit's drop-in
// did not open the directory (it is missing, or the share was mounted
// after the run started); anywhere, how to check it.
func readOnlyTarget(dir string, err error) error {
	if !errors.Is(err, errReadOnlyFS) {
		return err
	}
	if InBackupUnit() {
		return fmt.Errorf("%w: the backup's sandbox may not write %s; its drop-in is missing, or the share was not mounted when the run started. `sudo logline backup target test` writes the drop-in and checks the target inside the same sandbox", err, dir)
	}
	return fmt.Errorf("%w: %s is mounted read-only", err, dir)
}

func (s pathStore) path(key string) (string, error) {
	rel, err := relKey(key)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.dir, filepath.FromSlash(rel)), nil
}

func (s pathStore) Put(ctx context.Context, key string, body io.Reader, size int64, sha string) (err error) {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if st, err := os.Stat(s.dir); err != nil || !st.IsDir() {
		return fmt.Errorf("the target directory %s is gone (is the share mounted?)", s.dir)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return readOnlyTarget(s.dir, err)
	}
	tmp := p + partialSuffix
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- the store's own file under the backup directory
	if err != nil {
		return readOnlyTarget(s.dir, err)
	}
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%s: wrote %d bytes, %d were expected", key, n, size)
	}
	if sha != "" && hex.EncodeToString(h.Sum(nil)) != sha {
		return fmt.Errorf("%s: the written file's checksum does not match", key)
	}
	return os.Rename(tmp, p)
}

func (s pathStore) Head(ctx context.Context, key string) (int64, error) {
	p, err := s.path(key)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, errStoreNotFound
	}
	if err != nil {
		return 0, err
	}
	if st.IsDir() {
		return 0, fmt.Errorf("%s is a directory", key)
	}
	return st.Size(), nil
}

func (s pathStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	p, err := s.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p) // #nosec G304 -- the store's own file under the backup directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", errStoreNotFound, err)
	}
	return f, err
}

func (s pathStore) Delete(ctx context.Context, key string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Directories left empty go too, up to the root.
	for d := filepath.Dir(p); d != s.dir && strings.HasPrefix(d, s.dir); d = filepath.Dir(d) {
		if os.Remove(d) != nil {
			break // not empty, or gone already
		}
	}
	return nil
}

func (s pathStore) List(ctx context.Context, prefix string) ([]storeObject, error) {
	var out []storeObject
	err := filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == s.dir {
				return err
			}
			return nil // a file that vanished mid-walk is not in the listing
		}
		if !d.Type().IsRegular() || strings.HasSuffix(p, partialSuffix) {
			return nil
		}
		rel, err := filepath.Rel(s.dir, p)
		if err != nil {
			return nil
		}
		key := filepath.ToSlash(rel)
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		out = append(out, storeObject{Key: key, Size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s pathStore) Close() error { return nil }

// sftpStore is a directory on another host, reached over SFTP; one
// connection serves every worker of a copy.
type sftpStore struct {
	cfg sftp.Config
	dir string

	mu sync.Mutex
	c  *sftp.Client
}

func (s *sftpStore) client(ctx context.Context) (*sftp.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == nil {
		c, err := sftp.Dial(ctx, s.cfg)
		if err != nil {
			return nil, err
		}
		s.c = c
	}
	return s.c, nil
}

func (s *sftpStore) path(key string) (string, error) {
	rel, err := relKey(key)
	if err != nil {
		return "", err
	}
	if s.dir == "" || s.dir == "." {
		return rel, nil
	}
	return path.Join(s.dir, rel), nil
}

func (s *sftpStore) Put(ctx context.Context, key string, body io.Reader, size int64, sha string) (err error) {
	c, err := s.client(ctx)
	if err != nil {
		return err
	}
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := c.MkdirAll(ctx, path.Dir(p)); err != nil {
		return err
	}
	tmp := p + partialSuffix
	f, err := c.Create(ctx, tmp)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			c.Remove(ctx, tmp) // best effort: a leftover .partial is skipped by listings and overwritten next time
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%s: wrote %d bytes, %d were expected", key, n, size)
	}
	if sha != "" && hex.EncodeToString(h.Sum(nil)) != sha {
		return fmt.Errorf("%s: the written file's checksum does not match", key)
	}
	if a, err := c.Stat(ctx, tmp); err != nil {
		return fmt.Errorf("%s did not read back: %w", key, err)
	} else if a.Flags&0x01 != 0 && a.Size != uint64(size) {
		return fmt.Errorf("%s: the host holds %d bytes, %d were sent", key, a.Size, size)
	}
	if _, err := c.Stat(ctx, p); err == nil {
		if err := c.Remove(ctx, p); err != nil {
			return err
		}
	}
	return c.Rename(ctx, tmp, p)
}

func (s *sftpStore) Head(ctx context.Context, key string) (int64, error) {
	c, err := s.client(ctx)
	if err != nil {
		return 0, err
	}
	p, err := s.path(key)
	if err != nil {
		return 0, err
	}
	a, err := c.Stat(ctx, p)
	if errors.Is(err, sftp.ErrNotFound) {
		return 0, errStoreNotFound
	}
	if err != nil {
		return 0, err
	}
	if a.IsDir() {
		return 0, fmt.Errorf("%s is a directory", key)
	}
	return int64(a.Size), nil
}

func (s *sftpStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	c, err := s.client(ctx)
	if err != nil {
		return nil, err
	}
	p, err := s.path(key)
	if err != nil {
		return nil, err
	}
	f, err := c.Open(ctx, p)
	if errors.Is(err, sftp.ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", errStoreNotFound, err)
	}
	return f, err
}

func (s *sftpStore) Delete(ctx context.Context, key string) error {
	c, err := s.client(ctx)
	if err != nil {
		return err
	}
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := c.Remove(ctx, p); err != nil && !errors.Is(err, sftp.ErrNotFound) {
		return err
	}
	root := path.Clean(s.dir)
	for d := path.Dir(p); d != root && d != "." && d != "/" && strings.HasPrefix(d, root); d = path.Dir(d) {
		if c.Rmdir(ctx, d) != nil {
			break // not empty, or gone already
		}
	}
	return nil
}

func (s *sftpStore) List(ctx context.Context, prefix string) ([]storeObject, error) {
	c, err := s.client(ctx)
	if err != nil {
		return nil, err
	}
	var out []storeObject
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		entries, err := c.ReadDir(ctx, dir)
		if err != nil {
			if errors.Is(err, sftp.ErrNotFound) && rel == "" {
				return nil // the directory is not made until the first copy
			}
			return err
		}
		for _, e := range entries {
			key := e.Name
			if rel != "" {
				key = rel + "/" + e.Name
			}
			if e.Attrs.IsDir() {
				if err := walk(path.Join(dir, e.Name), key); err != nil {
					return err
				}
				continue
			}
			if strings.HasSuffix(e.Name, partialSuffix) || !strings.HasPrefix(key, prefix) {
				continue
			}
			out = append(out, storeObject{Key: key, Size: int64(e.Attrs.Size)})
		}
		return nil
	}
	root := s.dir
	if root == "" {
		root = "."
	}
	if err := walk(root, ""); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *sftpStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == nil {
		return nil
	}
	err := s.c.Close()
	s.c = nil
	return err
}
