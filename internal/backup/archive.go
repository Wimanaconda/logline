// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package backup is the archive format behind `logline backup` and
// `logline restore`: a gzip-compressed tar of named directory trees with a
// manifest of every entry's size, mode, owner and SHA-256 as its last
// member.
//
// Reading is the careful half. An archive is verified completely before
// anything is written: entry names are relative, inside a known tree and
// free of `..`; only regular files and directories are accepted (no
// symlinks, hard links or devices); every entry matches the manifest and
// the manifest matches every entry. Extraction then goes into fresh,
// empty staging directories and re-checks each hash as it writes, so an
// archive that changes between the two passes is still caught before the
// caller swaps the staging directories into place.
package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FormatVersion is written into every manifest; a reader refuses others.
const FormatVersion = 1

// ManifestName is the archive member that carries the manifest.
const ManifestName = "MANIFEST.json"

// maxManifest bounds how much of the archive is read as JSON.
const maxManifest = 64 << 20

// Manifest describes one backup.
type Manifest struct {
	Format        int       `json:"format"`
	Name          string    `json:"name"`
	Created       time.Time `json:"created"`
	Host          string    `json:"host,omitempty"`
	EngineVersion string    `json:"engine_version,omitempty"`
	// Node and Cluster name the cluster node a backup was taken on
	// (docs/CLUSTER.md); empty for a single host.
	Node    string `json:"node,omitempty"`
	Cluster string `json:"cluster,omitempty"`
	// Shard is the data node's shard: the events table in the backup
	// holds that shard's events, so it is restored on a node of the same
	// shard. 0 for a single host and for backups from before shards.
	Shard      int         `json:"shard,omitempty"`
	Trees      []string    `json:"trees"` // top-level names, e.g. etc, engine
	Files      []File      `json:"files"`
	Skipped    []string    `json:"skipped,omitempty"` // symlinks and special files left out
	ClickHouse *ClickHouse `json:"clickhouse,omitempty"`
}

// File is one entry: a regular file or a directory.
type File struct {
	Path   string      `json:"path"` // slash-separated, relative, first element a tree name
	Dir    bool        `json:"dir,omitempty"`
	Size   int64       `json:"size,omitempty"`
	Mode   fs.FileMode `json:"mode"` // permission bits, plus ModeSetgid on directories
	Owner  string      `json:"owner,omitempty"`
	Group  string      `json:"group,omitempty"`
	SHA256 string      `json:"sha256,omitempty"`
}

// ClickHouse records the part of a backup that ClickHouse wrote to its
// own backups disk, with a checksum of every file so it can be verified
// before a restore. An increment holds what changed since Base, another
// backup on the same disk, and restores only with every backup in Chain
// present: the complete copy it all rests on, then each increment up to
// and including Base, oldest first.
type ClickHouse struct {
	Disk     string `json:"disk"`
	Backup   string `json:"backup"` // directory name on the disk
	Database string `json:"database"`
	Table    string `json:"table"`
	// Replicated says the table was a replica (ReplicatedMergeTree) when
	// it was backed up; a restore onto a single host creates the table
	// in the host's form first.
	Replicated bool     `json:"replicated,omitempty"`
	Rows       int64    `json:"rows"` // rows in the table when the backup started
	Files      []File   `json:"files"`
	Base       string   `json:"base,omitempty"`
	Chain      []string `json:"chain,omitempty"`
}

// Tree is a directory to archive under a top-level name.
type Tree struct {
	Name string // "etc", "engine"
	Dir  string
	// Exclude lists paths, relative to Dir and slash-separated, left out
	// with everything below them.
	Exclude []string
}

// Write archives the trees into w (gzip, tar) and appends the manifest,
// which it fills in. Symlinks and special files are not followed or
// stored; they are listed in m.Skipped. A file that grows while it is read
// (an append-only log) is stored at the size it had when it was listed.
func Write(w io.Writer, m *Manifest, trees []Tree) error {
	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	m.Format = FormatVersion
	m.Files = nil
	m.Trees = nil
	for _, t := range trees {
		if !validTreeName(t.Name) {
			return fmt.Errorf("bad tree name %q", t.Name)
		}
		m.Trees = append(m.Trees, t.Name)
		if err := writeTree(tw, m, t); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	hdr := &tar.Header{Name: ManifestName, Mode: 0o600, Size: int64(len(data)), ModTime: m.Created, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := tw.Write(data); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

func writeTree(tw *tar.Writer, m *Manifest, t Tree) error {
	excluded := map[string]bool{}
	for _, e := range t.Exclude {
		excluded[strings.Trim(e, "/")] = true
	}
	return filepath.WalkDir(t.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(t.Dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if excluded[rel] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := t.Name
		if rel != "." {
			name = t.Name + "/" + rel
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		owner, group := ownerNames(info)
		switch {
		case info.Mode().IsDir():
			f := File{Path: name, Dir: true, Mode: dirMode(info.Mode()), Owner: owner, Group: group}
			hdr := &tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: int64(tarMode(f.Mode)), Uname: owner, Gname: group, ModTime: info.ModTime(), Format: tar.FormatPAX}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			m.Files = append(m.Files, f)
			return nil
		case info.Mode().IsRegular():
			return writeFile(tw, m, p, name)
		default:
			m.Skipped = append(m.Skipped, name)
			return nil
		}
	})
}

func writeFile(tw *tar.Writer, m *Manifest, p, name string) error {
	f, info, ok, err := openRegular(p)
	if err != nil {
		return err
	}
	if !ok {
		m.Skipped = append(m.Skipped, name) // swapped for something else since it was listed
		return nil
	}
	defer f.Close()
	owner, group := ownerNames(info) // of the file actually read
	file := File{Path: name, Size: info.Size(), Mode: info.Mode().Perm(), Owner: owner, Group: group}
	hdr := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: int64(tarMode(file.Mode)), Size: file.Size, Uname: owner, Gname: group, ModTime: info.ModTime(), Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(tw, h), f, file.Size)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s shrank while it was read (%d of %d bytes); run the backup again", name, n, file.Size)
		}
		return err
	}
	file.SHA256 = hex.EncodeToString(h.Sum(nil))
	m.Files = append(m.Files, file)
	return nil
}

// HashTree lists every regular file and directory under dir with its
// size and SHA-256, for the ClickHouse part of a backup. Anything else (a
// symlink, a socket) is an error: ClickHouse writes neither.
func HashTree(dir string) ([]File, error) {
	var files []File
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case info.IsDir():
			files = append(files, File{Path: rel, Dir: true, Mode: dirMode(info.Mode())})
		case info.Mode().IsRegular():
			sum, n, err := hashFile(p)
			if err != nil {
				return err
			}
			files = append(files, File{Path: rel, Size: n, Mode: info.Mode().Perm(), SHA256: sum})
		default:
			return fmt.Errorf("%s: not a regular file or directory", p)
		}
		return nil
	})
	return files, err
}

// VerifyTree checks that dir holds exactly the files listed, with the
// same sizes and checksums, and nothing that is not a regular file or a
// directory.
func VerifyTree(dir string, want []File) error {
	if st, err := os.Lstat(dir); err != nil {
		return err
	} else if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	for _, f := range want {
		if err := validRelPath(f.Path); err != nil {
			return err
		}
	}
	have, err := HashTree(dir)
	if err != nil {
		return err
	}
	return compare(want, have, "")
}

func hashFile(p string) (string, int64, error) {
	f, _, ok, err := openRegular(p)
	if err != nil {
		return "", 0, err
	}
	if !ok {
		return "", 0, fmt.Errorf("%s: not a regular file", p)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// compare reports the first difference between two file lists.
func compare(want, have []File, where string) error {
	if where != "" {
		where = " in " + where
	}
	idx := map[string]File{}
	for _, f := range have {
		idx[f.Path] = f
	}
	seen := map[string]bool{}
	for _, w := range want {
		if seen[w.Path] {
			return fmt.Errorf("manifest lists %s twice", w.Path)
		}
		seen[w.Path] = true
		h, ok := idx[w.Path]
		switch {
		case !ok:
			return fmt.Errorf("%s is in the manifest but missing%s", w.Path, where)
		case h.Dir != w.Dir:
			return fmt.Errorf("%s: type differs from the manifest%s", w.Path, where)
		case !w.Dir && (h.Size != w.Size || h.SHA256 != w.SHA256):
			return fmt.Errorf("%s: checksum mismatch%s (the backup is damaged)", w.Path, where)
		}
	}
	for _, h := range have {
		if !seen[h.Path] {
			return fmt.Errorf("%s is not in the manifest%s", h.Path, where)
		}
	}
	return nil
}

// Verify reads a whole archive and checks it against its manifest without
// writing anything. trees lists the top-level names the caller accepts.
func Verify(r io.Reader, trees []string) (*Manifest, error) {
	m, _, err := scan(r, trees, nil)
	return m, err
}

// Extract verifies the archive again while writing it into staging
// directories, one per tree name; each must exist and be empty. A tree
// the manifest lists without a staging directory is read and checked
// like the others but written nowhere (a restore that leaves
// /etc/logline as it is). Modes are applied from the manifest (setuid,
// setgid on files and sticky bits are dropped). chown, when not nil, is
// called for every entry written with the owner and group names from
// the manifest, deepest first.
func Extract(r io.Reader, m *Manifest, staging map[string]string, chown func(path, owner, group string) error) error {
	trees := make([]string, 0, len(staging)+len(m.Trees))
	for name, dir := range staging {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return fmt.Errorf("staging directory %s is not empty", dir)
		}
		trees = append(trees, name)
	}
	for _, name := range m.Trees {
		if _, ok := staging[name]; !ok && validTreeName(name) {
			trees = append(trees, name)
		}
	}
	m2, written, err := scan(r, trees, staging)
	if err != nil {
		return err
	}
	if m2.Name != m.Name || len(m2.Files) != len(m.Files) {
		return errors.New("the archive changed since it was verified")
	}
	if err := compare(m.Files, m2.Files, "the archive"); err != nil {
		return fmt.Errorf("the archive changed since it was verified: %w", err)
	}
	// Deepest first, so a directory's mode cannot lock out its children.
	sort.Slice(written, func(a, b int) bool { return len(written[a].dest) > len(written[b].dest) })
	for _, w := range written {
		if chown != nil {
			if err := chown(w.dest, w.file.Owner, w.file.Group); err != nil {
				return fmt.Errorf("%s: %w", w.file.Path, err)
			}
		}
		mode := w.file.Mode.Perm()
		if w.file.Dir {
			mode = dirMode(w.file.Mode)
		}
		if err := os.Chmod(w.dest, mode); err != nil {
			return err
		}
	}
	return nil
}

// ReadFiles reads the regular entries that want selects from an archive
// into memory, each of at most max bytes (a larger one is an error), for
// a caller that must look inside a few small files before it extracts
// anything. It checks nothing else: Verify has, and Extract checks every
// hash again, so what was read here is what gets written.
func ReadFiles(r io.Reader, want func(name string) bool, max int64) (map[string][]byte, error) {
	// Bounded by what is kept: each selected entry is read through a limit of
	// max bytes, and the rest is discarded as it streams past.
	zr, err := gzip.NewReader(bufio.NewReader(r)) // nosemgrep: logline-unbounded-decompression
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	zr.Multistream(false)
	tr := tar.NewReader(zr)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		if hdr.Typeflag != tar.TypeReg || !want(name) {
			continue
		}
		if hdr.Size > max {
			return nil, fmt.Errorf("%s is %d bytes, more than the %d read to check it", name, hdr.Size, max)
		}
		data, err := io.ReadAll(io.LimitReader(tr, max+1))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if int64(len(data)) > max {
			return nil, fmt.Errorf("%s is more than the %d bytes read to check it", name, max)
		}
		out[name] = data
	}
}

type written struct {
	dest string
	file File
}

// scan reads the archive once. With staging nil it only verifies; with
// staging set it also writes each entry of a tree staging names below
// that tree's directory; the other trees are checked alone.
func scan(r io.Reader, trees []string, staging map[string]string) (*Manifest, []written, error) {
	allowed := map[string]bool{}
	for _, t := range trees {
		allowed[t] = true
	}
	br := bufio.NewReader(r) // a ByteReader, so gzip reads no further than its stream
	// A backup is as large as it is: each entry goes only where its tree allows, and its size and SHA-256 are compared with the manifest.
	// nosemgrep: logline-unbounded-decompression
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	zr.Multistream(false)
	tr := tar.NewReader(zr)
	var (
		have   []File
		seen   = map[string]bool{}
		m      *Manifest
		writes []written
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("reading the archive: %w", err)
		}
		if m != nil {
			return nil, nil, fmt.Errorf("entry %q after the manifest", hdr.Name)
		}
		if hdr.Name == ManifestName {
			if hdr.Typeflag != tar.TypeReg || hdr.Size > maxManifest {
				return nil, nil, errors.New("bad manifest entry")
			}
			m = &Manifest{}
			dec := json.NewDecoder(io.LimitReader(tr, maxManifest))
			dec.DisallowUnknownFields()
			if err := dec.Decode(m); err != nil {
				return nil, nil, fmt.Errorf("manifest: %w", err)
			}
			continue
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		if err := validEntry(name, allowed); err != nil {
			return nil, nil, err
		}
		if seen[name] {
			return nil, nil, fmt.Errorf("%s appears twice in the archive", name)
		}
		seen[name] = true
		f := File{Path: name, Owner: hdr.Uname, Group: hdr.Gname}
		switch hdr.Typeflag {
		case tar.TypeDir:
			f.Dir = true
			f.Mode = fromTarMode(hdr.Mode, true)
		case tar.TypeReg:
			f.Mode = fromTarMode(hdr.Mode, false)
			f.Size = hdr.Size
		default:
			return nil, nil, fmt.Errorf("%s: only regular files and directories are allowed in a backup (type %q)", name, hdr.Typeflag)
		}
		var dest string
		if tree, _, _ := strings.Cut(name, "/"); staging[tree] != "" {
			dest, err = stagingPath(staging, name)
			if err != nil {
				return nil, nil, err
			}
		}
		if f.Dir {
			if dest != "" {
				if err := os.Mkdir(dest, 0o700); err != nil && !os.IsExist(err) {
					return nil, nil, err
				}
				if st, err := os.Lstat(dest); err != nil || !st.IsDir() {
					return nil, nil, fmt.Errorf("%s: not a directory after creating it", dest)
				}
				writes = append(writes, written{dest, f})
			}
			have = append(have, f)
			continue
		}
		h := sha256.New()
		var sink io.Writer = h
		var out *os.File
		if dest != "" {
			// O_EXCL: never write through something already there.
			out, err = os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the restore's destination the caller builds under the data directory; O_EXCL never writes through what is there
			if err != nil {
				return nil, nil, err
			}
			sink = io.MultiWriter(h, out)
		}
		n, err := io.Copy(sink, tr) // #nosec G110 -- a backup archive: every entry's size and SHA-256 are checked against its manifest
		if out != nil {
			if cerr := out.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		if n != hdr.Size {
			return nil, nil, fmt.Errorf("%s: short entry", name)
		}
		f.SHA256 = hex.EncodeToString(h.Sum(nil))
		have = append(have, f)
		if dest != "" {
			writes = append(writes, written{dest, f})
		}
	}
	// Reading to EOF checked gzip's CRC; anything after the tar is not ours.
	if _, err := io.Copy(io.Discard, zr); err != nil { // #nosec G110 -- a backup archive: every entry's size and SHA-256 are checked against its manifest
		return nil, nil, fmt.Errorf("reading the archive: %w", err)
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("data after the end of the archive")
	}
	if m == nil {
		return nil, nil, errors.New("the archive has no manifest; it is not a Logline backup or it was cut short")
	}
	if m.Format != FormatVersion {
		return nil, nil, fmt.Errorf("backup format %d; this logline reads format %d", m.Format, FormatVersion)
	}
	for _, f := range m.Files {
		if err := validEntry(f.Path, allowed); err != nil {
			return nil, nil, fmt.Errorf("manifest: %w", err)
		}
	}
	if m.ClickHouse != nil {
		if err := validRelPath(m.ClickHouse.Backup); err != nil || strings.Contains(m.ClickHouse.Backup, "/") {
			return nil, nil, fmt.Errorf("manifest: bad ClickHouse backup name %q", m.ClickHouse.Backup)
		}
		for _, f := range m.ClickHouse.Files {
			if err := validRelPath(f.Path); err != nil {
				return nil, nil, fmt.Errorf("manifest: %w", err)
			}
		}
	}
	// Modes and owners in the tar headers must agree with the manifest too.
	byPath := map[string]File{}
	for _, f := range m.Files {
		byPath[f.Path] = f
	}
	for _, h := range have {
		if w, ok := byPath[h.Path]; ok && (w.Mode != h.Mode || w.Owner != h.Owner || w.Group != h.Group) {
			return nil, nil, fmt.Errorf("%s: mode or owner differs from the manifest", h.Path)
		}
	}
	if err := compare(m.Files, have, "the archive"); err != nil {
		return nil, nil, err
	}
	return m, writes, nil
}

// stagingPath maps an archive name onto its tree's staging directory and
// makes sure the result stays inside it.
func stagingPath(staging map[string]string, name string) (string, error) {
	tree, rest, _ := strings.Cut(name, "/")
	base, ok := staging[tree]
	if !ok {
		return "", fmt.Errorf("%s: no staging directory for %q", name, tree)
	}
	base = filepath.Clean(base)
	if rest == "" {
		return base, nil
	}
	dest := filepath.Join(base, filepath.FromSlash(rest))
	if !strings.HasPrefix(dest, base+string(filepath.Separator)) {
		return "", fmt.Errorf("%s escapes its directory", name)
	}
	return dest, nil
}

// validEntry accepts a relative, clean, slash-separated name whose first
// element is an allowed tree.
func validEntry(name string, allowed map[string]bool) error {
	if err := validRelPath(name); err != nil {
		return err
	}
	tree, _, _ := strings.Cut(name, "/")
	if !allowed[tree] {
		return fmt.Errorf("%s: outside the trees a backup may hold", name)
	}
	return nil
}

// validRelPath rejects absolute paths, `..`, empty or `.` elements,
// backslashes and NUL bytes.
func validRelPath(name string) error {
	switch {
	case name == "":
		return errors.New("empty path in the archive")
	case strings.ContainsAny(name, "\\\x00"):
		return fmt.Errorf("%q: backslash or NUL in a path", name)
	case strings.HasPrefix(name, "/") || filepath.IsAbs(name) || filepath.VolumeName(name) != "":
		return fmt.Errorf("%s: absolute path", name)
	}
	for _, el := range strings.Split(name, "/") {
		if el == "" || el == "." || el == ".." {
			return fmt.Errorf("%s: path traversal or empty element", name)
		}
	}
	if path.Clean(name) != name {
		return fmt.Errorf("%s: not a clean path", name)
	}
	return nil
}

func validTreeName(n string) bool {
	return n != "" && n != ManifestName && !strings.ContainsAny(n, "/\\.\x00")
}

// dirMode keeps a directory's permission bits and setgid (the installer
// uses it so files take the directory's group).
func dirMode(m fs.FileMode) fs.FileMode { return m.Perm() | m&fs.ModeSetgid }

// tarMode converts to the Unix bits a tar header carries.
func tarMode(m fs.FileMode) uint32 {
	bits := uint32(m.Perm())
	if m&fs.ModeSetgid != 0 {
		bits |= 0o2000
	}
	return bits
}

// fromTarMode keeps permission bits, and setgid on directories only.
func fromTarMode(mode int64, dir bool) fs.FileMode {
	m := fs.FileMode(mode) & fs.ModePerm
	if dir && mode&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	return m
}
