// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Staging is the directory releases wait in before they run: root's,
// under the data directory (/var/lib/logline/upgrades). Each release is
// a directory named by its version holding the engine binary, readable
// and runnable by root alone, and release.json, the manifest and how the
// release came, which anyone on the host may read (the engine lists the
// staged releases from it). Nothing but root writes here; a release is
// written beside its final place, verified, and only then moved in.
type Staging struct {
	Dir string
}

// Staged is a release in the staging directory: release.json.
type Staged struct {
	Manifest Manifest  `json:"manifest"`
	Arch     string    `json:"arch"`
	File     string    `json:"file"` // the manifest's file this binary is, logline-linux-<arch>
	SHA256   string    `json:"sha256"`
	Size     int64     `json:"size"`
	At       time.Time `json:"staged"`
	// Source says how it came: "logline.cloud", or "upload <name>".
	Source string `json:"source"`
	Actor  string `json:"actor,omitempty"`
	// Binary is the staged binary's path; not stored.
	Binary string `json:"-"`
}

const (
	recordName = "release.json"
	binaryName = "logline"
)

// Path is a version's directory.
func (s Staging) Path(version string) string { return filepath.Join(s.Dir, version) }

// Binary is a version's staged binary.
func (s Staging) Binary(version string) string { return filepath.Join(s.Dir, version, binaryName) }

// Temp makes a root-only file in the staging directory for a release
// being unpacked; the caller removes it.
func (s Staging) Temp() (*os.File, error) {
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return nil, err
	}
	return os.CreateTemp(s.Dir, ".incoming-*")
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // cannot fail: crypto/rand never returns an error on the supported systems
	return hex.EncodeToString(b)
}

// Put verifies the manifest, copies the binary for arch from src into
// the staging directory as that version, checking its SHA-256 against
// the manifest's sum on the way, and records it. A release staged
// before under the same version is replaced only once the new copy
// verified.
func (s Staging) Put(src io.Reader, m Manifest, arch, source, actor string, now time.Time) (Staged, error) {
	if err := m.Verify(); err != nil {
		return Staged{}, err
	}
	want, ok := m.File(BinaryName(arch))
	if !ok {
		return Staged{}, fmt.Errorf("release %s has no %s: this host is %s", m.Version, BinaryName(arch), arch)
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return Staged{}, err
	}
	if err := os.Chmod(s.Dir, 0o755); err != nil {
		return Staged{}, err
	}
	tmp := filepath.Join(s.Dir, "."+m.Version+"-"+randHex(4))
	if err := os.Mkdir(tmp, 0o755); err != nil {
		return Staged{}, err
	}
	defer os.RemoveAll(tmp) // best effort: gone once moved, else the partial copy goes
	bin := filepath.Join(tmp, binaryName)
	f, err := os.OpenFile(bin, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G304 -- the binary in a new root-only staging directory, O_EXCL
	if err != nil {
		return Staged{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, MaxBinary+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Staged{}, err
	}
	if n > MaxBinary {
		return Staged{}, errors.New("the file is larger than a release's binary is")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != strings.ToLower(want.SHA256) {
		return Staged{}, &ChecksumError{Version: m.Version, Name: want.Name, Got: sum, Want: strings.ToLower(want.SHA256)}
	}
	rec := Staged{Manifest: m, Arch: arch, File: want.Name, SHA256: sum, Size: n, At: now.UTC(), Source: source, Actor: actor}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return Staged{}, err
	}
	if err := os.WriteFile(filepath.Join(tmp, recordName), append(data, '\n'), 0o644); err != nil {
		return Staged{}, err
	}
	final := s.Path(m.Version)
	if err := os.RemoveAll(final); err != nil {
		return Staged{}, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return Staged{}, err
	}
	rec.Binary = s.Binary(m.Version)
	return rec, nil
}

// Read reads a version's record without checking the binary: what the
// engine lists.
func (s Staging) Read(version string) (Staged, error) {
	if !ValidVersion(version) {
		return Staged{}, fmt.Errorf("%q is not a release version", version)
	}
	var rec Staged
	data, err := os.ReadFile(filepath.Join(s.Path(version), recordName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Staged{}, fmt.Errorf("release %s is not staged on this host", version)
		}
		return Staged{}, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return Staged{}, fmt.Errorf("%s: %w", filepath.Join(s.Path(version), recordName), err)
	}
	rec.Binary = s.Binary(version)
	return rec, nil
}

// Get reads a staged release and verifies it again, the manifest's
// signature and the binary's sum, right before it runs.
func (s Staging) Get(version string) (Staged, error) {
	rec, err := s.Read(version)
	if err != nil {
		return Staged{}, err
	}
	if rec.Manifest.Version != version {
		return Staged{}, fmt.Errorf("the record under %s is release %s", version, rec.Manifest.Version)
	}
	if err := rec.Manifest.Verify(); err != nil {
		return Staged{}, err
	}
	want, ok := rec.Manifest.File(rec.File)
	if !ok || strings.ToLower(want.SHA256) != rec.SHA256 {
		return Staged{}, fmt.Errorf("release %s's record names a file its manifest does not sign", version)
	}
	f, err := os.Open(rec.Binary)
	if err != nil {
		return Staged{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return Staged{}, err
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != rec.SHA256 {
		return Staged{}, fmt.Errorf("the staged binary of %s changed since it was staged (SHA-256 %s, signed %s); stage it again", version, sum, rec.SHA256)
	}
	return rec, nil
}

// List is every staged release, newest version first, read without
// checking the binaries.
func (s Staging) List() ([]Staged, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Staged
	for _, e := range entries {
		if !e.IsDir() || !ValidVersion(e.Name()) {
			continue
		}
		if rec, err := s.Read(e.Name()); err == nil {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return Less(out[j].Manifest.Version, out[i].Manifest.Version) })
	return out, nil
}

// Prune keeps the newest keep staged releases, and keepAlso whatever its
// place; the others are removed.
func (s Staging) Prune(keep int, keepAlso ...string) {
	list, err := s.List()
	if err != nil {
		return
	}
	kept := 0
	for _, r := range list {
		v := r.Manifest.Version
		protected := false
		for _, k := range keepAlso {
			if k == v {
				protected = true
			}
		}
		if protected {
			continue
		}
		kept++
		if kept > keep {
			os.RemoveAll(s.Path(v)) // best effort: a release left behind is pruned at the next staging
		}
	}
}

// Less orders release versions by their numbers, then a release before
// its pre-releases' suffixes compare as text ("1.4.0-rc.1" < "1.4.0").
func Less(a, b string) bool {
	na, sa := splitVersion(a)
	nb, sb := splitVersion(b)
	for i := 0; i < 3; i++ {
		if na[i] != nb[i] {
			return na[i] < nb[i]
		}
	}
	switch {
	case sa == sb:
		return false
	case sa == "":
		return false
	case sb == "":
		return true
	}
	return sa < sb
}

func splitVersion(v string) ([3]int, string) {
	var n [3]int
	v = strings.TrimPrefix(v, "v")
	suffix := ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v, suffix = v[:i], v[i+1:]
	}
	for i, p := range strings.SplitN(v, ".", 3) {
		x := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				break
			}
			x = x*10 + int(c-'0')
		}
		n[i] = x
	}
	return n, suffix
}

// OpenRegular opens a file another account could have placed (the
// engine's upload): a regular file, never a link, and the file opened is
// the one looked at. Each directory from base down to it is checked too.
func OpenRegular(base string, parts ...string) (*os.File, os.FileInfo, error) {
	cur := base
	for i, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, `/\`) {
			return nil, nil, fmt.Errorf("%q is not a name", p)
		}
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if err != nil {
			return nil, nil, err
		}
		last := i == len(parts)-1
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return nil, nil, fmt.Errorf("%s is a link", cur)
		case !last && !fi.IsDir():
			return nil, nil, fmt.Errorf("%s is not a directory", cur)
		case last && !fi.Mode().IsRegular():
			return nil, nil, fmt.Errorf("%s is not a regular file", cur)
		}
		if last {
			f, err := os.Open(cur) // #nosec G304 -- the last part, checked above with Lstat to be a regular file and no link
			if err != nil {
				return nil, nil, err
			}
			got, err := f.Stat()
			if err != nil || !os.SameFile(fi, got) {
				f.Close()
				return nil, nil, fmt.Errorf("%s changed while it was opened", cur)
			}
			return f, got, nil
		}
	}
	return nil, nil, errors.New("no file named")
}

// Unpacked is what an upload holds: the binary, and the manifest when
// the upload was a release tarball that carried one.
type Unpacked struct {
	Binary   io.Reader
	Manifest []byte
	// Kind is "binary" or "tarball".
	Kind string
}

// Unpack reads an upload: a bare Linux binary (ELF), or a gzipped tar
// that holds the binary for arch (logline-linux-<arch>, or logline) and,
// optionally, the release's manifest (release.json, or a name ending in
// .release.json). A tarball's binary is written to tmp, which the caller
// owns and removes.
func Unpack(f io.ReadSeeker, arch string, tmp *os.File) (Unpacked, error) {
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return Unpacked{}, fmt.Errorf("the upload is too short to be a release: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Unpacked{}, err
	}
	switch {
	case bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}):
		return Unpacked{Binary: f, Kind: "binary"}, nil
	case magic[0] == 0x1f && magic[1] == 0x8b:
	default:
		return Unpacked{}, errors.New("the upload is neither a Linux binary nor a .tar.gz: upload logline-linux-" + arch + " as the release lists it, or a tarball that holds it")
	}
	// Copied through io.LimitReader(MaxBinary) and 4 MiB; the upload is already capped and signed-checked later.
	// nosemgrep: logline-unbounded-decompression
	gz, err := gzip.NewReader(f)
	if err != nil {
		return Unpacked{}, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := Unpacked{Kind: "tarball"}
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Unpacked{}, fmt.Errorf("the tarball: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		base := path.Base(h.Name)
		switch {
		case !found && (base == BinaryName(arch) || base == binaryName):
			if tmp == nil {
				return Unpacked{}, errors.New("no place to unpack the tarball's binary")
			}
			if h.Size > MaxBinary {
				return Unpacked{}, fmt.Errorf("%s in the tarball is larger than a release's binary is", h.Name)
			}
			if _, err := io.Copy(tmp, io.LimitReader(tr, MaxBinary)); err != nil {
				return Unpacked{}, err
			}
			if _, err := tmp.Seek(0, io.SeekStart); err != nil {
				return Unpacked{}, err
			}
			found = true
		case out.Manifest == nil && (base == recordName || strings.HasSuffix(base, ".release.json")):
			data, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err != nil {
				return Unpacked{}, err
			}
			out.Manifest = data
		}
	}
	if !found {
		return Unpacked{}, fmt.Errorf("the tarball holds no %s", BinaryName(arch))
	}
	out.Binary = tmp
	return out, nil
}

// ParseManifest reads a manifest file as the site serves it, and
// verifies it.
func ParseManifest(data []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("the manifest is not a release manifest: %w", err)
	}
	if err := m.Verify(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}
