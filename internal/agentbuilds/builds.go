// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package agentbuilds holds the collection agent's builds the engine
// offers for download and for upgrades (docs/AGENT.md, D118-1): one
// gzipped build per platform with a manifest of versions, sizes and
// SHA-256 sums. A release embeds them in the engine (the agents build
// tag, filled by cmd/mkagents); LOGLINE_AGENT_DIR serves them from a
// directory of the same layout instead; an engine with neither offers
// none and says so.
package agentbuilds

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// ManifestFile is the manifest's name in the directory.
const ManifestFile = "manifest.json"

// Platforms are the systems and architectures an agent is built for.
var Platforms = [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}, {"darwin", "amd64"}, {"darwin", "arm64"}}

// Build is one platform's agent.
type Build struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	File    string `json:"file"`     // the gzipped program, in the directory
	Size    int64  `json:"size"`     // of the gzipped file
	RawSize int64  `json:"raw_size"` // of the program
	SHA256  string `json:"sha256"`   // of the program
	// Signature is the release key's signature over the build's system,
	// architecture, version and SHA-256 (releasekey.AgentBuildText),
	// base64: mkagents writes it beside the build as <file>.sig when it
	// has the key; "" for a build made without it (D-SEC-5).
	Signature string `json:"signature,omitempty"`
}

// SigSuffix names a build's signature file beside it.
const SigSuffix = ".sig"

// Manifest lists the builds.
type Manifest struct {
	Version string  `json:"version"`
	Builds  []Build `json:"builds"`
}

// Set is the builds an engine has.
type Set struct {
	fsys     fs.FS
	source   string
	m        Manifest
	verified sync.Map // file -> error, nil once a build read whole and checked
}

// embedded is the release's builds (embed_agents.go), nil without the tag.
var embedded fs.FS

var (
	fileRe = regexp.MustCompile(`^logline-agent-[a-z0-9]+-[a-z0-9]+(\.exe)?\.gz$`)
	hexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Load opens the builds: dir when set (LOGLINE_AGENT_DIR), else the
// embedded ones, else an empty set. A manifest that does not check is an
// error, so a broken release is found at start, not at a download.
func Load(dir string) (*Set, error) {
	switch {
	case dir != "":
		return open(os.DirFS(dir), "the directory "+dir)
	case embedded != nil:
		return open(embedded, "this engine's release")
	}
	return &Set{source: ""}, nil
}

func open(fsys fs.FS, source string) (*Set, error) {
	b, err := fs.ReadFile(fsys, ManifestFile)
	if err != nil {
		return nil, fmt.Errorf("agent builds in %s: %w", source, err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("agent builds in %s: %s: %w", source, ManifestFile, err)
	}
	seen := map[string]bool{}
	for i, x := range m.Builds {
		key := x.OS + "/" + x.Arch
		known := false
		for _, p := range Platforms {
			known = known || (p[0] == x.OS && p[1] == x.Arch)
		}
		switch {
		case !known:
			return nil, fmt.Errorf("agent builds in %s: %s is not a platform the agent is built for", source, key)
		case seen[key]:
			return nil, fmt.Errorf("agent builds in %s: %s is there twice", source, key)
		case !fileRe.MatchString(x.File), !hexRe.MatchString(x.SHA256), x.Size <= 0, x.RawSize <= 0, x.Version == "":
			return nil, fmt.Errorf("agent builds in %s: the entry for %s is not complete", source, key)
		}
		fi, err := fs.Stat(fsys, x.File)
		if err != nil {
			return nil, fmt.Errorf("agent builds in %s: %w", source, err)
		}
		if fi.Size() != x.Size {
			return nil, fmt.Errorf("agent builds in %s: %s is %d bytes, the manifest says %d", source, x.File, fi.Size(), x.Size)
		}
		// The signature beside the build, when there is one; whether it
		// verifies is the agent's to judge, with its own key.
		if sig, err := fs.ReadFile(fsys, x.File+SigSuffix); err == nil {
			s := strings.TrimSpace(string(sig))
			if len(s) > 200 || strings.ContainsAny(s, " \t\r\n") {
				return nil, fmt.Errorf("agent builds in %s: %s%s is not a signature", source, x.File, SigSuffix)
			}
			m.Builds[i].Signature = s
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("agent builds in %s: %w", source, err)
		}
		seen[key] = true
	}
	// In the order of Platforms: Linux, Windows, macOS.
	rank := func(b Build) int {
		for i, p := range Platforms {
			if p[0] == b.OS && p[1] == b.Arch {
				return i
			}
		}
		return len(Platforms)
	}
	sort.Slice(m.Builds, func(i, j int) bool { return rank(m.Builds[i]) < rank(m.Builds[j]) })
	return &Set{fsys: fsys, source: source, m: m}, nil
}

// Source says where the builds come from; "" when there are none.
func (s *Set) Source() string {
	if s == nil {
		return ""
	}
	return s.source
}

// List is every build.
func (s *Set) List() []Build {
	if s == nil {
		return nil
	}
	return append([]Build(nil), s.m.Builds...)
}

// Find is the build for a platform.
func (s *Set) Find(goos, arch string) (Build, bool) {
	if s == nil {
		return Build{}, false
	}
	for _, b := range s.m.Builds {
		if b.OS == goos && b.Arch == arch {
			return b, true
		}
	}
	return Build{}, false
}

// ErrChecksum is a build whose bytes are not the manifest's.
var ErrChecksum = errors.New("the agent build does not match its manifest")

// Open reads a build's program, uncompressed. The reader fails at its end
// with ErrChecksum when the size or the SHA-256 is not the manifest's, so
// nothing that passes on a damaged build looks complete.
func (s *Set) Open(b Build) (io.ReadCloser, error) {
	f, err := s.fsys.Open(b.File)
	if err != nil {
		return nil, err
	}
	// checked.Read stops at the manifest's RawSize.
	// nosemgrep: logline-unbounded-decompression
	zr, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", b.File, err)
	}
	return &checked{f: f, zr: zr, h: sha256.New(), want: b}, nil
}

type checked struct {
	f    fs.File
	zr   *gzip.Reader
	h    hash.Hash
	n    int64
	want Build
}

func (c *checked) Read(p []byte) (int, error) {
	n, err := c.zr.Read(p)
	c.h.Write(p[:n]) // cannot fail: a hash takes every write
	c.n += int64(n)
	if c.n > c.want.RawSize {
		return n, ErrChecksum
	}
	if err == io.EOF && (c.n != c.want.RawSize || hex.EncodeToString(c.h.Sum(nil)) != c.want.SHA256) {
		return n, ErrChecksum
	}
	return n, err
}

func (c *checked) Close() error {
	c.zr.Close() // best effort: the file's close is the one that matters
	return c.f.Close()
}

// Verify reads a build whole and checks it against the manifest, once;
// a download is checked before its first byte goes out.
func (s *Set) Verify(b Build) error {
	if v, ok := s.verified.Load(b.File); ok {
		err, _ := v.(error)
		return err
	}
	r, err := s.Open(b)
	if err == nil {
		_, err = io.Copy(io.Discard, r)
		r.Close() // best effort: read to the end already
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", b.File, err)
	}
	s.verified.Store(b.File, err)
	return err
}

// FileName is a program's name on its system.
func FileName(goos string) string {
	if goos == "windows" {
		return "logline-agent.exe"
	}
	return "logline-agent"
}
