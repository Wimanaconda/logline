// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Limits on what a glob may visit, so a pattern like /** cannot walk the
// whole disk.
const (
	globMaxDepth   = 8
	globMaxEntries = 20000 // directory entries read per expansion
	globMaxMatches = 5000
)

// forbiddenRoot says whether a path is one the agent never reads from:
// the kernel's and the devices' pseudo file systems.
func forbiddenRoot(p string) bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return false
	}
	p = filepath.ToSlash(filepath.Clean(p))
	for _, root := range []string{"/proc", "/sys", "/dev", "/run/user"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

// expandGlob returns the regular files a pattern matches, sorted. ** in a
// segment of its own matches any number of directories, up to
// globMaxDepth; the rest is filepath.Match. It reports whether a limit cut
// the walk.
func expandGlob(pattern string) ([]string, bool) {
	pattern = filepath.Clean(pattern)
	if !strings.Contains(pattern, "**") {
		m, _ := filepath.Glob(pattern) // the pattern was checked when the configuration was
		return regularOnly(m), false
	}
	// Split at the first ** segment: a fixed root, then the rest.
	sep := string(filepath.Separator)
	parts := strings.Split(pattern, sep)
	i := 0
	for i < len(parts) && parts[i] != "**" {
		i++
	}
	root := strings.Join(parts[:i], sep)
	if root == "" {
		root = sep
	}
	rest := parts[i+1:]
	var roots []string
	if strings.ContainsAny(root, "*?[") {
		roots, _ = filepath.Glob(root) // cannot fail: the pattern was checked with the configuration
	} else {
		roots = []string{root}
	}
	w := &walker{rest: rest, seen: 0}
	for _, r := range roots {
		w.walk(r, 0)
	}
	sort.Strings(w.out)
	return regularOnly(w.out), w.cut
}

type walker struct {
	rest []string
	out  []string
	seen int
	cut  bool
}

func (w *walker) walk(dir string, depth int) {
	if w.cut || forbiddenRoot(dir) {
		return
	}
	// The rest of the pattern, from this directory.
	if m, _ := filepath.Glob(filepath.Join(append([]string{dir}, w.rest...)...)); len(m) > 0 { // cannot fail: likewise
		w.out = append(w.out, m...)
		if len(w.out) > globMaxMatches {
			w.cut = true
			return
		}
	}
	if depth >= globMaxDepth {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		w.seen++
		if w.seen > globMaxEntries {
			w.cut = true
			return
		}
		// Directories only, and never through a link: a link loop or a
		// link to / would make the walk endless.
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			w.walk(filepath.Join(dir, e.Name()), depth+1)
		}
	}
}

// regularOnly keeps the regular files (through links), dropping
// duplicates and anything under a forbidden root.
func regularOnly(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		if seen[p] || forbiddenRoot(p) {
			continue
		}
		seen[p] = true
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// excluded says whether a path matches one of the exclude globs, against
// the full path or its base name.
func excluded(path string, patterns []string) bool {
	for _, p := range patterns {
		p = filepath.Clean(p)
		if ok, _ := filepath.Match(p, path); ok { // cannot fail: the patterns were checked with the configuration
			return true
		}
		if !strings.ContainsAny(p, `/\`) {
			if ok, _ := filepath.Match(p, filepath.Base(path)); ok { // cannot fail: likewise
				return true
			}
		}
	}
	return false
}
