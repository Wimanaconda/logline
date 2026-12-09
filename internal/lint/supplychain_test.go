// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lint

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestVendoredUIFiles hashes every file in internal/server/ui/vendor
// and compares it with the SHA-256 its README lists (#415): a library
// changed without its row, or a file added without one, fails. The
// licenses and the README itself are not libraries.
func TestVendoredUIFiles(t *testing.T) {
	dir := filepath.Join("..", "server", "ui", "vendor")
	readme, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("^\\| `([^`]+)` \\|.*\\| `([0-9a-f]{64})` \\|\\s*$")
	listed := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(readme), "\r\n", "\n"), "\n") {
		if m := row.FindStringSubmatch(line); m != nil {
			listed[m[1]] = m[2]
		}
	}
	if len(listed) == 0 {
		t.Fatal("the README lists no files with sums")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || name == "README.md" || strings.HasPrefix(name, "LICENSE") {
			continue
		}
		seen[name] = true
		want, ok := listed[name]
		if !ok {
			t.Errorf("%s is vendored but the README lists no SHA-256 for it", name)
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: SHA-256 %s, the README says %s", name, got, want)
		}
	}
	for name := range listed {
		if !seen[name] {
			t.Errorf("the README lists %s, which is not in the directory", name)
		}
	}
}

// TestWorkflowsPinned reads .github/workflows/*.yml (#415): every action
// a step uses is pinned by its full commit SHA, with the tag it was in a
// comment, and every workflow sets permissions at its top. Local actions
// (./) are the repository's own; a container image is pinned by digest.
func TestWorkflowsPinned(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.y*ml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no workflows found")
	}
	uses := regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*["']?([^"'\s#]+)["']?\s*(#.*)?$`)
	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@]+)?@[0-9a-f]{40}$`)
	tagComment := regexp.MustCompile(`^#\s*v?\d+(\.\d+)*\S*`)
	digest := regexp.MustCompile(`^docker://[^@]+@sha256:[0-9a-f]{64}$`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(f)
		hasPermissions := false
		for i, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			if strings.HasPrefix(line, "permissions:") {
				hasPermissions = true
			}
			m := uses.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ref, comment := m[1], strings.TrimSpace(m[2])
			switch {
			case strings.HasPrefix(ref, "./"):
			case strings.HasPrefix(ref, "docker://"):
				if !digest.MatchString(ref) {
					t.Errorf("%s:%d: %s is not pinned by digest", name, i+1, ref)
				}
			case !pinned.MatchString(ref):
				t.Errorf("%s:%d: %s is not pinned by a full commit SHA", name, i+1, ref)
			case !tagComment.MatchString(comment):
				t.Errorf("%s:%d: %s has no comment naming its tag (# v1.2.3)", name, i+1, ref)
			}
		}
		if !hasPermissions {
			t.Errorf("%s has no top-level permissions: (permissions: contents: read, and more only where a job needs it)", name)
		}
	}
}
