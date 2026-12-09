// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/logx"
)

// symlink plants a link, or skips the test where links cannot be made
// (Windows without the right to make them).
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.RemoveAll(link); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot make a link here: %v", err)
	}
}

// What the engine's user can plant in its data directory never takes a
// bundle outside it: a link in place of a part (to a file, or to a
// directory on the way) is a miss and what it points at is not in the
// archive.
func TestBundleRefusesLinks(t *testing.T) {
	p, _, _ := rehearsal(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "shadow")
	if err := os.WriteFile(secret, []byte("root:NOT-FOR-THE-BUNDLE:20000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, confgit.RemoteStatusFile), []byte(`{"secret_marker":"NOT-FOR-THE-BUNDLE"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, secret, confgit.StatusPath(p.EngineData()))
	symlink(t, secret, filepath.Join(p.VectorConfig(), "vector.yaml"))
	symlink(t, secret, filepath.Join(p.EngineData(), "inputs.json"))
	symlink(t, outside, filepath.Join(p.EngineData(), confgit.DirName))

	var out bytes.Buffer
	m, err := Write(context.Background(), &out, Options{Paths: p, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	files := readTarGz(t, out.Bytes())
	for name, content := range files {
		if strings.Contains(content, "NOT-FOR-THE-BUNDLE") {
			t.Errorf("%s carries the file a link points at", name)
		}
	}
	missing := strings.Join(m.Missing, "\n")
	for _, want := range []string{"config-git-status.json: not a regular file", "vector/vector.yaml: not a regular file", "engine/inputs.json: not a regular file", "config-git-remote-status.json: "} {
		if !strings.Contains(missing, want) {
			t.Errorf("the misses lack %q:\n%s", want, missing)
		}
	}
	for _, name := range []string{"config-git-status.json", "vector/vector.yaml", "engine/inputs.json", "config-git-remote-status.json"} {
		if m.Has(name) {
			t.Errorf("%s is in the bundle", name)
		}
	}
	// The rest is there as usual.
	if !m.Has("config/engine.env") || !m.Has("engine/users.json") {
		t.Errorf("the bundle lost its other parts: %v", m.Names())
	}
}

// A link in place of the bundle directory is not followed: the helper
// refuses rather than write into, or give away, what it points at.
func TestHelperRefusesLinkedDir(t *testing.T) {
	p, _, _ := rehearsal(t)
	outside := t.TempDir()
	symlink(t, outside, Dir(p))
	if _, err := HelperFunc(p)(context.Background(), `{"since":"1h","parts":["config"]}`, logx.Discard()); err == nil {
		t.Fatal("the helper built a bundle through a link")
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Errorf("the helper wrote outside the engine's data: %v", left)
	}
	// A link that stays inside is refused too: the archive goes in a
	// directory of its own.
	symlink(t, filepath.Base(p.VectorConfig()), Dir(p))
	if _, err := HelperFunc(p)(context.Background(), `{"since":"1h","parts":["config"]}`, logx.Discard()); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("a link inside: %v", err)
	}
}
