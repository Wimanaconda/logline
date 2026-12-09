// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/releasekey"
	"github.com/Wimanaconda/logline/internal/signing"
)

// fakeRelease writes a release directory: three files and SHA256SUMS.
func fakeRelease(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for _, name := range []string{"logline-linux-amd64", "logline-linux-arm64", "logline-sbom.cdx.json"} {
		data := []byte("contents of " + name)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "NOTES.md"), []byte("\nAdded: the release key.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// keygen makes a release key with the command and puts its public half
// in place of the build's.
func keygen(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys", "release.key")
	if err := releaseCmd([]string{"keygen", "--out", path}); err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	k, err := releasekey.Parse(pub)
	if err != nil || k == nil {
		t.Fatalf("the public key file: %v", err)
	}
	t.Cleanup(releasekey.SetForTest(k))
	// The fake releases hold text, not programs: the build check has its
	// own test (TestCheckBuilds).
	was := checkReleaseBuilds
	checkReleaseBuilds = func(string, string, []release.File) error { return nil }
	t.Cleanup(func() { checkReleaseBuilds = was })
	return path
}

// TestCheckBuilds: the release key vouches only for engine programs built
// as the version signed, from one clean commit.
func TestCheckBuilds(t *testing.T) {
	files := []release.File{{Name: "logline-linux-amd64"}, {Name: "logline-linux-arm64"}, {Name: "logline-sbom.cdx.json"}}
	build := func(settings map[string]map[string]string) func(string) (*buildinfo.BuildInfo, error) {
		return func(path string) (*buildinfo.BuildInfo, error) {
			s, ok := settings[filepath.Base(path)]
			if !ok {
				return nil, errors.New("not a Go program")
			}
			bi := &buildinfo.BuildInfo{}
			for k, v := range s {
				bi.Settings = append(bi.Settings, debug.BuildSetting{Key: k, Value: v})
			}
			return bi, nil
		}
	}
	good := map[string]string{"-ldflags": "-s -w -X main.version=1.7.0", "vcs.revision": "abc123", "vcs.modified": "false"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}
	if err := checkBuilds("dir", "1.7.0", files, build(map[string]map[string]string{"logline-linux-amd64": good, "logline-linux-arm64": good})); err != nil {
		t.Fatalf("a good release: %v", err)
	}
	for name, c := range map[string]struct {
		arm  map[string]string
		want string
	}{
		"another version":  {with("-ldflags", "-s -w -X main.version=1.7.1"), "not built as 1.7.0"},
		"a dev build":      {with("-ldflags", "-s -w"), "not built as 1.7.0"},
		"a modified tree":  {with("vcs.modified", "true"), "clean checkout"},
		"no commit":        {with("vcs.revision", ""), "clean checkout"},
		"another commit":   {with("vcs.revision", "def456"), "another engine program"},
		"not a Go program": {nil, "not a Go program"},
	} {
		settings := map[string]map[string]string{"logline-linux-amd64": good}
		if c.arm != nil {
			settings["logline-linux-arm64"] = c.arm
		}
		if err := checkBuilds("dir", "1.7.0", files, build(settings)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkBuilds("dir", "1.7.0", files[2:], build(nil)); err == nil {
		t.Error("a release without an engine program")
	}
	// A real program: this test's own binary, built without the version.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkBuilds(filepath.Dir(self), "1.7.0", []release.File{{Name: "logline-linux-amd64"}}, func(string) (*buildinfo.BuildInfo, error) {
		return buildinfo.ReadFile(self)
	}); err == nil || !strings.Contains(err.Error(), "not built as") {
		t.Errorf("the test binary: %v", err)
	}
}

func TestReleaseKeygenSignVerify(t *testing.T) {
	key := keygen(t)
	if fi, err := os.Stat(key); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("the private key: %v %v", fi, err)
	}
	// Never over an existing key.
	if err := releaseCmd([]string{"keygen", "--out", key}); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("keygen over a key: %v", err)
	}
	dir := fakeRelease(t)
	if err := releaseCmd([]string{"sign", "--key", key, "--dir", dir, "--version", "1.7.0", "--min-version", "1.6.0", "--released", "2026-12-01"}); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"verify", "--dir", dir}); err != nil {
		t.Fatal(err)
	}
	// The manifest is one a host takes: it verifies with the release key,
	// names the three files with their sizes, and carries the notes.
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := release.ParseManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "1.7.0" || m.MinVersion != "1.6.0" || m.Released != "2026-12-01" || m.Notes != "Added: the release key." || len(m.Files) != 3 || m.Files[0].Size == 0 {
		t.Fatalf("manifest: %+v", m)
	}
	if d := m.NotAfter.Sub(m.Signed); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatalf("not_after is %s after signing", d)
	}
	// A file changed after signing fails the verify.
	if err := os.WriteFile(filepath.Join(dir, "logline-linux-arm64"), []byte("another binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"verify", "--dir", dir}); err == nil || !strings.Contains(err.Error(), "logline-linux-arm64") {
		t.Fatalf("verify with a changed file: %v", err)
	}
	// So does a SHA256SUMS changed to match it.
	dir2 := fakeRelease(t)
	if err := releaseCmd([]string{"sign", "--key", key, "--dir", dir2, "--version", "1.7.0", "--min-version", "1.6.0"}); err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(filepath.Join(dir2, "SHA256SUMS")) // cannot fail: written above
	if err := os.WriteFile(filepath.Join(dir2, "SHA256SUMS"), append(sums, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"verify", "--dir", dir2}); err == nil || !strings.Contains(err.Error(), "SHA256SUMS.sig") {
		t.Fatalf("verify with SHA256SUMS changed: %v", err)
	}
	// Signing refuses a release whose files do not match SHA256SUMS.
	dir3 := fakeRelease(t)
	if err := os.WriteFile(filepath.Join(dir3, "logline-linux-amd64"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"sign", "--key", key, "--dir", dir3, "--version", "1.7.0", "--min-version", "1.6.0"}); err == nil {
		t.Fatal("signed a release whose file does not match its sum")
	}
}

// The transition release gets SHA256SUMS.sig and no manifest: its
// manifest is the site's, signed with the license key.
func TestReleaseSignTransition(t *testing.T) {
	key := keygen(t)
	dir := fakeRelease(t)
	if err := releaseCmd([]string{"sign", "--key", key, "--dir", dir, "--version", release.TransitionVersion, "--min-version", "1.4.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS.sig")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("manifest.json for the transition release: %v", err)
	}
	if err := releaseCmd([]string{"verify", "--dir", dir}); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseSignRefuses(t *testing.T) {
	key := keygen(t)
	dir := fakeRelease(t)
	for _, args := range [][]string{
		{"sign", "--key", key, "--dir", dir, "--version", "1.7.0"},                           // no minimum
		{"sign", "--key", key, "--dir", dir, "--version", "1.7.0", "--min-version", "1.8.0"}, // a minimum after it
		{"sign", "--key", key, "--dir", dir, "--version", "seven", "--min-version", "1.6.0"}, // not a version
		{"sign", "--key", key, "--dir", dir, "--version", "1.7.0", "--min-version", "1.6.0", "--days", "0"},
	} {
		if err := releaseCmd(args); err == nil {
			t.Errorf("%v: signed", args)
		}
	}
	// A key that is not the one this build carries.
	other := filepath.Join(t.TempDir(), "other.key")
	kp, err := signing.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, kp.PrivatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"sign", "--key", other, "--dir", dir, "--version", "1.7.0", "--min-version", "1.6.0"}); err == nil || !strings.Contains(err.Error(), "not a release key this build carries") {
		t.Fatalf("another key: %v", err)
	}
	// No release notes: the manifest would sign none, and none could be
	// added after.
	bare := fakeRelease(t)
	if err := os.Remove(filepath.Join(bare, "NOTES.md")); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"sign", "--key", key, "--dir", bare, "--version", "1.7.0", "--min-version", "1.6.0"}); err == nil || !strings.Contains(err.Error(), "no NOTES.md") {
		t.Errorf("without notes: %v", err)
	}
	if _, err := os.Stat(filepath.Join(bare, "manifest.json")); !os.IsNotExist(err) {
		t.Errorf("a manifest without notes was written: %v", err)
	}
	// The key from the environment: a path.
	t.Setenv(releaseKeyEnv, key)
	if err := releaseCmd([]string{"sign", "--dir", dir, "--version", "1.7.0", "--min-version", "1.6.0"}); err != nil {
		t.Fatal(err)
	}
	var m release.Manifest
	data, _ := os.ReadFile(filepath.Join(dir, "manifest.json")) // cannot fail: written above
	if err := json.Unmarshal(data, &m); err != nil || m.Version != "1.7.0" {
		t.Fatalf("%v %+v", err, m)
	}
}

// A -trimpath build records no -ldflags: it is taken when it comes from
// the tag's own commit, and refused otherwise.
func TestCheckBuildsTrimpath(t *testing.T) {
	files := []release.File{{Name: "logline-linux-amd64"}, {Name: "logline-linux-arm64"}}
	trim := map[string]string{"-trimpath": "true", "vcs.revision": "abc123", "vcs.modified": "false"}
	read := func(string) (*buildinfo.BuildInfo, error) {
		bi := &buildinfo.BuildInfo{}
		for k, v := range trim {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: k, Value: v})
		}
		return bi, nil
	}
	old := tagRevision
	defer func() { tagRevision = old }()
	tagRevision = func(string) (string, error) { return "abc123", nil }
	if err := checkBuilds("dir", "1.7.0", files, read); err != nil {
		t.Fatalf("a -trimpath build from the tag: %v", err)
	}
	tagRevision = func(string) (string, error) { return "def456", nil }
	if err := checkBuilds("dir", "1.7.0", files, read); err == nil || !strings.Contains(err.Error(), "not from the tag v1.7.0") {
		t.Errorf("a -trimpath build from another commit: %v", err)
	}
	tagRevision = func(string) (string, error) { return "", errors.New("no such tag") }
	if err := checkBuilds("dir", "1.7.0", files, read); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("a -trimpath build with no tag to check: %v", err)
	}
}
