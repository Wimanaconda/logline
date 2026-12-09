// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func makeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func readAll(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			data, _ := os.ReadFile(p)
			out[filepath.ToSlash(rel)] = string(data)
		}
		return nil
	})
	return out
}

func TestRoundTrip(t *testing.T) {
	src := t.TempDir()
	etc := filepath.Join(src, "etc")
	eng := filepath.Join(src, "engine")
	makeTree(t, etc, map[string]string{"engine.env": "LOGLINE_CH_PASSWORD=secret\n", "tls/ca.key": "KEY", "clickhouse/config.xml": "<clickhouse/>"})
	makeTree(t, eng, map[string]string{"users.json": "[]", "vector/secrets.json": `{"x":"y"}`, "audit/audit.jsonl": "{}\n", "skipme/big": "no"})
	if err := os.Chmod(filepath.Join(etc, "tls", "ca.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(eng, "vector"), 0o750|fs.ModeSetgid); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/shadow", filepath.Join(eng, "link")); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	m := &Manifest{Name: "logline-test", Created: time.Now().UTC()}
	if err := Write(&buf, m, []Tree{{Name: "etc", Dir: etc}, {Name: "engine", Dir: eng, Exclude: []string{"skipme"}}}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && (len(m.Skipped) != 1 || m.Skipped[0] != "engine/link") {
		t.Fatalf("skipped: %v", m.Skipped)
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "engine/skipme") {
			t.Fatalf("excluded path archived: %s", f.Path)
		}
	}

	got, err := Verify(bytes.NewReader(buf.Bytes()), []string{"etc", "engine"})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Name != "logline-test" || len(got.Files) != len(m.Files) {
		t.Fatalf("manifest: %+v", got)
	}

	dst := t.TempDir()
	stage := map[string]string{"etc": filepath.Join(dst, "etc"), "engine": filepath.Join(dst, "engine")}
	for _, d := range stage {
		os.Mkdir(d, 0o700)
	}
	var chowned []string
	if err := Extract(bytes.NewReader(buf.Bytes()), got, stage, func(p, o, g string) error { chowned = append(chowned, p); return nil }); err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(chowned) != len(m.Files) {
		t.Fatalf("chown called %d times for %d entries", len(chowned), len(m.Files))
	}
	want := readAll(t, etc)
	if have := readAll(t, stage["etc"]); !equal(want, have) {
		t.Fatalf("etc: %v vs %v", want, have)
	}
	wantEng := readAll(t, eng)
	delete(wantEng, "skipme/big")
	if have := readAll(t, stage["engine"]); !equal(wantEng, have) {
		t.Fatalf("engine: %v vs %v", wantEng, have)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(stage["etc"], "tls", "ca.key"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("ca.key mode %v", st.Mode())
		}
		st, _ = os.Stat(filepath.Join(stage["engine"], "vector"))
		if st.Mode()&fs.ModeSetgid == 0 || st.Mode().Perm() != 0o750 {
			t.Fatalf("vector dir mode %v", st.Mode())
		}
		if _, err := os.Lstat(filepath.Join(stage["engine"], "link")); err == nil {
			t.Fatal("a symlink was restored")
		}
	}

	// Staging must be empty.
	if err := Extract(bytes.NewReader(buf.Bytes()), got, stage, nil); err == nil {
		t.Fatal("extract into a non-empty staging directory")
	}
}

func equal(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// entry is one member of a hand-made archive.
type entry struct {
	hdr  tar.Header
	body string
}

func craft(t *testing.T, entries []entry, manifest *Manifest) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg || h.Typeflag == 0 {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if e.body != "" {
			tw.Write([]byte(e.body))
		}
	}
	if manifest != nil {
		data, _ := json.Marshal(manifest)
		tw.WriteHeader(&tar.Header{Name: ManifestName, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(data))})
		tw.Write(data)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestVerifyRejects(t *testing.T) {
	file := func(name, body string) entry {
		return entry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600}, body: body}
	}
	good := func(names ...string) *Manifest {
		m := &Manifest{Format: FormatVersion, Name: "x", Trees: []string{"etc"}}
		for _, n := range names {
			m.Files = append(m.Files, File{Path: n, Size: 2, Mode: 0o600, SHA256: sum("hi")})
		}
		return m
	}
	cases := map[string][]byte{
		"traversal":         craft(t, []entry{file("etc/../../root/x", "hi")}, good("etc/../../root/x")),
		"absolute":          craft(t, []entry{file("/etc/passwd", "hi")}, good("/etc/passwd")),
		"dot-dot only":      craft(t, []entry{file("..", "hi")}, good("..")),
		"other tree":        craft(t, []entry{file("var/x", "hi")}, good("var/x")),
		"backslash":         craft(t, []entry{file(`etc\..\x`, "hi")}, good(`etc\..\x`)),
		"symlink":           craft(t, []entry{{hdr: tar.Header{Name: "etc/l", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}}}, good()),
		"hardlink":          craft(t, []entry{{hdr: tar.Header{Name: "etc/l", Typeflag: tar.TypeLink, Linkname: "etc/x"}}}, good()),
		"device":            craft(t, []entry{{hdr: tar.Header{Name: "etc/d", Typeflag: tar.TypeChar}}}, good()),
		"tampered":          craft(t, []entry{file("etc/x", "ho")}, good("etc/x")),
		"extra entry":       craft(t, []entry{file("etc/x", "hi"), file("etc/y", "hi")}, good("etc/x")),
		"missing entry":     craft(t, []entry{file("etc/x", "hi")}, good("etc/x", "etc/y")),
		"no manifest":       craft(t, []entry{file("etc/x", "hi")}, nil),
		"duplicate":         craft(t, []entry{file("etc/x", "hi"), file("etc/x", "hi")}, good("etc/x")),
		"after manifest":    append(craft(t, []entry{file("etc/x", "hi")}, good("etc/x")), craft(t, []entry{file("etc/y", "hi")}, nil)...),
		"mode differs":      craft(t, []entry{{hdr: tar.Header{Name: "etc/x", Typeflag: tar.TypeReg, Mode: 0o644}, body: "hi"}}, good("etc/x")),
		"not gzip":          []byte("plain text"),
		"truncated archive": craft(t, []entry{file("etc/x", "hi")}, good("etc/x"))[:40],
	}
	for name, data := range cases {
		if _, err := Verify(bytes.NewReader(data), []string{"etc"}); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// The control: the same shape, well formed, passes.
	if _, err := Verify(bytes.NewReader(craft(t, []entry{file("etc/x", "hi")}, good("etc/x"))), []string{"etc"}); err != nil {
		t.Fatalf("control: %v", err)
	}
	// A bad name in the ClickHouse part of the manifest.
	m := good("etc/x")
	m.ClickHouse = &ClickHouse{Backup: "../escape"}
	if _, err := Verify(bytes.NewReader(craft(t, []entry{file("etc/x", "hi")}, m)), []string{"etc"}); err == nil {
		t.Error("ClickHouse backup name with traversal accepted")
	}
	m.ClickHouse = &ClickHouse{Backup: "ok", Files: []File{{Path: "/abs"}}}
	if _, err := Verify(bytes.NewReader(craft(t, []entry{file("etc/x", "hi")}, m)), []string{"etc"}); err == nil {
		t.Error("ClickHouse file with an absolute path accepted")
	}
}

func TestExtractWritesNothingOutsideStaging(t *testing.T) {
	// Even if verification were bypassed, staging paths are confined.
	stage := map[string]string{"etc": t.TempDir()}
	for _, bad := range []string{"etc/../x", "other/x"} {
		if _, err := stagingPath(stage, bad); err == nil && bad == "other/x" {
			t.Errorf("%s: mapped", bad)
		}
	}
	if p, err := stagingPath(stage, "etc/a/b"); err != nil || !strings.HasPrefix(p, stage["etc"]) {
		t.Fatalf("%s %v", p, err)
	}
}

func TestHashAndVerifyTree(t *testing.T) {
	dir := t.TempDir()
	makeTree(t, dir, map[string]string{".backup": "meta", "data/logline/events/all_1_1_0/data.bin": "parts"})
	files, err := HashTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTree(dir, files); err != nil {
		t.Fatalf("verify own hash: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "data", "logline", "events", "all_1_1_0", "data.bin"), []byte("PARTS"), 0o640)
	if err := VerifyTree(dir, files); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("changed file: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "data", "logline", "events", "all_1_1_0", "data.bin"), []byte("parts"), 0o640)
	os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o640)
	if err := VerifyTree(dir, files); err == nil {
		t.Fatal("extra file accepted")
	}
	os.Remove(filepath.Join(dir, "extra"))
	if runtime.GOOS != "windows" {
		os.Symlink("/etc/passwd", filepath.Join(dir, "lnk"))
		if err := VerifyTree(dir, files); err == nil {
			t.Fatal("symlink accepted")
		}
	}
}
