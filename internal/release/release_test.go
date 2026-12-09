// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/signing"
)

// testKey is a fixed key, so the signature below is a vector the site's
// test checks too (logline-website, src/lib/release-manifest.test.ts).
func testKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeELF is a file that reads as a Linux binary.
func fakeELF(tag string) []byte {
	return append([]byte{0x7f, 'E', 'L', 'F'}, []byte(" logline "+tag)...)
}

func manifestFor(t *testing.T, version string, files map[string][]byte) Manifest {
	t.Helper()
	m := Manifest{Version: version, Released: "2026-11-20", Notes: "Added: the upgrade from the page.", Signed: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	for name, b := range files {
		m.Files = append(m.Files, File{Name: name, SHA256: sum(b)})
	}
	return Sign(m, testKey())
}

func trustTestKey(t *testing.T) {
	t.Helper()
	restore := signing.SetKeysForTest(testKey().Public().(ed25519.PublicKey))
	t.Cleanup(restore)
}

// TestVector is the signed text and signature both the engine and the
// site produce for one manifest; a change here is a change of format.
func TestVector(t *testing.T) {
	m := Sign(Manifest{Version: "1.4.1", Released: "2026-11-20", Notes: "Fixed: one thing.",
		Signed: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		Files: []File{
			{Name: "logline-linux-arm64", SHA256: strings.Repeat("b", 64)},
			{Name: "SHA256SUMS", SHA256: strings.Repeat("c", 64)},
			{Name: "logline-linux-amd64", SHA256: strings.Repeat("A", 64)},
		}}, testKey())
	wantText := "logline-release-v1\n1.4.1\n2026-11-20\n2026-11-20T12:00:00Z\n" + NotesSum("Fixed: one thing.") + "\n" +
		strings.Repeat("c", 64) + "  SHA256SUMS\n" + strings.Repeat("a", 64) + "  logline-linux-amd64\n" + strings.Repeat("b", 64) + "  logline-linux-arm64"
	if got := m.SignedText(); got != wantText {
		t.Fatalf("signed text:\n%s\nwant:\n%s", got, wantText)
	}
	const wantSig = "2w77FGI6h40QZUiRgUE5vuppMPBE1m0YeNeN5hfMh7SlOe9Xp3n3NI7azzaNn+azoc2lZk4J/KSprvdEi7LPCg=="
	if m.Signature != wantSig {
		t.Errorf("signature %s; the site's test pins %s", m.Signature, wantSig)
	}
	if pub := hex.EncodeToString(testKey().Public().(ed25519.PublicKey)); pub != "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664" {
		t.Errorf("the test key's public half is %s", pub)
	}
}

// TestVerify: a manifest verifies with a trusted key and only with one;
// any change to what is signed breaks it; a build key is trusted too.
func TestVerify(t *testing.T) {
	m := manifestFor(t, "1.4.1", map[string][]byte{"logline-linux-amd64": fakeELF("1.4.1")})
	if err := m.Verify(); err == nil {
		t.Fatal("a manifest signed by an untrusted key verified")
	}
	trustTestKey(t)
	if err := m.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	for name, change := range map[string]func(*Manifest){
		"version":  func(m *Manifest) { m.Version = "1.4.2" },
		"sum":      func(m *Manifest) { m.Files[0].SHA256 = strings.Repeat("0", 64) },
		"notes":    func(m *Manifest) { m.Notes += " And more." },
		"released": func(m *Manifest) { m.Released = "2026-11-21" },
		"signed":   func(m *Manifest) { m.Signed = m.Signed.Add(time.Second) },
		"file":     func(m *Manifest) { m.Files = append(m.Files, File{Name: "extra", SHA256: strings.Repeat("1", 64)}) },
	} {
		c := m
		c.Files = append([]File(nil), m.Files...)
		change(&c)
		if err := c.Verify(); err == nil {
			t.Errorf("a manifest with its %s changed verified", name)
		}
	}
	// The notes' link is not signed: it may change.
	c := m
	c.NotesURL = "https://example.test/notes"
	if err := c.Verify(); err != nil {
		t.Errorf("the notes' link is outside the signature: %v", err)
	}
	for _, bad := range []Manifest{
		{Version: "../1.4.1", Files: m.Files, Signed: m.Signed},
		{Version: "1.4.1", Files: []File{{Name: "../x", SHA256: strings.Repeat("a", 64)}}, Signed: m.Signed},
		{Version: "1.4.1", Files: []File{{Name: "x", SHA256: "abc"}}, Signed: m.Signed},
		{Version: "1.4.1", Signed: m.Signed},
	} {
		if err := Sign(bad, testKey()).Verify(); err == nil {
			t.Errorf("a malformed manifest verified: %+v", bad)
		}
	}

	// A build's own key.
	restore := signing.SetKeysForTest()
	defer restore()
	if err := m.Verify(); err == nil {
		t.Fatal("verified with no key trusted")
	}
	BuildKey = hex.EncodeToString(testKey().Public().(ed25519.PublicKey))
	defer func() { BuildKey = "" }()
	if err := m.Verify(); err != nil {
		t.Errorf("the build key: %v", err)
	}
}

func TestLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.4.0", "1.4.1", true}, {"1.4.1", "1.4.0", false}, {"1.4.0-dev", "1.4.0", true}, {"1.4.0", "1.4.0-dev", false},
		{"1.10.0", "1.9.9", false}, {"1.4.0-rc.1", "1.4.0-rc.2", true}, {"1.4.0", "1.4.0", false},
	} {
		if got := Less(c.a, c.b); got != c.want {
			t.Errorf("Less(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

// TestStaging: a release is staged only when its binary's sum is the
// signed one; Get verifies it again and sees a change; List and Prune.
func TestStaging(t *testing.T) {
	trustTestKey(t)
	st := Staging{Dir: filepath.Join(t.TempDir(), "upgrades")}
	bin := fakeELF("1.4.1")
	m := manifestFor(t, "1.4.1", map[string][]byte{"logline-linux-amd64": bin, "logline-linux-arm64": fakeELF("arm")})
	now := time.Date(2026, 11, 20, 13, 0, 0, 0, time.UTC)

	if _, err := st.Put(bytes.NewReader([]byte("something else")), m, "amd64", "upload x", "admin", now); err == nil || !strings.Contains(err.Error(), "the signed manifest says") {
		t.Fatalf("a file that is not the release was staged: %v", err)
	}
	if _, err := st.Read("1.4.1"); err == nil {
		t.Fatal("a refused release left a record")
	}
	if left, _ := os.ReadDir(st.Dir); len(left) != 0 {
		t.Fatalf("a refused release left %d entries", len(left))
	}
	if _, err := st.Put(bytes.NewReader(bin), m, "riscv64", "x", "", now); err == nil || !strings.Contains(err.Error(), "no logline-linux-riscv64") {
		t.Fatalf("another architecture: %v", err)
	}
	rec, err := st.Put(bytes.NewReader(bin), m, "amd64", "logline.cloud", "admin", now)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if rec.SHA256 != sum(bin) || rec.Binary != st.Binary("1.4.1") || rec.Size != int64(len(bin)) {
		t.Fatalf("record: %+v", rec)
	}
	got, err := st.Get("1.4.1")
	if err != nil || got.Source != "logline.cloud" || got.Actor != "admin" || !got.At.Equal(now) {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := st.Get("1.4.2"); err == nil || !strings.Contains(err.Error(), "is not staged") {
		t.Fatalf("a release that is not staged: %v", err)
	}
	if _, err := st.Get("../x"); err == nil {
		t.Fatal("a path as a version")
	}
	// The binary changed after staging: refused.
	if err := os.WriteFile(st.Binary("1.4.1"), fakeELF("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get("1.4.1"); err == nil || !strings.Contains(err.Error(), "changed since it was staged") {
		t.Fatalf("a changed binary: %v", err)
	}
	// Staged again, the copy replaces it.
	if _, err := st.Put(bytes.NewReader(bin), m, "amd64", "logline.cloud", "admin", now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get("1.4.1"); err != nil {
		t.Fatalf("staged again: %v", err)
	}
	// A record whose manifest no longer verifies (another key) is refused.
	for _, v := range []string{"1.4.2", "1.5.0", "1.3.9"} {
		b := fakeELF(v)
		if _, err := st.Put(bytes.NewReader(b), manifestFor(t, v, map[string][]byte{"logline-linux-amd64": b}), "amd64", "x", "", now); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := st.List()
	if len(list) != 4 || list[0].Manifest.Version != "1.5.0" || list[3].Manifest.Version != "1.3.9" {
		t.Fatalf("list: %v", list)
	}
	st.Prune(2, "1.3.9")
	list, _ = st.List()
	var vs []string
	for _, r := range list {
		vs = append(vs, r.Manifest.Version)
	}
	if strings.Join(vs, " ") != "1.5.0 1.4.2 1.3.9" {
		t.Fatalf("after prune: %v", vs)
	}
	restore := signing.SetKeysForTest()
	defer restore()
	if _, err := st.Get("1.5.0"); err == nil {
		t.Fatal("a staged release whose key is no longer trusted ran")
	}
}

func tarball(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, b := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestUnpack: a bare binary, a tarball with the binary and the manifest,
// and what is neither.
func TestUnpack(t *testing.T) {
	trustTestKey(t)
	bin := fakeELF("1.4.1")
	m := manifestFor(t, "1.4.1", map[string][]byte{"logline-linux-amd64": bin})
	mj, _ := json.Marshal(m)
	dir := t.TempDir()
	tmp, err := os.CreateTemp(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()

	u, err := Unpack(bytes.NewReader(bin), "amd64", tmp)
	if err != nil || u.Kind != "binary" || u.Manifest != nil {
		t.Fatalf("binary: %+v %v", u, err)
	}
	if b, _ := io.ReadAll(u.Binary); !bytes.Equal(b, bin) {
		t.Fatal("the binary's bytes")
	}
	u, err = Unpack(bytes.NewReader(tarball(t, map[string][]byte{"logline-1.4.1/README": []byte("hi"), "logline-1.4.1/logline-linux-amd64": bin, "logline-1.4.1/logline-1.4.1.release.json": mj})), "amd64", tmp)
	if err != nil || u.Kind != "tarball" {
		t.Fatalf("tarball: %+v %v", u, err)
	}
	if b, _ := io.ReadAll(u.Binary); !bytes.Equal(b, bin) {
		t.Fatal("the tarball's binary")
	}
	pm, err := ParseManifest(u.Manifest)
	if err != nil || pm.Version != "1.4.1" {
		t.Fatalf("the tarball's manifest: %v %v", pm.Version, err)
	}
	if _, err := Unpack(bytes.NewReader(tarball(t, map[string][]byte{"logline-linux-arm64": bin})), "amd64", tmp); err == nil || !strings.Contains(err.Error(), "holds no logline-linux-amd64") {
		t.Fatalf("a tarball for another arch: %v", err)
	}
	if _, err := Unpack(bytes.NewReader([]byte("#!/bin/sh\nrm -rf /\n")), "amd64", tmp); err == nil || !strings.Contains(err.Error(), "neither a Linux binary nor a .tar.gz") {
		t.Fatalf("a script: %v", err)
	}
}

// TestOpenRegular: a file someone else placed is opened only when it is
// a regular file reached through directories, never through a link.
func TestOpenRegular(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "uploads", "u1"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "uploads", "u1", "release"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	f, _, err := OpenRegular(base, "uploads", "u1", "release")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	f.Close()
	for _, parts := range [][]string{{"uploads", "..", "uploads", "u1", "release"}, {"uploads", "u1"}, {"uploads", "u1/release"}, {"uploads", "u2", "release"}} {
		if f, _, err := OpenRegular(base, parts...); err == nil {
			f.Close()
			t.Errorf("opened %v", parts)
		}
	}
	secret := filepath.Join(base, "secret")
	if err := os.WriteFile(secret, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(base, "uploads", "u1", "link")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if f, _, err := OpenRegular(base, "uploads", "u1", "link"); err == nil || !strings.Contains(err.Error(), "is a link") {
		if f != nil {
			f.Close()
		}
		t.Errorf("a link: %v", err)
	}
	if err := os.Symlink(filepath.Join(base, "uploads", "u1"), filepath.Join(base, "uploads", "u3")); err != nil {
		t.Fatal(err)
	}
	if f, _, err := OpenRegular(base, "uploads", "u3", "release"); err == nil {
		f.Close()
		t.Error("a linked directory")
	}
}

// TestClient: the manifest comes back only verified and for the version
// asked; a file is downloaded with progress, sending no license and no
// host: the body is an empty JSON object.
func TestClient(t *testing.T) {
	trustTestKey(t)
	bin := bytes.Repeat([]byte("L"), 3<<20)
	m := manifestFor(t, "1.4.1", map[string][]byte{"logline-linux-amd64": bin})
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && (r.URL.Path == "/api/releases/latest" || r.URL.Path == "/api/releases/1.4.1"):
			json.NewEncoder(w).Encode(m)
		case r.Method == http.MethodGet && r.URL.Path == "/api/releases/1.4.2":
			bad := m
			bad.Version = "1.4.2" // the signature is 1.4.1's
			json.NewEncoder(w).Encode(bad)
		case r.Method == http.MethodPost && r.URL.Path == "/api/releases/1.4.1/logline-linux-amd64":
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			w.Header().Set("Content-Length", "3145728")
			w.Write(bin)
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"no such release"}`))
		}
	}))
	defer srv.Close()
	c := Client{URL: srv.URL + "/api/releases", Version: "1.4.0"}
	ctx := context.Background()
	got, err := c.Manifest(ctx, "latest")
	if err != nil || got.Version != "1.4.1" {
		t.Fatalf("latest: %v %v", got, err)
	}
	if _, err := c.Manifest(ctx, "1.4.2"); err == nil {
		t.Fatal("a manifest whose signature is another's was taken")
	}
	if _, err := c.Manifest(ctx, "1.9.9"); err == nil || !strings.Contains(err.Error(), "no such release") {
		t.Fatalf("an unknown release: %v", err)
	}
	if _, err := c.Manifest(ctx, "../admin"); err == nil {
		t.Fatal("a path as a version")
	}
	var buf bytes.Buffer
	calls := 0
	n, err := c.Download(ctx, "1.4.1", "logline-linux-amd64", &buf, func(done, total int64) { calls++ })
	if err != nil || n != int64(len(bin)) || !bytes.Equal(buf.Bytes(), bin) || calls == 0 {
		t.Fatalf("download: %d %v (%d calls)", n, err, calls)
	}
	if gotBody != "{}" {
		t.Errorf("the server saw the body %q, want {}", gotBody)
	}
}
