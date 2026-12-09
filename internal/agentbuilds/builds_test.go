// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// FakeDir writes a build directory with the given programs, as mkagents
// would; key is "os/arch".
func fakeDir(t *testing.T, programs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	m := Manifest{Version: "1.2.3"}
	for key, prog := range programs {
		goos, arch, _ := strings.Cut(key, "/")
		name := "logline-agent-" + goos + "-" + arch
		if goos == "windows" {
			name += ".exe"
		}
		name += ".gz"
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		io.WriteString(zw, prog)
		zw.Close()
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(prog))
		m.Builds = append(m.Builds, Build{OS: goos, Arch: arch, Version: "1.2.3", File: name, Size: int64(b.Len()), RawSize: int64(len(prog)), SHA256: hex.EncodeToString(sum[:])})
	}
	data, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadAndVerify(t *testing.T) {
	none, err := Load("")
	if err != nil || len(none.List()) != 0 && embedded == nil || (embedded == nil && none.Source() != "") {
		t.Fatalf("no builds: %v %v", none, err)
	}
	dir := fakeDir(t, map[string]string{"linux/amd64": "linux program", "windows/amd64": "windows program"})
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 2 || !strings.Contains(s.Source(), dir) {
		t.Fatalf("list: %+v %s", s.List(), s.Source())
	}
	b, ok := s.Find("linux", "amd64")
	if !ok {
		t.Fatal("linux/amd64 not found")
	}
	if _, ok := s.Find("darwin", "arm64"); ok {
		t.Error("darwin/arm64 found")
	}
	if err := s.Verify(b); err != nil {
		t.Fatal(err)
	}
	r, _ := s.Open(b)
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || string(got) != "linux program" {
		t.Fatalf("read %q %v", got, err)
	}

	// A build replaced by other bytes, with the manifest's size made to
	// fit, is caught by its sum.
	w, _ := s.Find("windows", "amd64")
	var other bytes.Buffer
	zw := gzip.NewWriter(&other)
	io.WriteString(zw, "windows progran")
	zw.Close()
	os.WriteFile(filepath.Join(dir, w.File), other.Bytes(), 0o644)
	var m Manifest
	mb, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
	json.Unmarshal(mb, &m)
	for i := range m.Builds {
		if m.Builds[i].OS == "windows" {
			m.Builds[i].Size = int64(other.Len())
			w = m.Builds[i]
		}
	}
	mb, _ = json.Marshal(m)
	os.WriteFile(filepath.Join(dir, ManifestFile), mb, 0o644)
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Verify(w); !errors.Is(err, ErrChecksum) {
		t.Errorf("a changed build: %v", err)
	}

	// A manifest that does not hold is refused at load.
	for name, change := range map[string]func(*Manifest){
		"platform": func(m *Manifest) { m.Builds[0].OS = "plan9" },
		"file":     func(m *Manifest) { m.Builds[0].File = "../etc/passwd" },
		"size":     func(m *Manifest) { m.Builds[0].Size++ },
		"twice":    func(m *Manifest) { m.Builds = append(m.Builds, m.Builds[0]) },
		"sum":      func(m *Manifest) { m.Builds[0].SHA256 = "x" },
	} {
		d := fakeDir(t, map[string]string{"linux/amd64": "p"})
		var m Manifest
		b, _ := os.ReadFile(filepath.Join(d, ManifestFile))
		json.Unmarshal(b, &m)
		change(&m)
		b, _ = json.Marshal(m)
		os.WriteFile(filepath.Join(d, ManifestFile), b, 0o644)
		if _, err := Load(d); err == nil {
			t.Errorf("%s: a bad manifest loaded", name)
		}
	}
}

func TestPackages(t *testing.T) {
	dir := fakeDir(t, map[string]string{"linux/amd64": "linux program", "windows/amd64": "windows program"})
	s, _ := Load(dir)
	file := []byte(`{"servers":["https://e"],"enroll_key":"lle_x"}`)

	b, _ := s.Find("linux", "amd64")
	r, _ := s.Open(b)
	var out bytes.Buffer
	if err := WritePackage(&out, b, r, file, "https://e"); err != nil {
		t.Fatal(err)
	}
	r.Close()
	zr, err := gzip.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	got := map[string]int64{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[h.Name] = h.Mode
		if strings.HasSuffix(h.Name, "/agent.json") {
			body, _ := io.ReadAll(tr)
			if !bytes.Equal(body, file) {
				t.Errorf("agent.json: %s", body)
			}
		}
	}
	base := "logline-agent-1.2.3-linux-amd64/"
	if got[base+"logline-agent"] != 0o755 || got[base+"agent.json"] != 0o600 || got[base+"install.sh"] != 0o755 || got[base+"README.txt"] == 0 {
		t.Errorf("tar: %v", got)
	}

	b, _ = s.Find("windows", "amd64")
	r, _ = s.Open(b)
	out.Reset()
	if err := WritePackage(&out, b, r, file, "https://e"); err != nil {
		t.Fatal(err)
	}
	r.Close()
	zf, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zf.File {
		names[f.Name] = true
		if strings.HasSuffix(f.Name, "install.cmd") {
			rc, _ := f.Open()
			body, _ := io.ReadAll(rc)
			rc.Close()
			if !strings.Contains(string(body), "\r\n") || !strings.Contains(string(body), "install --config") {
				t.Errorf("install.cmd: %q", body)
			}
		}
	}
	wbase := "logline-agent-1.2.3-windows-amd64/"
	if !names[wbase+"logline-agent.exe"] || !names[wbase+"agent.json"] || !names[wbase+"install.cmd"] || !names[wbase+"README.txt"] {
		t.Errorf("zip: %v", names)
	}
	if PackageName(b) != "logline-agent-1.2.3-windows-amd64.zip" {
		t.Error(PackageName(b))
	}
}

// TestTrust: a certificate the engine's CA signed pins the CA; another
// one (ACME, the operator's) trusts the system's roots too.
func TestTrust(t *testing.T) {
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	write := func(name string, der []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		return p
	}
	caPath := write("ca.crt", caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "engine"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	signed := write("server.crt", leafDER)
	otherDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &leafKey.PublicKey, leafKey)
	other := write("other.crt", otherDER)

	if ca, public := Trust(caPath, signed, false); ca == "" || public {
		t.Errorf("signed by the CA: %v", public)
	}
	if ca, public := Trust(caPath, other, false); ca == "" || !public {
		t.Errorf("another certificate: %v", public)
	}
	if _, public := Trust(caPath, signed, true); !public {
		t.Error("ACME pinned the CA")
	}
	if ca, public := Trust(filepath.Join(dir, "none"), signed, false); ca != "" || !public {
		t.Error("no CA file")
	}
}
