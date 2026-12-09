// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderTLS(t *testing.T) {
	hec := Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, TLS: true}
	if _, err := hec.AddToken(HECToken{Name: DefaultTokenName}); err != nil {
		t.Fatal(err)
	}
	inputs := []Input{
		hec,
		{ID: "app", Type: InputTCP, Enabled: true, Port: 5515, TLS: true, Sourcetype: "json"},
		{ID: "rsyslog", Type: InputSyslog, Enabled: true, Port: 6514, Protocol: "tcp", TLS: true},
		{ID: "plain", Type: InputTCP, Enabled: true, Port: 5516},
	}
	opts := RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123", ConfigDir: "/etc/vector", TLSCert: "/etc/vector/tls.crt", TLSKey: "/etc/vector/tls.key"}
	r, err := Render(inputs, Builtins(), "pw", opts)
	if err != nil {
		t.Fatal(err)
	}
	// Two: the HEC input's TLS is the engine front's, not Vector's.
	block := "    tls:\n      enabled: true\n      crt_file: \"/etc/vector/tls.crt\"\n      key_file: \"/etc/vector/tls.key\"\n"
	if got := strings.Count(r.YAML, block); got != 2 {
		t.Errorf("tls blocks = %d, want 2\n%s", got, r.YAML)
	}
	if !strings.Contains(r.YAML, `address: "127.0.0.1:28088"`) {
		t.Errorf("the HEC source is not on loopback:\n%s", r.YAML)
	}
	// The plain listener has none: its block ends where the next component starts.
	i := strings.Index(r.YAML, "in_plain:")
	if i < 0 {
		t.Fatalf("no in_plain in\n%s", r.YAML)
	}
	plain := r.YAML[i:]
	if j := strings.Index(plain, "\n  "); j > 0 {
		if k := strings.Index(plain[j+1:], "\n  "); k > 0 {
			plain = plain[:j+1+k]
		}
	}
	if strings.Contains(plain, "tls:") {
		t.Errorf("the plain input got a tls block:\n%s", plain)
	}
	// No certificate configured: an input with TLS is refused, named
	// (the first of Vector's own; the HEC input's TLS is the front's).
	if _, err := Render(inputs, Builtins(), "pw", RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123"}); err == nil || !strings.Contains(err.Error(), "input app: TLS asked for, but the engine has no certificate") {
		t.Errorf("without a certificate: %v", err)
	}
}

func TestTLSValidation(t *testing.T) {
	for _, in := range []Input{
		{ID: "u", Type: InputUDP, Port: 1, TLS: true},
		{ID: "s", Type: InputSyslog, Port: 1, TLS: true},
		{ID: "f", Type: InputFile, Path: "/var/log/x", TLS: true},
	} {
		if err := in.Validate(); err == nil || !strings.Contains(err.Error(), "TLS needs a TCP listener") {
			t.Errorf("%s: %v", in.ID, err)
		}
	}
	for _, in := range []Input{
		{ID: "s", Type: InputSyslog, Port: 1, Protocol: "tcp", TLS: true},
		{ID: "t", Type: InputTCP, Port: 1, TLS: true},
		{ID: "h", Type: InputHTTP, Port: 1, TLS: true},
	} {
		if err := in.Validate(); err != nil {
			t.Errorf("%s: %v", in.ID, err)
		}
	}
}

// TestApplyCopiesTLS checks that Apply writes the certificate and key
// next to vector.yaml when an enabled input has TLS, refreshes them, and
// writes nothing when none has.
func TestApplyCopiesTLS(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	os.WriteFile(cert, []byte("CERT ONE"), 0o644)
	os.WriteFile(key, []byte("KEY ONE"), 0o600)
	out := filepath.Join(dir, "vector")
	opts := ApplyOptions{RenderOptions: RenderOptions{ConfigDir: "/etc/vector", TLSCert: "/etc/vector/tls.crt", TLSKey: "/etc/vector/tls.key"}, Password: "pw", OutDir: out, TLSCert: cert, TLSKey: key}
	if err := s.AddInput(Input{ID: "plain", Type: InputTCP, Enabled: true, Port: 5515}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Apply(context.Background(), s, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, TLSCertFileName)); err == nil {
		t.Error("a copy was written with no TLS input")
	}
	if err := s.AddInput(Input{ID: "secure", Type: InputTCP, Enabled: true, Port: 6514, TLS: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Apply(context.Background(), s, opts); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{TLSCertFileName: "CERT ONE", TLSKeyFileName: "KEY ONE"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || string(b) != want {
			t.Errorf("%s = %q, %v", name, b, err)
		}
	}
	// A reissued certificate follows on the next apply.
	os.WriteFile(cert, []byte("CERT TWO"), 0o644)
	if _, _, err := Apply(context.Background(), s, opts); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, TLSCertFileName)); string(b) != "CERT TWO" {
		t.Errorf("after reissue: %q", b)
	}
	// A missing certificate file is an error that names the problem.
	os.Remove(key)
	if _, _, err := Apply(context.Background(), s, opts); err == nil || !strings.Contains(err.Error(), "the certificate for TLS listeners") {
		t.Errorf("missing key: %v", err)
	}
	// Once no input wants TLS, the copies go.
	os.WriteFile(key, []byte("KEY ONE"), 0o600)
	if err := s.RemoveInput("secure"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Apply(context.Background(), s, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, TLSKeyFileName)); err == nil {
		t.Error("the key copy stayed with no TLS input")
	}
}
