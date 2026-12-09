// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSigned makes a certificate for name, as PEM files in dir and as a
// tls.Certificate.
func selfSigned(t *testing.T, dir, name string, serial int64) (certPath, keyPath string, cert tls.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath, keyPath = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	cert, err = tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestNewValidates(t *testing.T) {
	dir := t.TempDir()
	for _, o := range []Options{
		{CacheDir: dir},
		{Domains: []string{"nodots"}, CacheDir: dir},
		{Domains: []string{"a.example.com"}},
		{Domains: []string{"a.example.com"}, CacheDir: dir, FallbackCert: "nope.crt", FallbackKey: "nope.key"},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("New(%+v) accepted", o)
		}
	}
}

// TestFallbackAndExport checks that the fallback is exported at start
// and served for other names and CA failures, that the CA's certificate
// replaces it in the exported files once, and that Run fetches each
// domain.
func TestFallbackAndExport(t *testing.T) {
	dir := t.TempDir()
	fbCert, fbKey, fb := selfSigned(t, dir, "host.local", 1)
	_, _, issued := selfSigned(t, dir, "logs.example.com", 2)
	fetches := 0
	var fetchErr error
	fetch := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		fetches++
		if fetchErr != nil {
			return nil, fetchErr
		}
		return &issued, nil
	}
	cache := filepath.Join(dir, "acme")
	m, err := New(Options{Domains: []string{"Logs.Example.com", "logs2.example.com"}, Email: "ops@example.com", CacheDir: cache, FallbackCert: fbCert, FallbackKey: fbKey, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), fetch: fetch})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Domains(); got[0] != "logs.example.com" {
		t.Errorf("domains = %v", got)
	}
	// The fallback is exported at start.
	if c, err := tls.LoadX509KeyPair(m.CertFile(), m.KeyFile()); err != nil || !equalCerts(c, fb) {
		t.Fatalf("exported fallback: %v", err)
	}
	if st := m.Status(); st.Exported || st.NotAfter.IsZero() {
		t.Errorf("status with the fallback: %+v", st)
	}
	cfg := m.TLSConfig()
	if !contains(cfg.NextProtos, "acme-tls/1") || !contains(cfg.NextProtos, "h2") {
		t.Errorf("NextProtos = %v", cfg.NextProtos)
	}
	// Another name gets the fallback, without asking the CA.
	if c, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "10.0.0.5"}); err != nil || !equalCerts(*c, fb) || fetches != 0 {
		t.Errorf("other name: %v, fetches %d", err, fetches)
	}
	// A CA failure: the fallback is served and the error noted once.
	fetchErr = errors.New("acme: authorization failed")
	if c, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "logs.example.com"}); err != nil || !equalCerts(*c, fb) {
		t.Errorf("with the CA failing: %v", err)
	}
	if st := m.Status(); st.LastError == "" || st.Exported {
		t.Errorf("status after failure: %+v", st)
	}
	// The CA answers: its certificate is served and exported.
	fetchErr = nil
	c, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "logs.example.com"})
	if err != nil || !equalCerts(*c, issued) {
		t.Fatalf("issued: %v", err)
	}
	if e, err := tls.LoadX509KeyPair(m.CertFile(), m.KeyFile()); err != nil || !equalCerts(e, issued) {
		t.Fatalf("exported issued: %v", err)
	}
	if st := m.Status(); !st.Exported {
		t.Errorf("status with the CA's certificate: %+v", st)
	}
	info, _ := os.Stat(m.KeyFile())
	if info.Mode().Perm()&0o007 != 0 && os.Getenv("OS") != "Windows_NT" {
		t.Errorf("key mode %v", info.Mode())
	}
	// The same certificate again is not rewritten.
	before, _ := os.Stat(m.CertFile())
	time.Sleep(20 * time.Millisecond)
	m.GetCertificate(&tls.ClientHelloInfo{ServerName: "logs.example.com"})
	after, _ := os.Stat(m.CertFile())
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("an unchanged certificate was exported again")
	}
	// Run asks for every domain once at start.
	fetches = 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if fetches != 2 {
		t.Errorf("Run fetched %d times, want 2", fetches)
	}
	// Without a fallback, a CA failure fails the handshake.
	bare, err := New(Options{Domains: []string{"x.example.com"}, CacheDir: filepath.Join(dir, "bare"), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), fetch: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("down") }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.GetCertificate(&tls.ClientHelloInfo{ServerName: "x.example.com"}); err == nil {
		t.Error("no fallback, CA down: handshake should fail")
	}
	if _, err := bare.GetCertificate(&tls.ClientHelloInfo{ServerName: "other"}); err == nil {
		t.Error("no fallback, other name: handshake should fail")
	}
}

func TestHTTPHandlerRedirects(t *testing.T) {
	m, err := New(Options{Domains: []string{"logs.example.com"}, CacheDir: t.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(m.HTTPHandler())
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/search?q=1", nil)
	req.Host = "logs.example.com"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 3 || resp.Header.Get("Location") != "https://logs.example.com/search?q=1" {
		t.Errorf("redirect: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func equalCerts(a, b tls.Certificate) bool {
	return len(a.Certificate) > 0 && len(b.Certificate) > 0 && string(a.Certificate[0]) == string(b.Certificate[0])
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
