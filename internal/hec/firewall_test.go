// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
)

func guardWith(t *testing.T, proxies []string, scopes map[string]firewall.Scope) *firewall.Guard {
	t.Helper()
	g := firewall.New(firewall.Options{Logger: slog.New(slog.DiscardHandler), Proxies: func() []string { return proxies }})
	d := &firewall.Document{Scopes: scopes}
	if err := d.Normalize(); err != nil {
		t.Fatal(err)
	}
	g.Refresh(t.Context()) // the proxies
	g.Apply(d, "v")
	return g
}

// TestFirewallRefusal: each input is held to its own scope, and the
// client behind a trusted proxy is the one judged; from any other peer
// the forwarding header means nothing.
func TestFirewallRefusal(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	upstream := strings.TrimPrefix(up.URL, "http://")
	scopes := map[string]firewall.Scope{"input:hec": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}}}
	serve := func(g *firewall.Guard, id string) string {
		f := New(Options{Logger: slog.New(slog.DiscardHandler), Upstream: func(*ingest.Input) string { return upstream }, Firewall: g})
		srv := httptest.NewServer(f.Handler(&ingest.Input{ID: id, Type: ingest.InputHEC, Enabled: true, Port: 8088, Tokens: testTokens}, upstream))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	// The test's peer is 127.0.0.1: trusting it stands in for a load
	// balancer in front of the input.
	url := serve(guardWith(t, []string{"127.0.0.1"}, scopes), "hec")
	resp, body := post(t, url+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": auth, "X-Forwarded-For": "203.0.113.7"})
	if resp.StatusCode != 403 || strings.TrimSpace(body) != `{"code":403,"text":"Address not allowed"}` {
		t.Errorf("refused: %d %s", resp.StatusCode, body)
	}
	if resp, body := post(t, url+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": auth, "X-Forwarded-For": "203.0.113.7, 10.1.1.1"}); resp.StatusCode != 200 {
		t.Errorf("allowed: %d %s", resp.StatusCode, body)
	}
	// Another input has its own scope: no rules there.
	other := serve(guardWith(t, []string{"127.0.0.1"}, scopes), "other")
	if resp, body := post(t, other+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": auth, "X-Forwarded-For": "203.0.113.7"}); resp.StatusCode != 200 {
		t.Errorf("other input: %d %s", resp.StatusCode, body)
	}
	// Nobody trusted: the peer (loopback, always allowed) is the client.
	untrusted := serve(guardWith(t, nil, scopes), "hec")
	if resp, body := post(t, untrusted+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": auth, "X-Forwarded-For": "203.0.113.7"}); resp.StatusCode != 200 {
		t.Errorf("an untrusted peer's header was believed: %d %s", resp.StatusCode, body)
	}
}

// TestFirewallConnectionLimit: past the scope's limit a sender is told
// the server is busy (503, code 9), which it retries, and the connection
// closes; a place frees when a connection closes.
func TestFirewallConnectionLimit(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	ls := newTestListens()
	g := guardWith(t, nil, map[string]firewall.Scope{"input:hec": {MaxConnections: 1}})
	f := New(Options{Logger: slog.New(slog.DiscardHandler), Upstream: func(*ingest.Input) string { return strings.TrimPrefix(up.URL, "http://") }, Listen: ls.listen, Firewall: g})
	defer f.Close()
	f.Reconcile([]ingest.Input{{ID: "hec", Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: testPort1, Tokens: testTokens}})
	addr := ls.of(t, testAddr1).Addr().String()
	request := "POST /services/collector/event HTTP/1.1\r\nHost: x\r\nAuthorization: " + auth + "\r\nContent-Length: 13\r\n\r\n{\"event\":\"x\"}"
	send := func(c net.Conn) *http.Response {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if resp := send(first); resp.StatusCode != 200 {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	// The first stays open (keep-alive) and holds the one place.
	second, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c2 := second
	c2.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c2, request)
	br := bufio.NewReader(c2)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 503 || strings.TrimSpace(string(body)) != `{"code":9,"text":"Server is busy"}` || !resp.Close {
		t.Errorf("past the limit: %d %s close=%v", resp.StatusCode, body, resp.Close)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Error("the busy connection stayed open")
	}
	first.Close()
	second.Close()
	// The place frees once the server sees the close.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		code := send(c).StatusCode
		c.Close()
		if code == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the closed connection's place never freed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestFirewallTLSMin: the scope's TLS minimum restarts the input's
// listener through Reconcile's key, and holds.
func TestFirewallTLSMin(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	writeCert(t, certFile, keyFile)
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	ls := newTestListens()
	g := guardWith(t, nil, nil)
	f := New(Options{Logger: slog.New(slog.DiscardHandler), CertFile: certFile, KeyFile: keyFile, Upstream: func(*ingest.Input) string { return strings.TrimPrefix(up.URL, "http://") }, Listen: ls.listen, Firewall: g})
	defer f.Close()
	in := []ingest.Input{{ID: "hec", Type: ingest.InputHEC, Enabled: true, TLS: true, Bind: "127.0.0.1", Port: testPort1, Tokens: testTokens}}
	f.Reconcile(in)
	if e := f.Error("hec"); e != "" {
		t.Fatal(e)
	}
	dial := func(max uint16) error {
		c, err := tls.Dial("tcp", ls.of(t, testAddr1).Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: max}) // #nosec G402 -- a test's self-signed certificate
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(tls.VersionTLS12); err != nil {
		t.Fatalf("TLS 1.2 by default: %v", err)
	}
	before := f.listeners["hec"].srv
	f.Reconcile(in)
	if f.listeners["hec"].srv != before {
		t.Fatal("restarted without a change")
	}
	d := &firewall.Document{Scopes: map[string]firewall.Scope{"input:hec": {TLSMin: "1.3"}}}
	if err := d.Normalize(); err != nil {
		t.Fatal(err)
	}
	g.Apply(d, "v2")
	f.Reconcile(in)
	if f.listeners["hec"].srv == before {
		t.Fatal("the TLS minimum did not restart the listener")
	}
	if err := dial(tls.VersionTLS12); err == nil {
		t.Error("a TLS 1.2 handshake passed a 1.3 minimum")
	}
	if err := dial(tls.VersionTLS13); err != nil {
		t.Errorf("TLS 1.3: %v", err)
	}
	if s := f.listeners["hec"].srv; s.IdleTimeout != 2*time.Minute || s.MaxHeaderBytes != 64<<10 {
		t.Errorf("hardening: %v %v", s.IdleTimeout, s.MaxHeaderBytes)
	}
}

func writeCert(t *testing.T, certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hec"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
}
