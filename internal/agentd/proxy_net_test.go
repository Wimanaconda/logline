// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

// The agent through a real CONNECT proxy: enrollment, check-ins, events
// and an upgrade's download with the engine's CA pinned and the client
// certificate presented end to end; a proxy that inspects TLS named and
// refused; and the engine's firewall's refusal.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// connectProxy is an HTTP proxy that tunnels CONNECT requests, maps the
// test engine's name to its loopback address, and with inspect set ends
// the agent's TLS itself with a certificate of its own CA, as an
// inspecting proxy does.
type connectProxy struct {
	addr     string
	wantAuth string
	hosts    map[string]string
	inspect  *tls.Certificate

	mu      sync.Mutex
	targets []string
}

func newConnectProxy(t *testing.T, wantAuth string, hosts map[string]string) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &connectProxy{addr: ln.Addr().String(), wantAuth: wantAuth, hosts: hosts}
	srv := &http.Server{Handler: http.HandlerFunc(p.serve)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return p
}

func (p *connectProxy) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "tunnels only", http.StatusMethodNotAllowed)
		return
	}
	if p.wantAuth != "" && r.Header.Get("Proxy-Authorization") != p.wantAuth {
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, r.Host)
	p.mu.Unlock()
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if p.inspect != nil {
		conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*p.inspect}})
		tc.Handshake() // the agent refuses it
		return
	}
	to := p.hosts[r.Host]
	if to == "" {
		to = r.Host
	}
	up, err := net.Dial("tcp", to)
	if err != nil {
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()
	conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	go func() { io.Copy(up, buf); up.Close() }()
	io.Copy(conn, up)
}

func (p *connectProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

// testCert is a certificate for cn signed by the parent (self-signed
// when nil), and its key.
func testCert(t *testing.T, cn string, isCA bool, parent *tls.Certificate, dns ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: dns, IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	signer, signKey := tmpl, any(key)
	if parent != nil {
		signer, signKey = parent.Leaf, parent.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der) // cannot fail: just made
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// proxiedEngine is a test engine that asks for client certificates and
// records the one each request presented, behind the name example.com
// (its certificate's), which only the proxy resolves.
type proxiedEngine struct {
	srv    *httptest.Server
	url    string
	caPEM  string
	mu     sync.Mutex
	certCN []string
	paths  []string
}

func newProxiedEngine(t *testing.T, inner http.Handler) *proxiedEngine {
	t.Helper()
	e := &proxiedEngine{}
	e.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		e.mu.Lock()
		e.certCN, e.paths = append(e.certCN, cn), append(e.paths, r.URL.Path)
		e.mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	e.srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	_, port, _ := net.SplitHostPort(e.srv.Listener.Addr().String())
	e.url = "https://example.com:" + port
	e.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.srv.Certificate().Raw}))
	return e
}

func (e *proxiedEngine) hosts() map[string]string {
	u := strings.TrimPrefix(e.url, "https://")
	return map[string]string{u: e.srv.Listener.Addr().String()}
}

// TestClientThroughProxy: enrollment, a check-in, events and an upgrade's
// download through a CONNECT proxy with credentials, the engine's CA
// pinned and the client certificate presented through the tunnel.
func TestClientThroughProxy(t *testing.T) {
	build := []byte("a build of the agent")
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agent.PathPrefix+"/enroll", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(agent.EnrollResponse{ID: "ag1", Secret: "s", Name: "host"})
	})
	mux.HandleFunc("POST "+agent.PathPrefix+"/checkin", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(agent.CheckinResponse{Name: "host", ConfigHash: "h"})
	})
	mux.HandleFunc("POST "+agent.PathPrefix+"/events", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(agent.EventsResponse{Accepted: 1})
	})
	mux.HandleFunc("GET "+agent.PathPrefix+"/builds/agent", func(w http.ResponseWriter, r *http.Request) { w.Write(build) })
	eng := newProxiedEngine(t, mux)
	px := newConnectProxy(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("agent:pa ss")), eng.hosts())

	l := &Local{Servers: []string{eng.url}, CA: eng.caPEM, StateDir: t.TempDir(),
		Proxy: &agent.Proxy{Mode: agent.ProxyManual, URL: "http://agent:pa%20ss@" + px.addr}}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(l, "test")
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t, "agent-ag1", false, nil)
	c.SetCertificate(&cert)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := c.Enroll(ctx, agent.EnrollRequest{Key: "k"}); err != nil {
		t.Fatal(err)
	}
	c.SetIdentity(&Identity{ID: "ag1", Secret: "s"})
	if _, err := c.Checkin(ctx, agent.CheckinRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := c.SendEvents(ctx, []agent.Event{{Raw: "through the proxy"}}); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := c.Download(ctx, agent.PathPrefix+"/builds/agent", int64(len(build)), &got); err != nil || got.String() != string(build) {
		t.Fatalf("the download: %q %v", got.String(), err)
	}
	seen := px.seen()
	if len(seen) == 0 {
		t.Fatal("nothing went through the proxy")
	}
	for _, s := range seen {
		if s != strings.TrimPrefix(eng.url, "https://") {
			t.Errorf("a tunnel to %s", s)
		}
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.paths) != 4 {
		t.Errorf("the engine saw %v", eng.paths)
	}
	for i, cn := range eng.certCN {
		if cn != "agent-ag1" {
			t.Errorf("%s came without the client certificate (%q)", eng.paths[i], cn)
		}
	}
	rep := c.proxy.report(eng.url)
	if rep.Using.Mode != agent.ProxyManual || rep.Using.Via != px.addr || rep.Falling() {
		t.Errorf("the report: %+v", rep)
	}
}

// TestAgentEnrollsThroughProxy: the whole agent with its agent.json's
// proxy enrolls and checks in through it, reports the route, and keeps
// the setting as the last good one.
func TestAgentEnrollsThroughProxy(t *testing.T) {
	stub := &engine{cfg: agent.Config{Settings: agent.Settings{CheckinSeconds: 10}}}
	eng := newProxiedEngine(t, stub.handler(t))
	px := newConnectProxy(t, "", eng.hosts())
	dir := t.TempDir()
	l := &Local{Servers: []string{eng.url}, CA: eng.caPEM, EnrollKey: "key-1", StateDir: filepath.Join(dir, "state"),
		Proxy: &agent.Proxy{Mode: agent.ProxyManual, URL: "http://" + px.addr}}
	a, err := New(l, "test", quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitFor(t, "a check-in through the proxy", func() bool {
		stub.mu.Lock()
		defer stub.mu.Unlock()
		return stub.checkins > 0
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if f := a.facts(); f.Proxy.Using.Via != px.addr || f.Proxy.Using.From != "local" || !slices.Contains(a.capabilities(), agent.CapProxy) {
		t.Errorf("facts: %+v %v", f.Proxy, a.capabilities())
	}
	b, err := os.ReadFile(filepath.Join(l.StateDir, proxyGoodFile))
	if err != nil || !strings.Contains(string(b), px.addr) {
		t.Errorf("proxy-good.json: %s %v", b, err)
	}
}

// TestPinErrorNamesIssuer: a proxy that inspects TLS shows the agent a
// certificate of its own CA for the engine's name; the agent refuses it
// and names the issuer, and nothing reaches the engine.
func TestPinErrorNamesIssuer(t *testing.T) {
	eng := newProxiedEngine(t, http.NotFoundHandler())
	root := testCert(t, "Test Inspecting Root CA", true, nil)
	forged := testCert(t, "example.com", false, &root, "example.com")
	px := newConnectProxy(t, "", eng.hosts())
	px.inspect = &forged
	l := &Local{Servers: []string{eng.url}, CA: eng.caPEM, StateDir: t.TempDir(), Proxy: &agent.Proxy{Mode: agent.ProxyManual, URL: "http://" + px.addr}}
	c, err := NewClient(l, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.Checkin(ctx, agent.CheckinRequest{})
	var pe *PinError
	if !errors.As(err, &pe) || pe.Issuer != "Test Inspecting Root CA" || pe.Host != "example.com" || pe.Via != px.addr {
		t.Fatalf("not a pin error naming the issuer: %v", err)
	}
	if msg := err.Error(); !strings.Contains(msg, "the certificate for example.com is issued by Test Inspecting Root CA, not the engine's CA: a proxy") ||
		!strings.Contains(msg, "inspecting TLS") || !strings.Contains(msg, "Exempt the engine's address") {
		t.Errorf("the message: %s", msg)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.paths) != 0 {
		t.Errorf("the engine was reached: %v", eng.paths)
	}
}

// TestFirewallRefusal: the engine's firewall's 403 is read with the
// address it saw; the agent waits its check-in interval, logs it once an
// hour, does not take it as its credential refused, and the route counts
// as working (no proxy fallback).
func TestFirewallRefusal(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"this address may not reach the agents' API","kind":"firewall","address":"203.0.113.7"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, _ := OpenState(filepath.Join(dir, "state"))
	st.SaveIdentity(&Identity{ID: "ag1", Secret: "s", Name: "host"})
	var buf bytes.Buffer
	var mu sync.Mutex
	log := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil))
	l := &Local{Servers: []string{srv.URL}, CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})), StateDir: st.Dir}
	a, err := New(l, "test", log)
	if err != nil {
		t.Fatal(err)
	}
	a.identity = &Identity{ID: "ag1", Secret: "s", Name: "host"}
	a.client.SetIdentity(a.identity)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if wait := a.checkin(ctx); wait != agent.DefaultCheckinSeconds*time.Second {
			t.Errorf("waits %v after the firewall's refusal", wait)
		}
	}
	if a.revoked.Load() || a.certRefused.Load() {
		t.Error("taken as the credential or certificate refused")
	}
	mu.Lock()
	logged := buf.String()
	mu.Unlock()
	if strings.Count(logged, "firewall refuses") != 1 || !strings.Contains(logged, "203.0.113.7") {
		t.Errorf("the log:\n%s", logged)
	}
	_, err = a.client.Checkin(ctx, agent.CheckinRequest{})
	var se *SendError
	if !IsFirewall(err) || !errors.As(err, &se) || se.Address != "203.0.113.7" || IsRevoked(err) {
		t.Errorf("the error: %#v", err)
	}
	if errReached(err) != nil {
		t.Error("a firewall's answer counts against the proxy setting")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
