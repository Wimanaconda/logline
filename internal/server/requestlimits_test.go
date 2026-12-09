// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/sso"
)

func okCH(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
}

// TestServerTimeouts: the main listener's limits, and a client that
// sends its body too slowly is cut at the read timeout while one whose
// answer takes longer than that is not.
func TestServerTimeouts(t *testing.T) {
	env := newTest(t, okCH)
	srv := env.server.httpServer()
	if srv.ReadTimeout != 5*time.Minute || srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 2*time.Minute || srv.MaxHeaderBytes != 64<<10 || srv.WriteTimeout != 0 {
		t.Errorf("limits: read %v header %v idle %v max header %d write %v", srv.ReadTimeout, srv.ReadHeaderTimeout, srv.IdleTimeout, srv.MaxHeaderBytes, srv.WriteTimeout)
	}

	env.server.readTimeout = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := env.server.httpServer()
	go hs.Serve(ln) // best effort: Close below ends it
	t.Cleanup(func() { hs.Close() })

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nX-Logline-Client: web\r\nContent-Length: 100\r\n\r\n{\"user")
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second)) // best effort: a test bound
	for {
		// A byte every 100 ms: never done, never idle.
		if _, err := conn.Write([]byte("x")); err != nil {
			break
		}
		buf := make([]byte, 512)
		conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // best effort: a test bound
		if _, err := conn.Read(buf); err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				break // the server answered or closed
			}
		} else {
			break
		}
		if time.Since(start) > 4*time.Second {
			t.Fatal("a slow body was not cut")
		}
	}
	if took := time.Since(start); took > 3*time.Second || took < 250*time.Millisecond {
		t.Errorf("cut after %v, read timeout 300ms", took)
	}

	// The read timeout bounds reading, not answering: a request read in
	// time is answered however long its handler takes (a sign-in, whose
	// hashing takes longer than this timeout on most machines).
	env.server.readTimeout = 20 * time.Millisecond
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs2 := env.server.httpServer()
	go hs2.Serve(ln2) // best effort: Close below ends it
	t.Cleanup(func() { hs2.Close() })
	req, _ := http.NewRequest("POST", "http://"+ln2.Addr().String()+"/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+testPassword+`"}`))
	req.Header.Set(ClientHeader, "web")
	t0 := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("a sign-in read in time, answered after %v: %d", time.Since(t0), resp.StatusCode)
	}
}

// TestHSTS: present over TLS and with --secure-cookies, absent on plain
// HTTP and when turned off.
func TestHSTS(t *testing.T) {
	get := func(c *http.Client, u string) string {
		t.Helper()
		resp, err := c.Get(u + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.Header.Get("Strict-Transport-Security")
	}
	plain := newTest(t, okCH)
	if h := get(http.DefaultClient, plain.srv.URL); h != "" {
		t.Errorf("plain HTTP: %q", h)
	}
	tlsSrv := httptest.NewTLSServer(plain.server)
	defer tlsSrv.Close()
	if h := get(tlsSrv.Client(), tlsSrv.URL); h != "max-age=31536000" {
		t.Errorf("TLS: %q", h)
	}
	proxied := newTest(t, okCH, func(c *Config) { c.SecureCookies = true })
	if h := get(http.DefaultClient, proxied.srv.URL); h != "max-age=31536000" {
		t.Errorf("--secure-cookies: %q", h)
	}
	off := newTest(t, okCH, func(c *Config) { c.NoHSTS = true })
	offTLS := httptest.NewUnstartedServer(off.server)
	offTLS.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	offTLS.StartTLS()
	defer offTLS.Close()
	if h := get(offTLS.Client(), offTLS.URL); h != "" {
		t.Errorf("turned off: %q", h)
	}
}

// TestSecurityHeaders: the UI's policy headers (the DAST findings of
// #417), and no-store on API answers but not on the UI's files.
func TestSecurityHeaders(t *testing.T) {
	env := newTest(t, okCH)
	head := func(c *http.Client, path string) http.Header {
		t.Helper()
		req, _ := http.NewRequest("GET", env.srv.URL+path, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body) // best effort: only the headers are checked
		resp.Body.Close()
		return resp.Header
	}
	for _, path := range []string{"/", "/static/app.js", "/api/auth/me", "/healthz"} {
		h := head(env.admin, path)
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"form-action 'self'", "base-uri 'self'", "frame-ancestors 'none'", "script-src 'self'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP lacks %s: %q", path, want, csp)
			}
		}
		if pp := h.Get("Permissions-Policy"); !strings.Contains(pp, "camera=()") || !strings.Contains(pp, "geolocation=()") || !strings.Contains(pp, "fullscreen=(self)") || !strings.Contains(pp, "clipboard-write=(self)") {
			t.Errorf("%s: Permissions-Policy %q", path, pp)
		}
		if h.Get("Cross-Origin-Opener-Policy") != "same-origin" || h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("%s: COOP %q CORP %q", path, h.Get("Cross-Origin-Opener-Policy"), h.Get("Cross-Origin-Resource-Policy"))
		}
	}
	if cc := head(env.admin, "/api/auth/me").Get("Cache-Control"); cc != "no-store" {
		t.Errorf("an API answer: Cache-Control %q", cc)
	}
	if cc := head(http.DefaultClient, "/api/auth/me").Get("Cache-Control"); cc != "no-store" {
		t.Errorf("an API error: Cache-Control %q", cc)
	}
	if cc := head(env.admin, "/api/spl/vocabulary").Get("Cache-Control"); cc == "no-store" {
		t.Errorf("the vocabulary keeps its own caching: %q", cc)
	}
	for _, path := range []string{"/", "/static/app.js"} {
		if cc := head(env.admin, path).Get("Cache-Control"); cc == "no-store" {
			t.Errorf("%s: Cache-Control %q", path, cc)
		}
	}
}

// TestBudgets: the 11th export in a minute answers 429 with Retry-After;
// the budget is the account's and the endpoint's, and can be turned off.
func TestBudgets(t *testing.T) {
	env := newTest(t, okCH)
	viewer := env.login(t, "viewer", testPassword)
	for i := range DefaultBudget {
		if code, out := call(t, env.admin, env.srv, "GET", "/api/dashboards/nope/export?format=pdf", ""); code == http.StatusTooManyRequests {
			t.Fatalf("export %d: %d %v", i+1, code, out)
		}
	}
	req, _ := http.NewRequest("GET", env.srv.URL+"/api/dashboards/nope/export?format=pdf", nil)
	resp, err := env.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out) // best effort: checked below
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || out["kind"] != "busy" || resp.Header.Get("Retry-After") == "" {
		t.Errorf("export 11: %d %v Retry-After %q", resp.StatusCode, out, resp.Header.Get("Retry-After"))
	}
	// Another account, another endpoint: their own budgets.
	if code, out := call(t, viewer, env.srv, "GET", "/api/dashboards/nope/export?format=pdf", ""); code == http.StatusTooManyRequests {
		t.Errorf("another account: %d %v", code, out)
	}
	if code, out := call(t, env.admin, env.srv, "POST", "/api/destinations/preview", "{}"); code == http.StatusTooManyRequests {
		t.Errorf("another endpoint: %d %v", code, out)
	}
	// Not a budgeted endpoint: never.
	for range 2 * DefaultBudget {
		if code, _ := call(t, env.admin, env.srv, "GET", "/api/auth/me", ""); code != 200 {
			t.Fatalf("an endpoint without a budget: %d", code)
		}
	}
	off := newTest(t, okCH, func(c *Config) { c.BudgetPerMinute = -1 })
	for i := range 2 * DefaultBudget {
		if code, _ := call(t, off.admin, off.srv, "GET", "/api/dashboards/nope/export", ""); code == http.StatusTooManyRequests {
			t.Fatalf("budgets off, export %d: 429", i+1)
		}
	}
}

func TestBudgetBucket(t *testing.T) {
	var b budgets
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	for i := range 10 {
		if ok, _ := b.take("k", 10, now); !ok {
			t.Fatalf("call %d refused", i+1)
		}
	}
	ok, wait := b.take("k", 10, now)
	if ok || wait != 6*time.Second {
		t.Errorf("call 11: %v, wait %v", ok, wait)
	}
	now = now.Add(6 * time.Second)
	if ok, _ := b.take("k", 10, now); !ok {
		t.Error("refused after a call's worth of time")
	}
	// Past the table's cap the idle buckets go.
	for i := range maxBuckets {
		b.take(fmt.Sprint(i), 10, now) // best effort: filling the table
	}
	now = now.Add(time.Minute)
	b.take("new", 10, now) // best effort: makes room
	if n := len(b.m); n > 2 {
		t.Errorf("%d buckets after the idle ones were pruned", n)
	}
}

// TestBusyAndFlowAnswers: the answers for no hashing slot and for too
// many flows waiting.
func TestBusyAndFlowAnswers(t *testing.T) {
	w := httptest.NewRecorder()
	if !writeBusy(w, fmt.Errorf("checking: %w", auth.ErrBusy)) || w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != busyRetry || !strings.Contains(w.Body.String(), `"kind":"busy"`) {
		t.Errorf("busy: %d %q %s", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	if writeBusy(httptest.NewRecorder(), auth.ErrBadCredentials) {
		t.Error("a wrong password answered busy")
	}
	w = httptest.NewRecorder()
	if !tooManyFlows(w, sso.ErrTooManyFlows) || w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != flowsRetry {
		t.Errorf("flows: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
}

// TestSessionFixation: a sign-in ends the session the browser brought
// and starts a new one; the planted id is worth nothing after.
func TestSessionFixation(t *testing.T) {
	env := newTest(t, okCH)
	planted, err := env.auth.CreateSession("viewer", "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(env.srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: SessionCookie, Value: planted, Path: "/"}})
	c := &http.Client{Jar: jar}
	if code, out := call(t, c, env.srv, "POST", "/api/auth/login", `{"username":"admin","password":"`+testPassword+`"}`); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	if _, err := env.auth.Session(planted); !errors.Is(err, auth.ErrNoSession) {
		t.Errorf("the planted session survived the sign-in: %v", err)
	}
	var now string
	for _, ck := range jar.Cookies(u) {
		if ck.Name == SessionCookie {
			now = ck.Value
		}
	}
	if now == "" || now == planted {
		t.Error("the sign-in kept the planted session id")
	}
	if code, out := call(t, c, env.srv, "GET", "/api/auth/me", ""); code != 200 || out["user"].(map[string]any)["name"] != "admin" {
		t.Errorf("the new session: %d %v", code, out)
	}
}
