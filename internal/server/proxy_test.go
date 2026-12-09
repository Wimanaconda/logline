// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestTrustedProxies covers the setting and what it changes: the client
// address behind a trusted proxy comes from X-Forwarded-For, the public
// URL from X-Forwarded-Proto and X-Forwarded-Host, and from an untrusted
// peer the headers mean nothing.
func TestTrustedProxies(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	// The test server's peer is 127.0.0.1; trusting the loopback network
	// stands in for trusting the proxy's address.
	// Logins go through a client without a cookie jar, so the viewer's
	// session never lands in the admin's.
	plain := &http.Client{}
	forwarded := func(c *http.Client, method, path, body string, headers map[string]string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, env.srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ClientHeader, "web")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	login := `{"username":"viewer","password":"` + testPassword + `"}`
	proxyHeaders := map[string]string{"X-Forwarded-For": "203.0.113.9, 10.1.2.3", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "logs.example.com"}

	// Nothing trusted yet: the headers are ignored.
	if code, _ := forwarded(plain, "POST", "/api/auth/login", login, proxyHeaders); code != 200 {
		t.Fatalf("login: %d", code)
	}
	logins := auditLines(t, env.dir, "login")
	if len(logins) == 0 || logins[len(logins)-1].IP != "127.0.0.1" {
		t.Errorf("untrusted peer's forwarded address was believed: %+v", logins)
	}
	if code, body := forwarded(env.admin, "GET", "/api/sso/providers", "", proxyHeaders); code != 200 || body["redirect_base"] != env.srv.URL || body["forwarded_from"] != "" {
		t.Errorf("redirect base from an untrusted peer: %d %v %v", code, body["redirect_base"], body["forwarded_from"])
	}

	// Set the proxies: validated and normalized, audited and in the list.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":["127.0.0.1","10.0.0.0/8","not an address"]}`); code != 400 || !strings.Contains(body["error"].(string), "not an address") {
		t.Errorf("bad entry: %d %v", code, body)
	}
	code, body := call(t, env.admin, env.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":[" 127.0.0.1 ","10.0.0.0/8","","10.0.0.0/8"]}`)
	if code != 200 || fmt.Sprint(body["trusted_proxies"]) != "[127.0.0.1/32 10.0.0.0/8]" {
		t.Fatalf("set: %d %v", code, body)
	}
	if ev := auditLines(t, env.dir, "sso.trusted_proxies.update"); len(ev) != 2 || !ev[1].OK || ev[0].OK {
		t.Errorf("audit: %+v", ev)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/sso/providers", ""); code != 200 || fmt.Sprint(body["trusted_proxies"]) != "[127.0.0.1/32 10.0.0.0/8]" {
		t.Errorf("list: %d %v", code, body["trusted_proxies"])
	}

	// Trusted: the client is the rightmost hop that is not a proxy, and
	// the browser's scheme and host make the redirect base.
	if code, _ := forwarded(plain, "POST", "/api/auth/login", login, proxyHeaders); code != 200 {
		t.Fatalf("login behind proxy: %d", code)
	}
	logins = auditLines(t, env.dir, "login")
	if logins[len(logins)-1].IP != "203.0.113.9" {
		t.Errorf("client behind the proxy = %q", logins[len(logins)-1].IP)
	}
	if code, body := forwarded(env.admin, "GET", "/api/sso/providers", "", proxyHeaders); code != 200 || body["redirect_base"] != "https://logs.example.com" || body["forwarded_from"] != "127.0.0.1" {
		t.Errorf("redirect base behind the proxy: %d %v %v", code, body["redirect_base"], body["forwarded_from"])
	}
	// X-Real-IP serves when there is no X-Forwarded-For; a port on the
	// address is dropped; every hop trusted leaves the outermost.
	if code, _ := forwarded(plain, "POST", "/api/auth/login", login, map[string]string{"X-Real-IP": "198.51.100.7:4411"}); code != 200 {
		t.Fatal("login with X-Real-IP")
	}
	if code, _ := forwarded(plain, "POST", "/api/auth/login", login, map[string]string{"X-Forwarded-For": "10.9.9.9"}); code != 200 {
		t.Fatal("login with a trusted hop only")
	}
	logins = auditLines(t, env.dir, "login")
	if n := len(logins); logins[n-2].IP != "198.51.100.7" || logins[n-1].IP != "10.9.9.9" {
		t.Errorf("real ip / all trusted: %q %q", logins[n-2].IP, logins[n-1].IP)
	}
	// A bogus hop is not an address: the request's own peer stands.
	if code, _ := forwarded(plain, "POST", "/api/auth/login", login, map[string]string{"X-Forwarded-For": "evil"}); code != 200 {
		t.Fatal("login with a bogus hop")
	}
	logins = auditLines(t, env.dir, "login")
	if logins[len(logins)-1].IP != "127.0.0.1" {
		t.Errorf("bogus hop believed: %q", logins[len(logins)-1].IP)
	}
	// The session cookie is Secure when the proxy says the browser used https.
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/auth/login", strings.NewReader(login))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var secure bool
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			secure = c.Secure
		}
	}
	if !secure {
		t.Errorf("session cookie behind a TLS proxy is not Secure: %v", resp.Header["Set-Cookie"])
	}

	// Cleared: back to the peer's own address.
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":[]}`); code != 200 {
		t.Fatalf("clear: %d", code)
	}
	if code, _ := forwarded(plain, "POST", "/api/auth/login", login, proxyHeaders); code != 200 {
		t.Fatal("login after clearing")
	}
	logins = auditLines(t, env.dir, "login")
	if logins[len(logins)-1].IP != "127.0.0.1" {
		t.Errorf("after clearing: %q", logins[len(logins)-1].IP)
	}
}
