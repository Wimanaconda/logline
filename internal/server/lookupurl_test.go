// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/lookup"
)

// TestURLLookups: a lookup made from its first fetch, its header value
// never returned, fetched again on demand, and a failed fetch reported
// with the contents kept.
func TestURLLookups(t *testing.T) {
	var down atomic.Bool
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() || r.Header.Get("X-Token") != "t0ken" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		w.Write([]byte("ip,list\n203.0.113.9,bad\n198.51.100.77,bad\n"))
	}))
	defer feed.Close()
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	pat := env.account(t, "pat", auth.RolePower)
	viewer := env.login(t, "viewer", testPassword)

	// The default rule refuses the test server's loopback address.
	code, body := call(t, pat, env.srv, "PUT", "/api/lookups/threats", `{"kind":"url","url":"`+feed.URL+`","header":"X-Token","value":"t0ken"}`)
	if code != 502 || !strings.Contains(body["error"].(string), "not fetched from 127.0.0.1") {
		t.Fatalf("loopback: %d %v", code, body)
	}
	env.server.fetchAllow = func(netip.Addr) bool { return true }
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/lookups/threats", `{"kind":"url","url":"`+feed.URL+`"}`); code != 403 {
		t.Errorf("viewer: %d", code)
	}
	code, body = call(t, pat, env.srv, "PUT", "/api/lookups/threats", `{"kind":"url","url":"`+feed.URL+`","every_s":3600,"header":"X-Token","value":"t0ken","description":"feed"}`)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	src := body["lookup"].(map[string]any)["source"].(map[string]any)
	if src["value"] != nil || src["value_set"] != true || src["last_rows"] != float64(2) {
		t.Errorf("source shown: %v", src)
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/lookups", ""); code != 200 || strings.Contains(fmt2(body), "sealed") || strings.Contains(fmt2(body), "t0ken") {
		t.Errorf("the list shows the value: %v", body)
	}
	if code, body := call(t, pat, env.srv, "POST", "/api/lookups/threats/fetch", ""); code != 200 || body["lookup"].(map[string]any)["rows"] != float64(2) {
		t.Errorf("fetch: %d %v", code, body)
	}
	// Changing the schedule without the value keeps it.
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/threats", `{"kind":"url","url":"`+feed.URL+`","every_s":7200,"header":"X-Token"}`); code != 200 {
		t.Errorf("update keeping the value: %d %v", code, body)
	}
	down.Store(true)
	code, body = call(t, pat, env.srv, "POST", "/api/lookups/threats/fetch", "")
	if code != 502 || body["lookup"].(map[string]any)["rows"] != float64(2) || !strings.Contains(fmt2(body["lookup"]), "403") {
		t.Errorf("failed fetch: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/threats", `{"kind":"url","url":"gopher://x"}`); code != 400 {
		t.Errorf("bad URL: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/plain", `{"csv":"a\n1\n"}`); code != 201 {
		t.Fatalf("plain: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/lookups/plain/fetch", ""); code != 400 {
		t.Errorf("fetch of a CSV lookup: %d", code)
	}
}

// fmt2 is a response as text, to look for what must not be in it.
func fmt2(v any) string { return fmt.Sprint(v) }
