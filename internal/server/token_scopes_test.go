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

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/saved"
)

// bearerCall calls the API with an API token.
func bearerCall(t *testing.T, env *testEnv, secret, method, path, payload string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, env.srv.URL+path, strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestTokenScopes: a token narrowed to some capabilities has those of
// its owner's and no more, and a token for one saved search fetches that
// search's results and calls nothing else (D131-3, D131-4).
func TestTokenScopes(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if strings.Contains(string(q), "version()") {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[\"7\"]\n")
	}, func(c *Config) {
		ds, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := saved.Open(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards, c.Saved = ds, ss
	})
	if _, err := env.auth.CreateUser("dana", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	dana := env.login(t, "dana", testPassword)

	// Capabilities: only ones she holds.
	if code, body := call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"x","scope":"full","capabilities":["users.write"]}`); code != 400 || !strings.Contains(body["error"].(string), "the account does not") {
		t.Errorf("a capability she lacks: %d %v", code, body)
	}
	if code, body := call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"x","scope":"full","capabilities":["nope"]}`); code != 400 {
		t.Errorf("an unknown capability: %d %v", code, body)
	}
	code, body := call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"screen","scope":"full","capabilities":["search","dashboards.read"," search"]}`)
	if code != 201 || fmt.Sprint(body["token"].(map[string]any)["capabilities"]) != "[search dashboards.read]" {
		t.Fatalf("create: %d %v", code, body)
	}
	screen := body["secret"].(string)
	code, me := bearerCall(t, env, screen, "GET", "/api/auth/me", "")
	if caps := me["access"].(map[string]any)["capabilities"]; code != 200 || fmt.Sprint(caps) != "[search dashboards.read]" {
		t.Errorf("the token's capabilities: %d %v", code, caps)
	}
	if code, _ := bearerCall(t, env, screen, "GET", "/api/dashboards", ""); code != 200 {
		t.Errorf("dashboards with dashboards.read: %d", code)
	}
	if code, _ := bearerCall(t, env, screen, "POST", "/api/saved", `{"title":"t","query":"index=web"}`); code != 403 {
		t.Errorf("saving a search without searches.save: %d", code)
	}
	// Her role loses dashboards.read: so does the token.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"role":"readonly"}`); code != 200 {
		t.Fatalf("role change: %d %v", code, body)
	}
	code, me = bearerCall(t, env, screen, "GET", "/api/auth/me", "")
	if caps := fmt.Sprint(me["access"].(map[string]any)["capabilities"]); code != 200 || strings.Contains(caps, "alerts") || !strings.Contains(caps, "search") {
		t.Errorf("after her role changed: %v", caps)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"role":"power"}`); code != 200 {
		t.Fatalf("role back: %d %v", code, body)
	}
	// A role change ended her sessions (#413); her tokens stay.
	if code, _ := call(t, dana, env.srv, "GET", "/api/auth/me", ""); code != 401 {
		t.Errorf("her session after a role change: %d", code)
	}
	dana = env.login(t, "dana", testPassword)

	// One saved search: hers, or a shared one; never someone's private one.
	if code, body := call(t, dana, env.srv, "POST", "/api/saved", `{"title":"Web errors","query":"index=web status>=500 | stats count"}`); code != 201 {
		t.Fatalf("save: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", `{"title":"Admin only","query":"index=_audit | stats count"}`); code != 201 {
		t.Fatalf("admin's save: %d %v", code, body)
	}
	if code, body := call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"y","saved_search":"admin-only"}`); code != 400 || !strings.Contains(body["error"].(string), "that you can see") {
		t.Errorf("someone's private search: %d %v", code, body)
	}
	code, body = call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"wallboard","saved_search":"web-errors"}`)
	if code != 201 || body["token"].(map[string]any)["saved_search"] != "web-errors" {
		t.Fatalf("create: %d %v", code, body)
	}
	wall := body["secret"].(string)
	code, res := bearerCall(t, env, wall, "GET", "/api/saved/web-errors/results", "")
	if code != 200 || res["count"] != float64(1) {
		t.Errorf("results: %d %v", code, res)
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/search", `{"query":"index=web"}`},
		{"GET", "/api/saved/admin-only/results", ""},
		{"GET", "/api/auth/me", ""},
		{"POST", "/api/saved/web-errors/run", ""},
	} {
		if code, out := bearerCall(t, env, wall, c.method, c.path, c.body); code != 403 || !strings.Contains(fmt.Sprint(out["error"]), "limited to the results of the saved search web-errors") {
			t.Errorf("%s %s: %d %v", c.method, c.path, code, out)
		}
	}
	// A session may fetch the results of any search it can see.
	if code, _ := call(t, dana, env.srv, "GET", "/api/saved/web-errors/results", ""); code != 200 {
		t.Errorf("results in a session: %d", code)
	}
	if code, _ := call(t, dana, env.srv, "GET", "/api/saved/admin-only/results", ""); code != 404 {
		t.Errorf("someone's private search in a session: %d", code)
	}
	lines := auditLines(t, env.dir, "token.create")
	if last := lines[len(lines)-1]; last.Details["saved_search"] != "web-errors" {
		t.Errorf("token.create audit: %+v", last.Details)
	}
}
