// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// TestTokensForEveryAccount: a readonly account makes its own tokens
// (#364); shared_results is taken, defaulted by the index list, shown in
// the listing, in /api/auth/me under the token and on the token.create
// audit line; every option is checked and a bad one answers 400 with
// the reason.
func TestTokensForEveryAccount(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	viewer := env.login(t, "viewer", testPassword) // readonly

	type made struct {
		name, body string
		want       bool
	}
	secrets := map[string]string{}
	for _, c := range []made{
		{"plain", `{"name":"plain"}`, true},
		{"narrowed", `{"name":"narrowed","indexes":["web"]}`, false},
		{"plain, off", `{"name":"plain, off","shared_results":false}`, false},
		{"narrowed, on", `{"name":"narrowed, on","indexes":["web"],"shared_results":true}`, true},
	} {
		code, body := call(t, viewer, env.srv, "POST", "/api/tokens", c.body)
		if code != 201 {
			t.Fatalf("%s: %d %v", c.name, code, body)
		}
		tok := body["token"].(map[string]any)
		if tok["shared_results"] != c.want {
			t.Errorf("%s: shared_results %v, want %v", c.name, tok["shared_results"], c.want)
		}
		secrets[c.name] = body["secret"].(string)
		// The token says it of itself.
		code, me := bearerCall(t, env, secrets[c.name], "GET", "/api/auth/me", "")
		if code != 200 || me["token"].(map[string]any)["shared_results"] != c.want {
			t.Errorf("%s: /api/auth/me %d %v", c.name, code, me["token"])
		}
	}
	_, body := call(t, viewer, env.srv, "GET", "/api/tokens", "")
	listed := body["tokens"].([]any)
	if len(listed) != 4 {
		t.Fatalf("listing: %v", listed)
	}
	// The listing carries the capabilities a new token may hold, the
	// owner's, described for the builder.
	if caps, _ := body["capabilities"].([]any); len(caps) != 3 || caps[0].(map[string]any)["name"] != "search" || caps[0].(map[string]any)["description"] == "" {
		t.Errorf("the builder's capabilities: %v", body["capabilities"])
	}
	for _, x := range listed {
		tok := x.(map[string]any)
		if _, ok := tok["shared_results"].(bool); !ok || tok["hash"] != "" {
			t.Errorf("listed: %v", tok)
		}
	}
	lines := auditLines(t, env.dir, "token.create")
	if len(lines) != 4 {
		t.Fatalf("token.create lines: %v", lines)
	}
	for _, l := range lines {
		if _, ok := l.Details["shared_results"].(bool); !ok || l.Actor != "viewer" {
			t.Errorf("token.create without shared_results: %+v", l)
		}
	}
	// A readonly token reads no more than its owner: it cannot save a
	// search or make a dashboard, and cannot make another token.
	code, body := call(t, viewer, env.srv, "POST", "/api/tokens", `{"name":"full","scope":"full"}`)
	if code != 201 {
		t.Fatalf("full: %d %v", code, body)
	}
	full := body["secret"].(string)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/saved", `{"title":"t","query":"index=web"}`},
		{"POST", "/api/dashboards", `{"title":"d"}`},
		{"POST", "/api/tokens", `{"name":"again"}`},
		{"GET", "/api/users", ""},
	} {
		if code, _ := bearerCall(t, env, full, c.method, c.path, c.body); code != 403 {
			t.Errorf("a readonly account's full token, %s %s: %d", c.method, c.path, code)
		}
	}
	if code, _ := bearerCall(t, env, full, "GET", "/api/auth/me", ""); code != 200 {
		t.Errorf("a readonly account's full token: %d", code)
	}

	// Validation: each refusal is a 400 with the reason, and nothing is
	// made or audited as made.
	before := len(auditLines(t, env.dir, "token.create"))
	for _, c := range []struct{ name, body, want string }{
		{"no name", `{"name":" "}`, "name"},
		{"a bad scope", `{"name":"x","scope":"everything"}`, "scope"},
		{"a negative expiry", `{"name":"x","ttl_hours":-1}`, "ttl_hours"},
		{"an expiry past ten years", `{"name":"x","ttl_hours":100000}`, "ttl_hours"},
		{"shared_results not a boolean", `{"name":"x","shared_results":"yes"}`, "bad request body"},
		{"indexes not a list", `{"name":"x","indexes":"web"}`, "bad request body"},
		{"an index the owner does not read", `{"name":"x","indexes":["_audit"]}`, "within the account's own"},
		{"a bad pattern", `{"name":"x","indexes":["we b"]}`, "index pattern"},
		{"a capability the owner lacks", `{"name":"x","scope":"full","capabilities":["searches.save"]}`, "the account does not"},
		{"a search token without search", `{"name":"x","capabilities":["dashboards.read"]}`, "needs the search capability"},
		{"a saved search that is not there", `{"name":"x","saved_search":"nope"}`, "saved search"},
	} {
		code, body := call(t, viewer, env.srv, "POST", "/api/tokens", c.body)
		if code != 400 || !strings.Contains(body["error"].(string), c.want) {
			t.Errorf("%s: %d %v, want 400 naming %q", c.name, code, body, c.want)
		}
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/tokens", ""); len(body["tokens"].([]any)) != 5 {
		t.Errorf("a refused token was made: %v", body["tokens"])
	}
	for _, l := range auditLines(t, env.dir, "token.create")[before:] {
		if l.OK {
			t.Errorf("a refusal audited as made: %+v", l)
		}
	}
	// The API description has the token endpoints and the option.
	_, doc := call(t, viewer, env.srv, "GET", "/api/v1/openapi.json", "")
	paths, _ := doc["paths"].(map[string]any)
	tokens, _ := paths["/api/tokens"].(map[string]any)
	req, _ := doc["components"].(map[string]any)["schemas"].(map[string]any)["TokenRequest"].(map[string]any)
	if tokens["post"] == nil || paths["/api/tokens/{id}"] == nil || paths["/api/auth/me"] == nil || req["properties"].(map[string]any)["shared_results"] == nil {
		t.Errorf("openapi lacks the token endpoints or shared_results")
	}
	// A token still makes no token, whatever it holds.
	if code, _ := bearerCall(t, env, secrets["plain"], "POST", "/api/tokens", `{"name":"x"}`); code != 403 {
		t.Errorf("a token made a token: %d", code)
	}
}

// TestTokenSharedResultsGate: a token reads a job shared by link only
// when its shared_results allows it; one that does not reads the job as
// it would without the share (its own, an admin's view), and a session
// is not affected (D364-2).
func TestTokenSharedResultsGate(t *testing.T) {
	s := &Server{}
	res := &SearchResponse{Indexes: []string{"web"}}
	yes, no := true, false
	tokenOf := func(indexes []string, shared *bool) auth.Token {
		return auth.Token{Indexes: indexes, SharedResults: shared}
	}
	as := func(via string, tok auth.Token, indexes ...string) *http.Request {
		p := principal{User: auth.User{Name: "reader"}, Via: via, Token: tok, Access: auth.Access{Indexes: indexes}}
		return httptest.NewRequest("GET", "/api/v1/jobs/x/results", nil).WithContext(context.WithValue(context.Background(), principalKey{}, p))
	}
	shared := &jobShare{By: "alice", Until: time.Now().Add(time.Hour)}
	for _, c := range []struct {
		name        string
		r           *http.Request
		reads, want bool
	}{
		{"a session", as("session", auth.Token{}, "other"), true, true},
		{"a token without an index list (default on)", as("token", tokenOf(nil, nil), "other"), true, true},
		{"a token with an index list (default off)", as("token", tokenOf([]string{"other"}, nil), "other"), false, false},
		{"a token without an index list, off", as("token", tokenOf(nil, &no), "other"), false, false},
		{"a token with an index list, on", as("token", tokenOf([]string{"other"}, &yes), "other"), true, true},
		{"a token, off, whose access covers the job", as("token", tokenOf([]string{"web"}, &no), "web"), false, true},
	} {
		// The owner's own shared job, its owner's access since narrowed:
		// the share opens it for the owner, but not for a token that
		// does not read shared results.
		w := httptest.NewRecorder()
		if got := s.mayRead(w, c.r, &jobRead{looked: true, share: shared}, res); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		p, _ := principalFrom(c.r.Context())
		if p.readsShared() != c.reads {
			t.Errorf("%s: readsShared %v", c.name, p.readsShared())
		}
	}
}

// TestTokensSayHowToTrustTheEngine: GET /api/tokens tells the token page
// how a client trusts the engine's certificate, for its "try it" curl
// (#456): public needs nothing; the local CA gives the key pin.
func TestTokensSayHowToTrustTheEngine(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	code, body := call(t, env.admin, env.srv, "GET", "/api/tokens", "")
	if code != 200 {
		t.Fatalf("tokens: %d %v", code, body)
	}
	tls, _ := body["tls"].(map[string]any)
	if tls["public"] != true || tls["pin"] != nil {
		t.Errorf("no TLS configured: tls = %v, want public and no pin", tls)
	}

	pin := "sha256//" + strings.Repeat("Q", 43) + "="
	local := newTest(t, log.handler, func(c *Config) {
		c.AgentTrust = func() (string, bool) { return "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n", false }
		c.AgentPin = func() string { return pin }
	})
	code, body = call(t, local.admin, local.srv, "GET", "/api/tokens", "")
	if code != 200 {
		t.Fatalf("tokens: %d %v", code, body)
	}
	tls, _ = body["tls"].(map[string]any)
	if tls["public"] != false || tls["pin"] != pin {
		t.Errorf("local CA: tls = %v, want not public and the pin", tls)
	}
}
