// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestEveryBuiltinRoleMakesTokens: the four built-in roles hold
// tokens.write (#364), each still holding everything the one below it
// holds, and a readonly account's token reads no more than it does.
func TestEveryBuiltinRoleMakesTokens(t *testing.T) {
	s := newStore(t)
	defs := map[Role]RoleDef{}
	for _, d := range s.Roles() {
		defs[d.Name] = d
	}
	order := []Role{RoleReadOnly, RoleUser, RolePower, RoleAdmin}
	for i, r := range order {
		d := defs[r]
		if !slices.Contains(d.Capabilities, CapTokensWrite) {
			t.Errorf("%s lacks tokens.write: %v", r, d.Capabilities)
		}
		seen := map[Capability]bool{}
		for _, c := range d.Capabilities {
			if seen[c] {
				t.Errorf("%s holds %s twice", r, c)
			}
			seen[c] = true
		}
		if i > 0 {
			for _, c := range defs[order[i-1]].Capabilities {
				if !seen[c] {
					t.Errorf("%s lacks %s, which %s holds", r, c, order[i-1])
				}
			}
		}
	}
	if got := defs[RoleReadOnly].Capabilities; len(got) != 3 {
		t.Errorf("readonly: %v", got)
	}

	if _, err := s.CreateUser("rita", "", RoleReadOnly, "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	secret, _, err := s.CreateTokenWith("rita", TokenOptions{Name: "script", Scope: "full"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.TokenAuth(secret)
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := s.Access("rita")
	if got := tok.Narrow(owner); !owner.Covers(got) || got.Can(CapDashboardsWrite) || got.Can(CapSearchesSave) {
		t.Errorf("a readonly account's full token: %+v", got)
	}
	// A readonly account cannot hand a token what it does not hold.
	if _, _, err := s.CreateTokenWith("rita", TokenOptions{Name: "x", Scope: "full", Capabilities: []Capability{CapSearchesSave}}); err == nil {
		t.Error("a readonly account's token took searches.save")
	}
}

// TestTokenSharedResults: shared_results is stored at creation, its
// default is on for a token without an index list and off for one with
// one, an explicit value wins either way, and tokens stored before the
// setting existed follow the same default.
func TestTokenSharedResults(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser("alice", "", RoleUser, "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	cases := []struct {
		name    string
		indexes []string
		shared  *bool
		want    bool
	}{
		{"no index list", nil, nil, true},
		{"an index list", []string{"web"}, nil, false},
		{"no index list, off", nil, &no, false},
		{"an index list, on", []string{"web"}, &yes, true},
	}
	secrets := map[string]string{}
	for _, c := range cases {
		secret, tok, err := s.CreateTokenWith("alice", TokenOptions{Name: c.name, Scope: "search", Indexes: c.indexes, SharedResults: c.shared})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		secrets[c.name] = secret
		if tok.SharedResults == nil || *tok.SharedResults != c.want || tok.ReadsShared() != c.want {
			t.Errorf("%s: created with %v, want %v", c.name, tok.SharedResults, c.want)
		}
		got, _, err := s.TokenAuth(secret)
		if err != nil || got.ReadsShared() != c.want {
			t.Errorf("%s: in use %v (%v), want %v", c.name, got.ReadsShared(), err, c.want)
		}
	}
	for _, tok := range s.Tokens("alice") {
		if tok.SharedResults == nil {
			t.Errorf("%s: the listing leaves shared_results out", tok.Name)
		}
	}

	// Tokens stored before #364 carry no shared_results: take it out of
	// the stored document and open the store again.
	path := filepath.Join(dir, "tokens.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored []map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	for _, m := range stored {
		if _, ok := m["shared_results"]; !ok {
			t.Errorf("%v: shared_results not stored", m["name"])
		}
		delete(m, "shared_results")
	}
	raw, _ = json.Marshal(stored)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		want := SharedResultsDefault(c.indexes)
		got, _, err := old.TokenAuth(secrets[c.name])
		if err != nil || got.ReadsShared() != want || got.SharedResults == nil || *got.SharedResults != want {
			t.Errorf("%s stored without the setting: %v (%v), want %v", c.name, got.ReadsShared(), err, want)
		}
	}
	for _, tok := range old.Tokens("") {
		if want := len(tok.Indexes) == 0; tok.SharedResults == nil || *tok.SharedResults != want {
			t.Errorf("%s listed: %v, want %v", tok.Name, tok.SharedResults, want)
		}
	}
	// The listing's filled-in value is not written back: the stored
	// document still says nothing, so the default keeps applying.
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), "shared_results") {
		t.Errorf("listing wrote the default back: %s", raw)
	}
}

// TestTokenValidation: every option is checked when the token is made.
func TestTokenValidation(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateUser("alice", "", RoleUser, "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		o    TokenOptions
		want string
	}{
		{"no name", TokenOptions{Scope: "search"}, "name"},
		{"a long name", TokenOptions{Name: strings.Repeat("x", 101), Scope: "search"}, "name"},
		{"a bad scope", TokenOptions{Name: "x", Scope: "admin"}, "scope"},
		{"a negative lifetime", TokenOptions{Name: "x", Scope: "search", TTL: -time.Hour}, "expiry"},
		{"a lifetime past ten years", TokenOptions{Name: "x", Scope: "search", TTL: MaxTokenTTL + time.Hour}, "expiry"},
		{"a bad index pattern", TokenOptions{Name: "x", Scope: "search", Indexes: []string{"we b"}}, "index pattern"},
		{"an index the owner does not read", TokenOptions{Name: "x", Scope: "search", Indexes: []string{"_audit"}}, "within the account's own"},
		{"an unknown capability", TokenOptions{Name: "x", Scope: "full", Capabilities: []Capability{"root.everything"}}, "unknown capability"},
		{"a capability the owner lacks", TokenOptions{Name: "x", Scope: "full", Capabilities: []Capability{CapUsersWrite}}, "the account does not"},
		{"a bad saved search id", TokenOptions{Name: "x", Scope: "search", SavedSearch: "Web Errors"}, "not a saved search id"},
		{"a saved search without search", TokenOptions{Name: "x", Scope: "search", SavedSearch: "web-errors", Capabilities: []Capability{CapDashboardsRead}}, "needs the search capability"},
		{"a search token without search", TokenOptions{Name: "x", Scope: "search", Capabilities: []Capability{CapDashboardsRead}}, "needs the search capability"},
	} {
		if _, _, err := s.CreateTokenWith("alice", c.o); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
	if len(s.Tokens("alice")) != 0 {
		t.Errorf("a refused token was stored: %v", s.Tokens("alice"))
	}
	// A full token for a dashboard screen holds no search, and that is fine.
	if _, _, err := s.CreateTokenWith("alice", TokenOptions{Name: "screen", Scope: "full", Capabilities: []Capability{CapDashboardsRead}, TTL: MaxTokenTTL}); err != nil {
		t.Errorf("a dashboards-only full token: %v", err)
	}
}
