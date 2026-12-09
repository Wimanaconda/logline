// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"strings"
	"testing"
	"time"
)

// TestTokenIndexes: a token may carry some of its owner's indexes, never
// more, and reads at most what the owner reads at the time of use.
func TestTokenIndexes(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateUser("alice", "", RoleUser, "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	// The user role reads * and _metrics: _audit is out, web and app-* are in.
	if _, _, err := s.CreateToken("alice", "audit", "search", 0, []string{"_audit"}); err == nil || !strings.Contains(err.Error(), "within the account's own") {
		t.Errorf("_audit for a user: %v", err)
	}
	if _, _, err := s.CreateToken("alice", "bad", "search", 0, []string{"we b"}); err == nil || !strings.Contains(err.Error(), "index pattern") {
		t.Errorf("bad pattern: %v", err)
	}
	secret, tok, err := s.CreateToken("alice", "ci", "search", time.Hour, []string{" Web", "app-*", "web"})
	if err != nil || strings.Join(tok.Indexes, ",") != "app-*,web" {
		t.Fatalf("create: %v %v", err, tok.Indexes)
	}
	// Narrowed access: the token's patterns out of the owner's.
	got, _, err := s.TokenAuth(secret)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Access("alice")
	if n := got.Narrow(a); strings.Join(n.Indexes, ",") != "app-*,web" || !n.Can(CapSearch) {
		t.Errorf("narrowed: %+v", n)
	}
	// The owner loses app-*: the token loses it too, and keeps web.
	if _, err := s.SetUserIndexes("alice", []string{"web", "os"}); err != nil {
		t.Fatal(err)
	}
	a, _ = s.Access("alice")
	if n := got.Narrow(a); strings.Join(n.Indexes, ",") != "web" {
		t.Errorf("after the owner narrowed: %v", n.Indexes)
	}
	// The owner loses everything the token names: it reads nothing.
	if _, err := s.SetUserIndexes("alice", []string{"os"}); err != nil {
		t.Fatal(err)
	}
	a, _ = s.Access("alice")
	if n := got.Narrow(a); len(n.Indexes) != 0 {
		t.Errorf("nothing left: %v", n.Indexes)
	}
	// A token without patterns passes the owner's access through; an empty
	// list is stored as none.
	_, plain, err := s.CreateToken("alice", "plain", "full", 0, []string{})
	if err != nil || plain.Indexes != nil {
		t.Fatalf("plain: %v %v", err, plain.Indexes)
	}
	if n := plain.Narrow(a); strings.Join(n.Indexes, ",") != "os" {
		t.Errorf("passed through: %v", n.Indexes)
	}
	// The list survives a reload.
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range s2.Tokens("alice") {
		if x.Name == "ci" && strings.Join(x.Indexes, ",") != "app-*,web" {
			t.Errorf("after reload: %v", x.Indexes)
		}
	}
}
