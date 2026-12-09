// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPasswordHashing(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery staple") {
		t.Error("verify failed")
	}
	if VerifyPassword(h, "correct horse battery stapl") {
		t.Error("wrong password accepted")
	}
	if VerifyPassword("$argon2id$v=19$garbage", "x") || VerifyPassword("", "x") {
		t.Error("malformed hash accepted")
	}
	if err := CheckPassword("alice", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("weak password: %v", err)
	}
	if err := CheckPassword("alice", "alice"); err == nil {
		t.Error("username as password accepted")
	}
}

func TestUsersAndLogin(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateUser("Alice", "Alice", RoleAdmin, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser("alice", "", RoleUser, "a-long-enough-password", false); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := s.CreateUser("bad name", "", RoleUser, "a-long-enough-password", false); err == nil {
		t.Error("bad name accepted")
	}
	u, err := s.Authenticate("ALICE", "a-long-enough-password", "10.0.0.1")
	if err != nil || u.Name != "alice" || u.PasswordHash != "" {
		t.Fatalf("login: %v %+v", err, u)
	}
	if _, err := s.Authenticate("alice", "nope", "10.0.0.1"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("bad password: %v", err)
	}
	if _, err := s.Authenticate("nobody", "nope", "10.0.0.1"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("unknown user: %v", err)
	}

	// Reopen: users persist, hashes stay.
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Authenticate("alice", "a-long-enough-password", "10.0.0.1"); err != nil {
		t.Errorf("login after reopen: %v", err)
	}
}

func TestLockout(t *testing.T) {
	s := newStore(t)
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	s.CreateUser("bob", "", RoleUser, "a-long-enough-password", false)
	for i := 0; i < s.MaxFailures; i++ {
		if _, err := s.Authenticate("bob", "wrong", "1.2.3.4"); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := s.Authenticate("bob", "a-long-enough-password", "1.2.3.4"); !errors.Is(err, ErrLocked) {
		t.Errorf("expected lockout, got %v", err)
	}
	// Locked by username from another address too, and the address itself.
	if _, err := s.Authenticate("bob", "a-long-enough-password", "9.9.9.9"); !errors.Is(err, ErrLocked) {
		t.Errorf("username lock from other ip: %v", err)
	}
	if _, err := s.Authenticate("carol", "whatever", "1.2.3.4"); !errors.Is(err, ErrLocked) {
		t.Errorf("ip lock for other user: %v", err)
	}
	if until := s.LockedUntil("bob", ""); !until.Equal(now.Add(time.Minute)) {
		t.Errorf("locked until %v", until)
	}
	now = now.Add(61 * time.Second)
	if _, err := s.Authenticate("bob", "a-long-enough-password", "1.2.3.4"); err != nil {
		t.Errorf("after lockout: %v", err)
	}
}

func TestSessionsAndTokens(t *testing.T) {
	s := newStore(t)
	// Open filters persisted sessions with the wall clock, so the fake
	// clock starts there.
	now := time.Now().UTC()
	s.Now = func() time.Time { return now }
	s.CreateUser("alice", "", RoleUser, "a-long-enough-password", false)
	secret, err := s.CreateSession("alice", "10.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := s.Session(secret); err != nil || u.Name != "alice" {
		t.Fatalf("session: %v %+v", err, u)
	}
	if _, err := s.Session("nope"); !errors.Is(err, ErrNoSession) {
		t.Errorf("bad session: %v", err)
	}
	// Sessions survive a reopen.
	s2, _ := Open(s.dir)
	s2.Now = s.Now
	if _, err := s2.Session(secret); err != nil {
		t.Errorf("session after reopen: %v", err)
	}
	// Idle timeout.
	now = now.Add(3 * time.Hour)
	if _, err := s.Session(secret); !errors.Is(err, ErrNoSession) {
		t.Errorf("idle session still valid: %v", err)
	}
	// Password change ends sessions.
	secret, _ = s.CreateSession("alice", "", "")
	if err := s.SetPassword("alice", "another-long-password", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(secret); !errors.Is(err, ErrNoSession) {
		t.Error("session survived password change")
	}

	tok, meta, err := s.CreateToken("alice", "ci", "search", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Hash != "" || tok[:3] != TokenPrefix {
		t.Errorf("token = %q %+v", tok, meta)
	}
	got, u, err := s.TokenAuth(tok)
	if err != nil || u.Name != "alice" || got.ID != meta.ID || got.Scope != "search" {
		t.Fatalf("token auth: %v %+v %+v", err, got, u)
	}
	if _, _, err := s.TokenAuth("ll_nope"); !errors.Is(err, ErrNoSession) {
		t.Errorf("bad token: %v", err)
	}
	now = now.Add(2 * time.Hour)
	if _, _, err := s.TokenAuth(tok); !errors.Is(err, ErrNoSession) {
		t.Error("expired token accepted")
	}
	if err := s.RevokeToken(meta.ID, "bob"); !errors.Is(err, ErrNotFound) {
		t.Error("revoked another user's token")
	}
	if err := s.RevokeToken(meta.ID, "alice"); err != nil {
		t.Error(err)
	}
	if len(s.Tokens("alice")) != 0 {
		t.Error("token still listed")
	}
}

func TestLastAdmin(t *testing.T) {
	s := newStore(t)
	pw, created, err := s.EnsureAdmin()
	if err != nil || !created || pw == "" {
		t.Fatalf("ensure admin: %v %v", err, created)
	}
	if _, created, _ := s.EnsureAdmin(); created {
		t.Error("second admin created")
	}
	u, err := s.Authenticate("admin", pw, "")
	if err != nil || !u.MustChange {
		t.Fatalf("generated admin: %v %+v", err, u)
	}
	role := RoleUser
	if _, err := s.UpdateUser("admin", nil, &role, nil); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demote last admin: %v", err)
	}
	disabled := true
	if _, err := s.UpdateUser("admin", nil, nil, &disabled); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable last admin: %v", err)
	}
	if err := s.DeleteUser("admin"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("delete last admin: %v", err)
	}
	s.CreateUser("root2", "", RoleAdmin, "a-long-enough-password", false)
	if err := s.DeleteUser("admin"); err != nil {
		t.Errorf("delete with another admin: %v", err)
	}
}
