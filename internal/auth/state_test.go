// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// A sessions.json from an earlier release becomes one document per
// live session at the first open, and the file goes.
func TestLegacySessionsConverted(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	live := Session{Hash: hashSecret("live"), User: "alice", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeen: now}
	dead := Session{Hash: hashSecret("dead"), User: "alice", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour), LastSeen: now.Add(-time.Hour)}
	legacy := "[\n" + marshalSession(t, dead) + ",\n" + marshalSession(t, live) + "\n]\n"
	if err := os.WriteFile(filepath.Join(dir, "sessions.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.CreateUser("alice", "", RoleUser, "a-long-enough-password", false)
	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sessions.json still there: %v", err)
	}
	names, _ := s.st.List(sessionsPrefix)
	if len(names) != 1 || names[0] != sessionDoc(live.Hash) {
		t.Fatalf("session documents: %v", names)
	}
	if u, err := s.Session("live"); err != nil || u.Name != "alice" {
		t.Errorf("converted session: %v %+v", err, u)
	}
	if _, err := s.Session("dead"); !errors.Is(err, ErrNoSession) {
		t.Errorf("expired session converted: %v", err)
	}
	if runtimeIsUnix() {
		st, _ := os.Stat(filepath.Join(dir, "sessions", live.Hash+".json"))
		if st.Mode().Perm() != 0o600 {
			t.Errorf("session document mode %o", st.Mode().Perm())
		}
	}
}

func marshalSession(t *testing.T, sess Session) string {
	t.Helper()
	data, err := state.Marshal(sess)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(data), "\n")
}

func runtimeIsUnix() bool { return os.PathSeparator == '/' }

// Two engines on one state: a login on one is honoured by the other at
// once, a logout on one ends it on the other, a password change on one
// ends every session, and an account created on one is seen by the other.
func TestTwoEnginesShareSessions(t *testing.T) {
	one := newStore(t)
	two, err := Open(one.dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	one.Now = func() time.Time { return now }
	two.Now = one.Now
	if _, err := one.CreateUser("alice", "", RoleUser, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	secret, err := one.CreateSession("alice", "10.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := two.Session(secret); err != nil || u.Name != "alice" {
		t.Fatalf("session from the other engine: %v %+v", err, u)
	}
	// A touch on two reaches one: the last-seen time moves, so the idle
	// timeout counts from the later request wherever it was served.
	now = now.Add(90 * time.Minute)
	if _, err := two.Session(secret); err != nil {
		t.Fatal(err)
	}
	now = now.Add(90 * time.Minute) // three hours after the login, 90 minutes after the touch
	if _, err := one.Session(secret); err != nil {
		t.Errorf("one did not see the touch on two: %v", err)
	}
	// Logout on one ends it on two.
	one.DeleteSession(secret)
	if _, err := two.Session(secret); !errors.Is(err, ErrNoSession) {
		t.Errorf("session survived a logout on the other engine: %v", err)
	}
	// A password change on one ends sessions two created.
	s1, _ := one.CreateSession("alice", "", "")
	s2, _ := two.CreateSession("alice", "", "")
	if err := one.SetPassword("alice", "another-long-password", false); err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{s1, s2} {
		if _, err := two.Session(sec); !errors.Is(err, ErrNoSession) {
			t.Errorf("session survived a password change on the other engine: %v", err)
		}
	}
	if names, _ := two.st.List(sessionsPrefix); len(names) != 0 {
		t.Errorf("session documents left: %v", names)
	}
	// Expired sessions another engine created are swept at a login.
	s3, _ := two.CreateSession("alice", "", "")
	now = now.Add(13 * time.Hour)
	if _, err := one.CreateSession("alice", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := one.st.Read(sessionDoc(hashSecret(s3))); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("expired session from the other engine not swept: %v", err)
	}
}

// A write that finds the document changed by another engine is refused
// with ErrChanged, nothing is lost, and the store reads the current
// state.
func TestConcurrentWriteRefused(t *testing.T) {
	one := newStore(t)
	two, _ := Open(one.dir)
	if _, err := one.CreateUser("alice", "", RoleUser, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	// two reads the state, then one writes behind its back without two
	// noticing (the version check happens at the write, not only at the
	// refresh before it, which this bypasses by writing to the store).
	two.refresh()
	time.Sleep(5 * time.Millisecond)
	var users []User
	state.ReadJSON(one.st, usersDoc, &users)
	users = append(users, User{Name: "bob", Role: RoleUser})
	if _, err := state.WriteJSON(one.st, usersDoc, users, state.Any); err != nil {
		t.Fatal(err)
	}
	two.mu.Lock()
	two.users = append(two.users, User{Name: "carol", Role: RoleUser})
	err := two.saveUsers()
	two.mu.Unlock()
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("stale write: %v", err)
	}
	var names []string
	for _, u := range two.Users() {
		names = append(names, u.Name)
	}
	if strings.Join(names, ",") != "alice,bob" {
		t.Errorf("after the refused write: %v", names)
	}
}
