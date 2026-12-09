// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistory(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	if all, err := s.List("alice"); err != nil || len(all) != 0 {
		t.Fatalf("empty list: %v %v", all, err)
	}
	a, err := s.Record("alice", Entry{Query: " index=web | stats count ", Earliest: "-24h", Latest: "now", Count: 5})
	if err != nil || a.ID == "" || a.Runs != 1 || a.Query != "index=web | stats count" || !a.RanAt.Equal(now) {
		t.Fatalf("record: %+v %v", a, err)
	}
	now = now.Add(time.Minute)
	b, _ := s.Record("alice", Entry{Query: "index=auth", Earliest: "-1h", Latest: "now", Count: 1, Events: true})
	// The same query over the same range moves to the top with its runs
	// counted; a different range is another entry.
	now = now.Add(time.Minute)
	a2, _ := s.Record("alice", Entry{Query: "index=web | stats count", Earliest: "-24h", Latest: "now", Count: 7})
	if a2.ID != a.ID || a2.Runs != 2 || a2.Count != 7 || !a2.RanAt.Equal(now) {
		t.Errorf("re-run: %+v", a2)
	}
	c, _ := s.Record("alice", Entry{Query: "index=web | stats count", Earliest: "-7d", Latest: "now"})
	all, _ := s.List("alice")
	if len(all) != 3 || all[0].ID != c.ID || all[1].ID != a.ID || all[2].ID != b.ID {
		t.Fatalf("order: %+v", all)
	}
	// Accounts are apart.
	if other, _ := s.List("bob"); len(other) != 0 {
		t.Errorf("bob sees %+v", other)
	}
	if err := s.Delete("alice", b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("alice", b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete again: %v", err)
	}
	if all, _ := s.List("alice"); len(all) != 2 {
		t.Errorf("after delete: %+v", all)
	}
	if err := s.Clear("alice"); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.List("alice"); len(all) != 0 {
		t.Errorf("after clear: %+v", all)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "alice.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file left after clear: %v", err)
	}
	// Names that would leave the directory are refused.
	if _, err := s.Record("../etc", Entry{Query: "x"}); err == nil {
		t.Error("path-like name accepted")
	}
}

func TestKeep(t *testing.T) {
	s, _ := Open(t.TempDir())
	for i := 0; i < Keep+5; i++ {
		if _, err := s.Record("u", Entry{Query: "q" + string(rune('a'+i%26)) + string(rune('a'+i/26))}); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := s.List("u")
	if len(all) != Keep {
		t.Errorf("kept %d", len(all))
	}
}
