// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"errors"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/state/statetest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// backends builds each backend fresh for a test; the state.ClickHouse one
// opens two stores on the same table, the second for the cross-engine
// cases.
type backend struct {
	name  string
	store state.Store
	other state.Store // a second engine on the same state, nil for files
	fake  *statetest.Fake
}

func backends(t *testing.T) []backend {
	t.Helper()
	files, err := state.OpenFiles(filepath.Join(t.TempDir(), "engine"))
	if err != nil {
		t.Fatal(err)
	}
	fake, client := statetest.Serve(t)
	one := statetest.Open(t, client)
	two := statetest.Open(t, client)
	if ddl := fake.DDL(); len(ddl) != 4 || !strings.Contains(ddl[1], "ReplacingMergeTree") {
		t.Fatalf("ddl: %v", ddl)
	}
	return []backend{{name: "files", store: files}, {name: "clickhouse", store: one, other: two, fake: fake}}
}

func TestStore(t *testing.T) {
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			s := b.store
			if _, _, err := s.Read("users.json"); !errors.Is(err, state.ErrNotFound) {
				t.Fatalf("read of nothing: %v", err)
			}
			if v, err := s.Stat("users.json"); v != state.Absent || err != nil {
				t.Fatalf("stat of nothing: %q %v", v, err)
			}
			// Create: state.Absent is the expectation; a second create conflicts.
			v1, err := s.Write("users.json", []byte("[]\n"), state.Absent)
			if err != nil || v1 == state.Absent {
				t.Fatalf("create: %q %v", v1, err)
			}
			if _, err := s.Write("users.json", []byte("[1]\n"), state.Absent); !errors.Is(err, state.ErrConflict) {
				t.Fatalf("a second create: %v", err)
			}
			data, v, err := s.Read("users.json")
			if err != nil || string(data) != "[]\n" || v != v1 {
				t.Fatalf("read back: %q %q %v", data, v, err)
			}
			if sv, _ := s.Stat("users.json"); sv != v1 {
				t.Fatalf("stat %q, read %q", sv, v1)
			}
			// A write with the version read goes through and bumps it; a
			// stale version is refused and changes nothing.
			time.Sleep(5 * time.Millisecond) // the files version is a time
			v2, err := s.Write("users.json", []byte("[1]\n"), v1)
			if err != nil || v2 == v1 {
				t.Fatalf("update: %q %v", v2, err)
			}
			if _, err := s.Write("users.json", []byte("[2]\n"), v1); !errors.Is(err, state.ErrConflict) {
				t.Fatalf("stale write: %v", err)
			}
			if data, _, _ := s.Read("users.json"); string(data) != "[1]\n" {
				t.Fatalf("after the stale write: %q", data)
			}
			// state.Any skips the check.
			if _, err := s.Write("users.json", []byte("[3]\n"), state.Any); err != nil {
				t.Fatal(err)
			}
			// Names with directories, and the listing by prefix.
			for _, n := range []string{"history/alice.json", "history/bob.json", "lookups/hosts.csv", "dashboards.json"} {
				if _, err := s.Write(n, []byte(n+"\n"), state.Absent); err != nil {
					t.Fatal(err)
				}
			}
			all, err := s.List("")
			if err != nil || strings.Join(all, ",") != "dashboards.json,history/alice.json,history/bob.json,lookups/hosts.csv,users.json" {
				t.Fatalf("list: %v %v", all, err)
			}
			if h, _ := s.List("history/"); strings.Join(h, ",") != "history/alice.json,history/bob.json" {
				t.Fatalf("list history: %v", h)
			}
			// Remove, twice is fine, and the listing forgets it.
			if err := s.Remove("history/bob.json"); err != nil {
				t.Fatal(err)
			}
			if err := s.Remove("history/bob.json"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.Read("history/bob.json"); !errors.Is(err, state.ErrNotFound) {
				t.Fatalf("read after remove: %v", err)
			}
			if h, _ := s.List("history/"); strings.Join(h, ",") != "history/alice.json" {
				t.Fatalf("list after remove: %v", h)
			}
			// A removed document can be created again.
			if _, err := s.Write("history/bob.json", []byte("again\n"), state.Absent); err != nil {
				t.Fatalf("create after remove: %v", err)
			}
			// Bad names are refused everywhere.
			for _, bad := range []string{"", "../etc", "a/../b", "/abs", "a//b", "sp ace", "quote'", ".hidden"} {
				if _, err := s.Write(bad, []byte("x"), state.Any); err == nil || errors.Is(err, state.ErrConflict) {
					t.Errorf("name %q accepted: %v", bad, err)
				}
			}
			if _, err := s.Write(".hidden", []byte("x"), state.Any); err == nil {
				t.Error("a dotfile name was accepted")
			}
		})
	}
}

func TestJSONAndUpdate(t *testing.T) {
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			s := b.store
			type user struct {
				Name string `json:"name"`
			}
			var users []user
			if v, err := state.ReadJSON(s, "users.json", &users); v != state.Absent || err != nil || users != nil {
				t.Fatalf("read of nothing: %q %v %v", v, err, users)
			}
			if _, err := state.WriteJSON(s, "users.json", []user{{"alice"}}, state.Absent); err != nil {
				t.Fatal(err)
			}
			data, _, _ := s.Read("users.json")
			if string(data) != "[\n  {\n    \"name\": \"alice\"\n  }\n]\n" {
				t.Fatalf("layout: %q", data)
			}
			// state.Update appends under the version read.
			err := state.UpdateJSON(s, "users.json", &users, func() error {
				users = append(users, user{"bob"})
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			users = nil
			state.ReadJSON(s, "users.json", &users)
			if len(users) != 2 || users[1].Name != "bob" {
				t.Fatalf("after update: %v", users)
			}
			// state.ErrUnchanged writes nothing: the version stays.
			before, _ := s.Stat("users.json")
			if err := state.UpdateJSON(s, "users.json", &users, func() error { return state.ErrUnchanged }); err != nil {
				t.Fatal(err)
			}
			if after, _ := s.Stat("users.json"); after != before {
				t.Fatal("an unchanged update wrote")
			}
			// state.Update on a document that is not there creates it; nil
			// from fn removes.
			if err := state.Update(s, "new.json", func(data []byte) ([]byte, error) {
				if data != nil {
					t.Fatalf("data for a new document: %q", data)
				}
				return []byte("{}\n"), nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := state.Update(s, "new.json", func([]byte) ([]byte, error) { return nil, nil }); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.Read("new.json"); !errors.Is(err, state.ErrNotFound) {
				t.Fatalf("after removing through state.Update: %v", err)
			}
			// A writer getting in between makes fn run again on the
			// fresh bytes, and nothing is lost.
			runs := 0
			err = state.UpdateJSON(s, "users.json", &users, func() error {
				runs++
				if runs == 1 {
					var others []user
					state.ReadJSON(s, "users.json", &others)
					others = append(others, user{"carol"})
					if _, err := state.WriteJSON(s, "users.json", others, state.Any); err != nil {
						t.Fatal(err)
					}
					time.Sleep(5 * time.Millisecond)
				}
				users = append(users, user{"dave"})
				return nil
			})
			if err != nil || runs != 2 {
				t.Fatalf("update with a conflict: %v, %d runs", err, runs)
			}
			users = nil
			state.ReadJSON(s, "users.json", &users)
			var names []string
			for _, u := range users {
				names = append(names, u.Name)
			}
			if strings.Join(names, ",") != "alice,bob,carol,dave" {
				t.Fatalf("after the conflict: %v", names)
			}
		})
	}
}

// TestTwoEngines: a document written on one state.ClickHouse store is read on
// the other at once by name, listed and stat-ed after a poll, and a
// removal is seen too.
func TestTwoEngines(t *testing.T) {
	b := backends(t)[1]
	one, two := b.store, b.other
	if _, err := one.Write("sessions/abc.json", []byte(`{"user":"alice"}`), state.Absent); err != nil {
		t.Fatal(err)
	}
	// Before any poll: the other engine looks the name up on the spot.
	if data, _, err := two.Read("sessions/abc.json"); err != nil || string(data) != `{"user":"alice"}` {
		t.Fatalf("read on the other engine: %q %v", data, err)
	}
	q := b.fake.Queries()
	if data, _, _ := two.Read("sessions/abc.json"); string(data) != `{"user":"alice"}` || b.fake.Queries() != q {
		t.Fatal("a second read was not from the cache")
	}
	// A name that is not there is asked once per poll.
	if _, _, err := two.Read("sessions/nope.json"); !errors.Is(err, state.ErrNotFound) {
		t.Fatal(err)
	}
	q = b.fake.Queries()
	two.Read("sessions/nope.json")
	if b.fake.Queries() != q {
		t.Fatal("an absent name was asked again before the poll")
	}
	time.Sleep(120 * time.Millisecond)
	if v, _ := two.Stat("sessions/abc.json"); v == state.Absent {
		t.Fatal("the poll did not bring the version")
	}
	if names, _ := two.List("sessions/"); strings.Join(names, ",") != "sessions/abc.json" {
		t.Fatalf("list on the other engine: %v", names)
	}
	// An edit on two: one's next write with its old version conflicts,
	// and after a poll one reads two's bytes.
	v1, _ := one.Stat("sessions/abc.json")
	if _, err := two.Write("sessions/abc.json", []byte(`{"user":"alice","touched":true}`), state.Any); err != nil {
		t.Fatal(err)
	}
	if _, err := one.Write("sessions/abc.json", []byte(`{"user":"alice","stale":true}`), v1); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("stale write across engines: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if data, _, _ := one.Read("sessions/abc.json"); !strings.Contains(string(data), "touched") {
		t.Fatalf("one did not see two's write after the poll: %q", data)
	}
	if err := two.Remove("sessions/abc.json"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if _, _, err := one.Read("sessions/abc.json"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("one still reads a document two removed: %v", err)
	}
	// A poll that fails leaves the last good state and tells OnError.
	var polled error
	one.(*state.ClickHouse).OnError = func(err error) { polled = err }
	b.fake.SetFail(true)
	time.Sleep(120 * time.Millisecond)
	b.fake.SetFail(false)
	if polled == nil {
		t.Fatal("a failed poll was not reported")
	}
}

// TestMigrate: the files directory and the table hold the same bytes
// after a migration each way, and what is local to the host is left out.
func TestMigrate(t *testing.T) {
	b := backends(t)
	files, chs := b[0].store, b[1].store
	dir := files.(*state.Files).Dir
	docs := map[string]string{
		"users.json":         "[\n  {\n    \"name\": \"alice\"\n  }\n]\n",
		"inputs.json":        "[]\n",
		"history/alice.json": "[1]\n",
		"lookups/hosts.csv":  "host,site\na,b\n",
		"lookups.json":       "[]\n",
	}
	for n, d := range docs {
		if _, err := files.Write(n, []byte(d), state.Absent); err != nil {
			t.Fatal(err)
		}
	}
	// Local to the host, not state.
	os.MkdirAll(filepath.Join(dir, "audit"), 0o750)
	os.WriteFile(filepath.Join(dir, "audit", "2026-11.jsonl"), []byte("{}\n"), 0o640)
	os.MkdirAll(filepath.Join(dir, "config.git"), 0o750)
	os.WriteFile(filepath.Join(dir, "config.git", "HEAD"), []byte("ref\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "config-git-status.json"), []byte("{}\n"), 0o640)
	os.WriteFile(filepath.Join(dir, ".users.json.tmp123"), []byte("partial"), 0o600)
	n, err := state.Migrate(files, chs)
	if err != nil || n != len(docs) {
		t.Fatalf("migrate to clickhouse: %d %v", n, err)
	}
	if diff, err := state.Differences(files, chs); err != nil || len(diff) != 0 {
		t.Fatalf("after the migration: %v %v", diff, err)
	}
	// Back into an empty directory: the same files, the same bytes, the
	// private ones private.
	back, _ := state.OpenFiles(filepath.Join(t.TempDir(), "back"))
	if n, err := state.Migrate(chs, back); err != nil || n != len(docs) {
		t.Fatalf("migrate back: %d %v", n, err)
	}
	for name, want := range docs {
		got, err := os.ReadFile(filepath.Join(back.Dir, filepath.FromSlash(name)))
		if err != nil || string(got) != want {
			t.Errorf("%s after the round trip: %q %v", name, got, err)
		}
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(back.Dir, "users.json"))
		if st.Mode().Perm() != 0o600 {
			t.Errorf("users.json mode %o", st.Mode().Perm())
		}
		st, _ = os.Stat(filepath.Join(back.Dir, "lookups.json"))
		if st.Mode().Perm() != 0o640 {
			t.Errorf("lookups.json mode %o", st.Mode().Perm())
		}
	}
	// A difference is named.
	chs.Write("users.json", []byte("[]\n"), state.Any)
	chs.Write("extra.json", []byte("{}\n"), state.Any)
	diff, _ := state.Differences(files, chs)
	if strings.Join(diff, "; ") != "users.json (differs); extra.json (missing on the first)" {
		t.Fatalf("differences: %v", diff)
	}
}

// Sync makes the destination an exact copy: documents the source has
// are written, documents only the destination has are removed, and the
// two then hold the same bytes.
func TestSync(t *testing.T) {
	b := backends(t)
	files, chs := b[0].store, b[1].store
	for n, d := range map[string]string{"users.json": "[]\n", "lookups/a.csv": "x\n"} {
		if _, err := files.Write(n, []byte(d), state.Absent); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := chs.Write("stale.json", []byte("{}\n"), state.Absent); err != nil {
		t.Fatal(err)
	}
	if _, err := chs.Write("users.json", []byte("old\n"), state.Absent); err != nil {
		t.Fatal(err)
	}
	written, removed, err := state.Sync(files, chs)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 2 || len(removed) != 1 || removed[0] != "stale.json" {
		t.Fatalf("written %v removed %v", written, removed)
	}
	if diff, err := state.Differences(files, chs); err != nil || len(diff) != 0 {
		t.Fatalf("after the sync: %v %v", diff, err)
	}
	if _, _, err := chs.Read("stale.json"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("stale document: %v", err)
	}
	// Nothing to do the second time, and nothing removed.
	if w, r, err := state.Sync(files, chs); err != nil || len(w) != 2 || len(r) != 0 {
		t.Fatalf("second sync: %v %v %v", w, r, err)
	}
}
