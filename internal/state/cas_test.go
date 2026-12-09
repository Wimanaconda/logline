// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The ClickHouse backend's writes when other writes, merges and lost
// answers come between its statements (#420), on the in-memory table:
// cas_integration_test.go has the same against ClickHouse.

// tally is the document these tests change: who added, in order.
type tally struct {
	By []string `json:"by"`
}

// addOnce is a caller's change: read, add, write at the version read,
// and again from the top on a conflict, as the stores do.
func addOnce(s state.Store, name, by string) error {
	for range 20 {
		var c tally
		ver, err := state.ReadJSON(s, name, &c)
		if err != nil {
			return err
		}
		c.By = append(c.By, by)
		data, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if _, err := s.Write(name, data, ver); !errors.Is(err, state.ErrConflict) {
			return err
		}
	}
	return errors.New("still conflicting")
}

// kept is the newest row of name as the table holds it, past every
// engine's cache: who added, joined by commas.
func kept(t *testing.T, fake *statetest.Fake, name string) string {
	t.Helper()
	var newest *statetest.Row
	for _, r := range fake.Rows() {
		if r.Name == name && (newest == nil || r.Version > newest.Version) {
			newest = &r
		}
	}
	if newest == nil {
		t.Fatalf("%s: no row", name)
	}
	var c tally
	if err := json.Unmarshal([]byte(newest.Data), &c); err != nil {
		t.Fatal(err)
	}
	return strings.Join(c.By, ",")
}

// twoEngines is two engines on one in-memory table.
func twoEngines(t *testing.T) (*statetest.Fake, *state.ClickHouse, *state.ClickHouse) {
	t.Helper()
	fake, client := statetest.Serve(t)
	return fake, statetest.Open(t, client), statetest.Open(t, client)
}

// TestKeptWhenMergedAway is #420: one engine's write lands, the other
// writes on top of it and a merge drops the replaced row before the
// first looks for its row. That write was kept; answering "conflict"
// had the caller make the change again (a, a, b, a).
func TestKeptWhenMergedAway(t *testing.T) {
	fake, one, two := twoEngines(t)
	const name = "cas/merged.json"
	if err := addOnce(one, name, "a"); err != nil {
		t.Fatal(err)
	}
	fake.Next(statetest.Intercept{After: func() {
		if err := addOnce(two, name, "b"); err != nil {
			t.Error(err)
		}
		fake.Merge()
	}})
	if err := addOnce(one, name, "a"); err != nil {
		t.Fatal(err)
	}
	if got := kept(t, fake, name); got != "a,a,b" {
		t.Fatalf("kept %s, want a,a,b", got)
	}
}

// TestUnconditionalKeptWhenMergedAway: the same for a write without a
// version, which starts over on top of the winner when it loses. Taken
// for lost, it wrote its bytes again over the other engine's later
// write, and that change was gone.
func TestUnconditionalKeptWhenMergedAway(t *testing.T) {
	fake, one, two := twoEngines(t)
	const name = "cas/any.json"
	if _, err := one.Write(name, []byte(`{"by":["a"]}`), state.Any); err != nil {
		t.Fatal(err)
	}
	fake.Next(statetest.Intercept{After: func() {
		if err := addOnce(two, name, "b"); err != nil {
			t.Error(err)
		}
		fake.Merge()
	}})
	if _, err := one.Write(name, []byte(`{"by":["a","a"]}`), state.Any); err != nil {
		t.Fatal(err)
	}
	if got := kept(t, fake, name); got != "a,a,b" {
		t.Fatalf("kept %s, want a,a,b", got)
	}
}

// TestKeptWhenTheAnswerIsLost: the insert commits and the connection is
// cut before the answer. The engine sends it again, which commits
// nothing more, and finds its own write in the table.
func TestKeptWhenTheAnswerIsLost(t *testing.T) {
	fake, one, _ := twoEngines(t)
	const name = "cas/lost.json"
	if err := addOnce(one, name, "a"); err != nil {
		t.Fatal(err)
	}
	fake.Next(statetest.Intercept{LoseAnswer: true})
	if err := addOnce(one, name, "a"); err != nil {
		t.Fatalf("a write whose answer was lost: %v", err)
	}
	if got := kept(t, fake, name); got != "a,a" {
		t.Fatalf("kept %s, want a,a", got)
	}
	if n := len(fake.Rows()); n != 2 {
		t.Fatalf("%d rows, want 2: the insert sent again was committed too", n)
	}
}

// TestLostAndUnanswered: another engine writes on top of the same row
// first, and this engine's insert, dropped, goes unanswered. It is a
// conflict, and the caller's change lands once on top of the winner.
func TestLostAndUnanswered(t *testing.T) {
	fake, one, two := twoEngines(t)
	const name = "cas/both.json"
	if err := addOnce(one, name, "x"); err != nil {
		t.Fatal(err)
	}
	fake.Next(statetest.Intercept{Before: func() {
		if err := addOnce(two, name, "b"); err != nil {
			t.Error(err)
		}
	}, LoseAnswer: true})
	if err := addOnce(one, name, "a"); err != nil {
		t.Fatal(err)
	}
	if got := kept(t, fake, name); got != "x,b,a" {
		t.Fatalf("kept %s, want x,b,a", got)
	}
}

// TestDroppedIsAConflict: of two writes on top of one version, the one
// ClickHouse dropped is a conflict, and the winner stands.
func TestDroppedIsAConflict(t *testing.T) {
	fake, one, two := twoEngines(t)
	const name = "cas/dropped.json"
	v, err := one.Write(name, []byte(`{"by":["x"]}`), state.Absent)
	if err != nil {
		t.Fatal(err)
	}
	fake.Next(statetest.Intercept{Before: func() {
		if _, err := two.Write(name, []byte(`{"by":["x","b"]}`), v); err != nil {
			t.Error(err)
		}
	}})
	if _, err := one.Write(name, []byte(`{"by":["x","a"]}`), v); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("a dropped write: %v, want a conflict", err)
	}
	if got := kept(t, fake, name); got != "x,b" {
		t.Fatalf("kept %s, want x,b", got)
	}
}

// TestUnknownIsNotAConflict: more writes than a row's lineage holds
// landed on top of this one and a merge dropped them all before it
// looked. Whether it was kept cannot be told, and the answer is an
// error the caller does not retry, not a conflict it would.
func TestUnknownIsNotAConflict(t *testing.T) {
	fake, one, two := twoEngines(t)
	const name = "cas/unknown.json"
	if err := addOnce(one, name, "a"); err != nil {
		t.Fatal(err)
	}
	fake.Next(statetest.Intercept{After: func() {
		for i := range 40 {
			if err := addOnce(two, name, fmt.Sprint(i)); err != nil {
				t.Error(err)
			}
		}
		fake.Merge()
	}})
	err := addOnce(one, name, "a")
	if err == nil || errors.Is(err, state.ErrConflict) || !strings.Contains(err.Error(), "not known") {
		t.Fatalf("a write whose outcome is unknown: %v", err)
	}
	if got := kept(t, fake, name); !strings.HasPrefix(got, "a,a,0,") || strings.Count(got, "a") != 2 {
		t.Fatalf("kept %s, want a,a then the other engine's forty", got)
	}
	rows := fake.Rows()
	if n := len(rows[len(rows)-1].Lineage); n != 32 {
		t.Fatalf("the newest row's lineage holds %d marks, want 32", n)
	}
}
