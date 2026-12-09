// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// testMacros stands in for the macro store: one macro, m, whose
// definition a test changes.
type testMacros struct {
	mu  sync.Mutex
	def string
}

func (t *testMacros) set(def string) { t.mu.Lock(); t.def = def; t.mu.Unlock() }

func (t *testMacros) expand(q string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return macro.Expand(q, []macro.Macro{{Name: "m", Definition: t.def}})
}

// accessManager is a manager with no ClickHouse: fills go to insertHook,
// which records the statement each would have run.
func accessManager(t *testing.T, now time.Time) (*Manager, *[]string, *bytes.Buffer) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	m := &Manager{State: st, Database: "logline", Logger: slog.New(slog.NewTextHandler(&log, nil)),
		Options: func(string) plan.Options { return plan.CorpusOptions() }, Now: func() time.Time { return now }}
	var fills []string
	m.insertHook = func(s *Summary, parts []chsql.FillPart) error {
		sql, _, err := m.insertSQL(s, parts)
		if err != nil {
			return err
		}
		fills = append(fills, sql)
		return nil
	}
	return m, &fills, &log
}

func useMacros(t *testing.T, def string) *testMacros {
	t.Helper()
	tm := &testMacros{def: def}
	spl.SetMacroExpander(tm.expand)
	t.Cleanup(func() { spl.SetMacroExpander(nil) })
	return tm
}

// A summary is filled from its search as it was expanded when it was
// made: a macro changed afterwards does not change what it reads.
func TestFillKeepsExpandedSearch(t *testing.T) {
	now := plan.FixedNow
	macros := useMacros(t, "index=web")
	m, fills, _ := accessManager(t, now)
	query := "`m` | stats count by host"
	expanded, err := spl.Expand(query)
	if err != nil || expanded != "index=web | stats count by host" {
		t.Fatalf("expanded %q, %v", expanded, err)
	}
	s := &Summary{ID: "s1", Name: "web_hosts", Owner: "power", Query: query, ExpandedQuery: expanded, Indexes: []string{"web"},
		Span: "5m", Kind: "stats", Mode: ModeRollup, State: StateActive,
		Boundary: now.Add(-time.Hour), IndexedTo: markAt(now.Add(-time.Hour))}
	put(t, m, s)

	macros.set("index=secret")
	m.Tick(context.Background())
	got, _ := m.Get("s1")
	if got.State != StateActive || got.Refused != "" || got.Error != "" {
		t.Fatalf("after the macro changed: %+v", got)
	}
	if len(*fills) == 0 {
		t.Fatal("no fill ran")
	}
	for _, sql := range *fills {
		if !strings.Contains(sql, "'web'") || strings.Contains(sql, "secret") {
			t.Errorf("the fill reads other indexes:\n%s", sql)
		}
	}
}

// A summary made before the expanded search was kept takes today's
// expansion at the first tick; one that then names an index outside its
// readers' is paused with the reason, no fill runs, and the log says so.
func TestKeepExpandedRefusesWiderIndexes(t *testing.T) {
	now := plan.FixedNow
	useMacros(t, "index=secret")
	m, fills, log := accessManager(t, now)
	old := &Summary{ID: "s1", Name: "drifted", Owner: "power", Query: "`m` | stats count by host", Indexes: []string{"web"},
		Span: "5m", Kind: "stats", Mode: ModeRollup, State: StateActive,
		Boundary: now.Add(-time.Hour), IndexedTo: markAt(now.Add(-time.Hour))}
	old.Backfill = newBackfill(old, now.Add(-48*time.Hour), "power", now)
	same := &Summary{ID: "s2", Name: "steady", Owner: "power", Query: "index=web | stats count by host", Indexes: []string{"web"},
		Span: "5m", Kind: "stats", Mode: ModeRollup, State: StateActive,
		Boundary: now.Add(-time.Hour), IndexedTo: markAt(now.Add(-time.Hour))}
	put(t, m, old, same)

	m.Tick(context.Background())
	got, _ := m.Get("s1")
	if got.State != StatePaused || !strings.Contains(got.Refused, "secret") || got.ExpandedQuery != "index=secret | stats count by host" {
		t.Fatalf("drifted: %+v", got)
	}
	if got.Backfill == nil || got.Backfill.State != BackfillRunning || got.Backfill.Filled != 0 {
		t.Errorf("the backfill moved: %+v", got.Backfill)
	}
	for _, sql := range *fills {
		if strings.Contains(sql, "secret") {
			t.Errorf("a fill read secret:\n%s", sql)
		}
	}
	steady, _ := m.Get("s2")
	if steady.State != StateActive || steady.ExpandedQuery != steady.Query {
		t.Errorf("steady: %+v", steady)
	}
	for _, want := range []string{"summary=drifted", "summary=steady", "a fill was refused", "outside=secret"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log lacks %q:\n%s", want, log.String())
		}
	}
	// Resume does not undo it; only a rebuild checks again.
	if _, err := m.Resume(context.Background(), "s1", "power"); err == nil || !strings.Contains(err.Error(), "rebuild it") {
		t.Errorf("resume: %v", err)
	}
	// A later tick leaves it as it is.
	m.Tick(context.Background())
	if again, _ := m.Get("s1"); again.State != StatePaused || again.Refused != got.Refused {
		t.Errorf("after another tick: %+v", again)
	}
}

// Every fill is checked, not only the first: a kept text that names an
// index outside the summary's is refused at the fill itself.
func TestFillTextChecked(t *testing.T) {
	s := &Summary{Query: "index=web | stats count", ExpandedQuery: "index=web OR index=secret | stats count", Indexes: []string{"web"}}
	_, err := fillText(s)
	var refused *RefusedError
	if !errors.As(err, &refused) || len(refused.Indexes) != 1 || refused.Indexes[0] != "secret" {
		t.Fatalf("got %v", err)
	}
	// Text that reads as a macro call is text in a kept search: the
	// macro is never expanded again.
	useMacros(t, "index=secret")
	s = &Summary{ExpandedQuery: "index=web `m` | stats count", Indexes: []string{"WEB"}, Span: "5m"}
	if _, err := fillText(s); err != nil {
		t.Fatal(err)
	}
	m, _, _ := accessManager(t, plan.FixedNow)
	sql, err := m.fill(s, []chsql.TimeRange{{From: plan.FixedNow.Add(-time.Hour), To: plan.FixedNow}})
	if err != nil || strings.Contains(sql, "secret") {
		t.Fatalf("%v\n%s", err, sql)
	}
}
