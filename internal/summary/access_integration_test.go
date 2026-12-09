// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package summary

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/state"
)

const accessDB = "logline_summary_access_test"

// TestMacroEditOnClickHouse is the macro edit of #410: an account
// narrowed to web makes a summary over a macro that reads web, then
// points the macro at os. The fills go on reading web; a summary made
// before the expanded search was kept is paused with its materialized
// view dropped once today's expansion names os; and the summaries'
// tables never hold an os row.
func TestMacroEditOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := devdata.Load(ctx, client, accessDB, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+accessDB+"` SYNC") }) // best effort: a leftover test database
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := plan.FixedNow
	options := func(string) plan.Options {
		o := plan.CorpusOptions()
		o.Database, o.Now = accessDB, now
		return o
	}
	m := &Manager{State: st, Database: accessDB, Client: client, Options: options, Now: func() time.Time { return now }}
	macros := useMacros(t, "index=web")
	webOnly := func(indexes []string) error {
		for _, ix := range indexes {
			if ix != "web" {
				return fmt.Errorf("you may not read the index %s the search names", ix)
			}
		}
		return nil
	}

	// The maker's check sees the same expansion the summary keeps.
	macros.set("index=os")
	if _, err := m.Create(ctx, Request{Name: "denied", Query: "`m` | stats count by index", Span: "1h", Allow: webOnly}, "power", "power"); err == nil || !strings.Contains(err.Error(), "os") {
		t.Fatalf("made over os: %v", err)
	}
	macros.set("index=web")
	roll, err := m.Create(ctx, Request{Name: "by_index_roll", Query: "`m` | stats count by index", Span: "1h", BackfillDays: 10, Mode: ModeRollup, Allow: webOnly}, "power", "power")
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.Create(ctx, Request{Name: "by_index_view", Query: "`m` | stats count by index", Span: "1h", BackfillDays: 10, Allow: webOnly}, "power", "power")
	if err != nil {
		t.Fatal(err)
	}
	if roll.ExpandedQuery != "index=web | stats count by index" || view.Mode != ModeView {
		t.Fatalf("made %+v / %+v", roll, view)
	}

	// The macro now reads os. The backfills fill from the kept text.
	macros.set("index=os")
	for i := 0; i < 3; i++ {
		m.Tick(ctx)
		now = now.Add(10 * time.Minute)
	}
	indexesIn := func(s *Summary) []string {
		t.Helper()
		res, err := client.Query(ctx, "SELECT DISTINCT toString(`index`) FROM "+m.qualified(s.Table())+" ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range res.Rows {
			out = append(out, fmt.Sprint(r[0]))
		}
		return out
	}
	for _, s := range []*Summary{roll, view} {
		got, _ := m.Get(s.ID)
		if got.State != StateActive || got.Refused != "" || got.Backfill == nil || got.Backfill.Filled == 0 {
			t.Fatalf("%s after the macro changed: %+v %+v", s.Name, got, got.Backfill)
		}
		if ix := indexesIn(s); len(ix) != 1 || ix[0] != "web" {
			t.Errorf("%s holds %v", s.Name, ix)
		}
	}

	// The same summaries as if made before 1.5.1: no kept text. Today's
	// expansion names os, so each is paused at the next tick, the view's
	// materialized view goes, and nothing more is filled.
	for _, s := range []*Summary{roll, view} {
		if _, err := m.update(s.ID, func(x *Summary) error { x.ExpandedQuery = ""; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	m.Tick(ctx)
	for _, s := range []*Summary{roll, view} {
		got, _ := m.Get(s.ID)
		if got.State != StatePaused || !strings.Contains(got.Refused, "os") || got.ExpandedQuery != "index=os | stats count by index" {
			t.Errorf("%s: %+v", s.Name, got)
		}
		if ix := indexesIn(s); len(ix) != 1 || ix[0] != "web" {
			t.Errorf("%s holds %v", s.Name, ix)
		}
	}
	res, err := client.Query(ctx, "EXISTS TABLE "+m.qualified(view.View()))
	if err != nil || len(res.Rows) != 1 || fmt.Sprint(res.Rows[0][0]) != "0" {
		t.Errorf("the materialized view is still there: %v %v", res, err)
	}
	if _, err := m.Resume(ctx, view.ID, "power"); err == nil {
		t.Error("a refused summary resumed")
	}

	// A rebuild checks the owner again: refused while the owner may not
	// read os, and with an owner who may, the summary holds os from then on.
	if _, err := m.Rebuild(ctx, roll.ID, "admin", webOnly); err == nil || !strings.Contains(err.Error(), "os") {
		t.Fatalf("rebuilt over os: %v", err)
	}
	rebuilt, err := m.Rebuild(ctx, roll.ID, "admin", func([]string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt.State != StateActive || rebuilt.Refused != "" || strings.Join(rebuilt.Indexes, ",") != "os" || rebuilt.ExpandedQuery != "index=os | stats count by index" {
		t.Fatalf("rebuilt %+v", rebuilt)
	}
}
