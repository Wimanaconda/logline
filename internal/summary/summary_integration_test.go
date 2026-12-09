// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package summary

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

const testDB = "logline_summary_test"

// TestSummariesOnClickHouse makes a view and a roll-up over the sample
// dataset, backfills both, adds events the view fills as they arrive,
// and checks that every search read from a summary gives what the same
// search over the events gives; then pauses, resumes, rebuilds and
// deletes.
func TestSummariesOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := devdata.Load(ctx, client, testDB, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+testDB+"` SYNC") }) // best effort: a leftover test database
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := plan.FixedNow
	searchTime := []plan.SearchTimeDef{plan.SearchTimeDefOf("linux_secure", &ingest.SearchTime{Extract: []string{`sshd\[\d+\]: (?<ssh_outcome>Accepted|Failed) `}})}
	options := func(string) plan.Options {
		o := plan.CorpusOptions()
		o.Database, o.Now, o.SearchTime = testDB, now, searchTime
		return o
	}
	m := &Manager{State: st, Database: testDB, Client: client, Options: options, Now: func() time.Time { return now }}

	view, err := m.Create(ctx, Request{Name: "web_errors", Query: "index=web status>=400 | timechart count, avg(bytes), dc(clientip), perc95(bytes), max(bytes) by host", Span: "5m", BackfillDays: 10}, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if view.Mode != ModeView || view.Backfill == nil {
		t.Fatalf("%+v", view)
	}
	roll, err := m.Create(ctx, Request{Name: "ssh", Query: "index=os | stats count, dc(src) by ssh_outcome", Span: "1h", BackfillDays: 10}, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if roll.Mode != ModeRollup || !strings.Contains(roll.ModeWhy, "search-time") {
		t.Fatalf("%+v", roll)
	}
	if _, err := m.Create(ctx, Request{Name: "ssh", Query: "index=os | stats count", Span: "1h"}, "admin", "admin"); err == nil {
		t.Fatal("a second summary named ssh was made")
	}
	// One by two fields, for the searches by one of them, top, rare and
	// chart.
	if _, err := m.Create(ctx, Request{Name: "web_status_host", Query: "index=web | stats count, max(bytes) by status, host", Span: "1h", BackfillDays: 10}, "admin", "admin"); err != nil {
		t.Fatal(err)
	}
	// One by a field some events lack and some hold empty, behind a !=
	// that only the events with the field pass (D386-4).
	if _, err := m.Create(ctx, Request{Name: "net_rule_host", Query: "index=net structured_data.policy@32473.rule!=deny | stats count by host, structured_data.policy@32473.rule", Span: "1h", BackfillDays: 10}, "admin", "admin"); err != nil {
		t.Fatal(err)
	}

	// The backfills, until only the unsettled parts wait.
	m.Tick(ctx)
	view, _ = m.Get(view.ID)
	if view.Backfill.State != BackfillRunning || len(view.Backfill.Waiting) != 1 || !view.Backfill.Next.Equal(view.Backfill.From) {
		t.Fatalf("view backfill %+v", view.Backfill)
	}
	roll, _ = m.Get(roll.ID)
	if roll.Backfill.State != BackfillDone {
		t.Fatalf("roll-up backfill %+v", roll.Backfill)
	}
	// Ten minutes on, the view's last part has settled and the roll-up
	// rolls up what closed.
	now = now.Add(10 * time.Minute)
	m.Tick(ctx)
	view, _ = m.Get(view.ID)
	if view.Backfill.State != BackfillDone || view.Backfill.Filled != view.Backfill.Total() {
		t.Fatalf("view backfill %+v", view.Backfill)
	}
	if len(view.Covered) != 1 || !view.Covered[0].Open() || !view.Covered[0].From.Equal(view.Backfill.From) {
		t.Fatalf("view covers %v", view.Covered)
	}

	// Events after the boundary go in through the events table: the view
	// fills them.
	if err := client.Exec(ctx, "INSERT INTO `"+testDB+"`.events SELECT * REPLACE (`_time` + INTERVAL 5 DAY AS `_time`) FROM `"+testDB+"`.events WHERE `_time` >= '2026-11-03 00:00:00' AND `_time` < '2026-11-04 00:00:00'"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * 24 * time.Hour)
	m.Tick(ctx)
	roll, _ = m.Get(roll.ID)
	if roll.Error != "" || roll.Lag(now) < 4*24*time.Hour {
		t.Fatalf("roll-up %+v lag %s: a step rolls up a day at most", roll, roll.Lag(now))
	}
	for i := 0; i < 6; i++ { // a day at a time
		m.Tick(ctx)
	}
	roll, _ = m.Get(roll.ID)
	if roll.Lag(now) > time.Hour+Settle {
		t.Fatalf("roll-up lag %s, boundary %s", roll.Lag(now), roll.Boundary)
	}

	defs := func() []plan.SummaryDef {
		all, _ := m.List()
		var out []plan.SummaryDef
		for _, s := range all {
			out = append(out, plan.SummaryDef{ID: s.ID, Name: s.Name, Query: s.Query, Span: s.Span, Table: m.ReadTable(s), Template: s.Template, States: s.States, Covered: s.ReadCovered(now)})
		}
		return out
	}
	check := func(query string, wantSummary bool) {
		t.Helper()
		pl, err := spl.Parse(query)
		if err != nil {
			t.Fatal(err)
		}
		o := options("admin")
		o.Now, o.DefaultEarliest, o.DefaultLatest = now, "-20d", "now"
		raw, err := plan.Build(pl, o)
		if err != nil {
			t.Fatal(err)
		}
		o.Summaries = defs()
		sum, err := plan.Build(pl, o)
		if err != nil {
			t.Fatal(err)
		}
		if (sum.Summary != nil) != wantSummary {
			t.Fatalf("%s: summary %+v, want one: %v", query, sum.Summary, wantSummary)
		}
		a, err := client.Query(ctx, raw.SQL)
		if err != nil {
			t.Fatal(err)
		}
		b, err := client.Query(ctx, sum.SQL)
		if err != nil {
			t.Fatalf("%s: %v\n%s", query, err, sum.SQL)
		}
		if len(a.Rows) == 0 {
			t.Fatalf("%s: no rows", query)
		}
		if got, want := rows(b.Rows), rows(a.Rows); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: from the summary\n%v\nfrom the events\n%v", query, got, want)
		}
	}
	check("index=web status>=400 | timechart span=1h count, perc95(bytes) by host", true)
	check("index=web status>=400 | timechart span=1d dc(clientip), avg(bytes), max(bytes) by host", true)
	check("index=web status>=400 earliest=-7d@h latest=-1h | timechart span=30m count by host", true)
	check("index=os | stats count by ssh_outcome", true)
	check("index=os | stats dc(src) AS sources, count by ssh_outcome", true)
	check("index=web status>=500 | timechart span=1h count by host", false)
	// A subset of the BY fields, top, rare and chart.
	check("index=web status>=400 | timechart span=1h count, max(bytes)", true)
	check("index=web | stats max(bytes) by status", true)
	check("index=web | stats count by host", false)
	check("index=web | top limit=3 status", true)
	check("index=web | rare host by status", true)
	check("index=web | top limit=2 useother=t host by status", true)
	check("index=web | chart count over status by host", true)
	check("index=web | chart max(bytes) by status", true)
	check("index=web | chart max(bytes) by host", false)
	check("index=os | top ssh_outcome", true)
	check("index=net structured_data.policy@32473.rule!=deny | stats count by host", true)

	// Pause, then resume: the gap is filled again.
	if s, err := m.Pause(ctx, view.ID, "admin"); err != nil || s.State != StatePaused || s.Covered[len(s.Covered)-1].Open() {
		t.Fatalf("pause: %v %+v", err, s)
	}
	now = now.Add(time.Hour)
	if s, err := m.Resume(ctx, view.ID, "admin"); err != nil || s.State != StateActive || s.Backfill == nil {
		t.Fatalf("resume: %v %+v", err, s)
	}
	now = now.Add(15 * time.Minute)
	m.Tick(ctx)
	check("index=web status>=400 | timechart span=1h count, perc95(bytes) by host", true)

	// Rebuild empties it and fills it again.
	s, err := m.Rebuild(ctx, view.ID, "admin", nil)
	if err != nil || s.Rebuilds != 1 || s.Backfill == nil {
		t.Fatalf("rebuild: %v %+v", err, s)
	}
	now = now.Add(15 * time.Minute)
	m.Tick(ctx)
	check("index=web status>=400 | timechart span=1h count, perc95(bytes) by host", true)

	// Delete drops the tables.
	if _, err := m.Delete(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	res, err := client.Query(ctx, "SELECT count() FROM system.tables WHERE database = '"+testDB+"' AND name LIKE 'summary_"+view.ID+"%'")
	if err != nil || fmt.Sprint(res.Rows[0][0]) != "0" {
		t.Fatalf("tables left: %v %v", err, res.Rows)
	}
	if all, _ := m.List(); len(all) != 3 {
		t.Fatalf("%d summaries left", len(all))
	}
}

// TestLateEventOnClickHouse rolls up the sample dataset, then adds an
// event half an hour late (its time in a bucket rolled up already) and
// one three hours late: the first is counted once the next step runs,
// and still once after more steps; the second is out of the look-back
// and is not.
func TestLateEventOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	const db = "logline_summary_late_test"
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := devdata.Load(ctx, client, db, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+db+"` SYNC") }) // best effort: a leftover test database
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Inside the sample's three days, so the last day has events.
	now := devdata.Base.Add(60 * time.Hour)
	options := func(string) plan.Options {
		o := plan.CorpusOptions()
		o.Database, o.Now = db, now
		return o
	}
	m := &Manager{State: st, Database: db, Client: client, Options: options, Now: func() time.Time { return now }}
	s, err := m.Create(ctx, Request{Name: "web_hosts", Query: "index=web | stats count, dc(clientip) by host", Span: "5m", BackfillDays: 1, Mode: ModeRollup}, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if s.Mode != ModeRollup || s.LookBack() != time.Hour || s.IndexedTo.IsZero() {
		t.Fatalf("%+v", s)
	}
	m.Tick(ctx)
	now = now.Add(10 * time.Minute)
	m.Tick(ctx)

	// The summary's count for a host, straight from its table.
	kept := func(host string) string {
		t.Helper()
		res, err := client.Query(ctx, "SELECT countMerge(`__s1`) FROM `"+db+"`.`summary_"+s.ID+"` WHERE `host` = '"+host+"'")
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(res.Rows[0][0])
	}
	// The search's rows read from the summary and from the events.
	same := func(exceptHost string) {
		t.Helper()
		pl, err := spl.Parse("index=web earliest=-1d@h latest=@h | stats count, dc(clientip) by host")
		if err != nil {
			t.Fatal(err)
		}
		o := options("admin")
		raw, err := plan.Build(pl, o)
		if err != nil {
			t.Fatal(err)
		}
		cur, err := m.Get(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		o.Summaries = []plan.SummaryDef{{ID: cur.ID, Name: cur.Name, Query: cur.Query, Span: cur.Span, Table: m.ReadTable(cur), Template: cur.Template, States: cur.States, Covered: cur.ReadCovered(now)}}
		sum, err := plan.Build(pl, o)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Summary == nil || len(sum.Summary.Raw) != 0 {
			t.Fatalf("the search does not read the summary alone: %+v", sum.Summary)
		}
		a, err := client.Query(ctx, raw.SQL)
		if err != nil {
			t.Fatal(err)
		}
		b, err := client.Query(ctx, sum.SQL)
		if err != nil {
			t.Fatal(err)
		}
		drop := func(rs []string) []string {
			var out []string
			for _, r := range rs {
				if exceptHost == "" || !strings.HasPrefix(r, exceptHost+"|") {
					out = append(out, r)
				}
			}
			return out
		}
		if got, want := drop(rows(b.Rows)), drop(rows(a.Rows)); len(want) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("from the summary\n%v\nfrom the events\n%v", got, want)
		}
	}
	same("")

	// Two events indexed now: one whose time is half an hour back, in a
	// bucket rolled up ten minutes ago, and one three hours back.
	insert := func(host string, back time.Duration) {
		t.Helper()
		sql := fmt.Sprintf("INSERT INTO `%s`.events (`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`, `fields`) VALUES (%s, %s, 'web', '%s', 'late.log', 'access_combined', 'a late event', '{\"clientip\": \"10.9.9.9\", \"status\": \"200\"}')",
			db, chsql.TimeLiteral(now.Add(-back)), chsql.TimeLiteral(now), host)
		if err := client.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	insert("late-host", 30*time.Minute)
	insert("old-host", 3*time.Hour)
	if got := kept("late-host"); got != "0" {
		t.Fatalf("late-host kept %s before the step", got)
	}
	// Three minutes on, the mark has passed the events' index time.
	now = now.Add(3 * time.Minute)
	m.Tick(ctx)
	if got := kept("late-host"); got != "1" {
		t.Fatalf("late-host kept %s after the step, want 1", got)
	}
	same("old-host")
	// More steps, a roll-up among them: still once.
	for i := 0; i < 4; i++ {
		now = now.Add(2 * time.Minute)
		m.Tick(ctx)
	}
	if got := kept("late-host"); got != "1" {
		t.Fatalf("late-host kept %s after more steps, want 1", got)
	}
	if got := kept("old-host"); got != "0" {
		t.Fatalf("old-host kept %s: three hours back is out of the look-back", got)
	}
	cur, err := m.Get(s.ID)
	if err != nil || cur.Error != "" || cur.Backfill.State != BackfillDone || len(cur.Refill) != 1 {
		t.Fatalf("%v %+v", err, cur)
	}
	same("old-host")
}

// rows renders rows comparably: floats to nine significant digits.
func rows(rs [][]any) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		var sb strings.Builder
		for _, v := range r {
			if f, ok := v.(float64); ok {
				sb.WriteString(strconv.FormatFloat(f, 'g', 9, 64))
			} else {
				sb.WriteString(fmt.Sprint(v))
			}
			sb.WriteString("|")
		}
		out[i] = sb.String()
	}
	return out
}
