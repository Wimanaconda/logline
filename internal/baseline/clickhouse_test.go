// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package baseline

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/state"
)

const testDB = "logline_baseline_test"

// The dataset ends here; its anomalies are on the day before.
var dataEnd = time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)

func lastDay(h int) time.Time { return dataEnd.Add(-24*time.Hour + time.Duration(h)*time.Hour) }

func open(t *testing.T) *ch.Client {
	t.Helper()
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	c, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, stmt := range []string{"DROP DATABASE IF EXISTS " + testDB, "CREATE DATABASE " + testDB} {
		if err := c.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+testDB) }) // best effort: the next run drops it first
	if _, err := devdata.LoadActivity(ctx, c, testDB, devdata.ActivityOptions{End: dataEnd, Weeks: 5, Noise: 0.25}); err != nil {
		t.Fatal(err)
	}
	c.Database = testDB
	return c
}

func epoch(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

// unusual runs a search and returns its unusual rows as "field=value
// ..." texts of the fields named, sorted.
func unusual(t *testing.T, c *ch.Client, query string, earliest, latest time.Time, baselines func(string) (*chsql.BaselineDef, error), fields ...string) []string {
	t.Helper()
	res, err := search.Run(context.Background(), c, query, search.Options{Database: testDB, Earliest: epoch(earliest), Latest: epoch(latest), Now: latest,
		Indexes: chsql.EveryIndex, Baselines: baselines})
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	var out []string
	for _, r := range res.Rows {
		if fmt.Sprint(r["unusual"]) != "1" {
			continue
		}
		var parts []string
		for _, f := range fields {
			v := r[f]
			if tm, ok := v.(time.Time); ok {
				v = tm.UTC().Format("01-02T15")
			}
			parts = append(parts, fmt.Sprintf("%s=%v", f, v))
		}
		out = append(out, strings.Join(parts, " "))
	}
	sort.Strings(out)
	return out
}

func same(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// The command over the search's own range finds the anomalies put into
// the dataset, and nothing else: no false alarm from the noise, and the
// late user, whose 60 failures would stand out, still warming up.
func TestCommandFindsTheAnomalies(t *testing.T) {
	c := open(t)
	from, to := dataEnd.Add(-35*24*time.Hour), dataEnd
	spike := lastDay(devdata.SpikeHour).Format("01-02T15")
	same(t, "failures per user", unusual(t, c, "index=auth action=failure | baseline count by user", from, to, nil, "user", "_time"),
		"user="+devdata.SpikeUser+" _time="+spike)
	same(t, "sign-ins per user", unusual(t, c, "index=auth | baseline count by user", from, to, nil, "user", "_time"),
		"user="+devdata.SpikeUser+" _time="+spike)
	var drops []string
	for h := devdata.DropHour; h < devdata.DropHour+6; h++ {
		drops = append(drops, "host="+devdata.DropHost+" _time="+lastDay(h).Format("01-02T15")+" direction=drop")
	}
	same(t, "processes per host", unusual(t, c, "index=os | baseline count by host", from, to, nil, "host", "_time", "direction"), drops...)
	// Spikes only: the drop is not one.
	same(t, "spikes per host", unusual(t, c, "index=os | baseline count by host direction=up", from, to, nil, "host"))
	same(t, "new country", unusual(t, c, "index=auth | baseline new country by user", from, to, nil, "user", "country"),
		"user="+devdata.NewCountryUser+" country="+devdata.NewCountry)
	same(t, "new process, last two days", unusual(t, c, "index=os | baseline new process by host recent=2d", from, to, nil, "host", "process"),
		"host="+devdata.NewProcessHost+" process="+devdata.NewProcess)
	same(t, "rare process", unusual(t, c, "index=os | baseline rare process by host recent=1d", from, to, nil, "host", "process"),
		"host="+devdata.NewProcessHost+" process="+devdata.NewProcess, "host="+devdata.RareHost+" process="+devdata.RareProcess)
	// The late user's burst fires once it is not warming up.
	// Without a warm-up the hour of the day still needs three days of
	// history, which the late user does not have; compared with every
	// earlier hour, its burst stands out.
	same(t, "late user without warm-up", unusual(t, c, "index=auth action=failure user="+devdata.LateUser+" | baseline count by user season=day warmup=0 min_volume=0", from, to, nil, "user", "_time"))
	same(t, "late user, every hour alike", unusual(t, c, "index=auth user="+devdata.LateUser+" | baseline count by user season=none warmup=0 min_volume=0", from, to, nil, "user", "_time"),
		"user="+devdata.LateUser+" _time="+lastDay(20).Format("01-02T15"))
	// A cap of one entity tracks the busiest only.
	res, err := search.Run(context.Background(), c, "index=auth | baseline count by user max_entities=1 summary=true | stats dc(user) AS users, max(entities) AS seen", search.Options{
		Database: testDB, Earliest: epoch(from), Latest: epoch(to), Indexes: chsql.EveryIndex})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || fmt.Sprint(res.Rows[0]["users"]) != "1" || fmt.Sprint(res.Rows[0]["seen"]) != "25" {
		t.Errorf("cap: %v", res.Rows)
	}
}

func manager(t *testing.T, c *ch.Client, now *time.Time) *Manager {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sv, err := saved.OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Manager{State: st, Saved: sv, DB: testDB, Now: func() time.Time { return *now },
		Nodes: func() []Node { return []Node{{Name: "local", Client: c}} },
		Plan: func(ctx context.Context, owner, query string, earliest, latest time.Time) (Planned, error) {
			p, err := search.Plan(ctx, c, query, search.Options{Database: testDB, Earliest: epoch(earliest), Latest: epoch(latest), Now: latest, Indexes: chsql.EveryIndex})
			if err != nil {
				return Planned{}, err
			}
			return Planned{SQL: p.SQL, Client: c}, nil
		}}
}

// An alert's baseline is built, kept and compared with: the spike fires
// against the kept band in its hour and not in the hour before, a
// suppressed entity does not fire, a reset one warms up again, and the
// builds are replaced.
func TestBuildAndCompare(t *testing.T) {
	c := open(t)
	ctx := context.Background()
	now := lastDay(0).Add(30 * time.Minute)
	m := manager(t, c, &now)
	r, err := m.Create(Rule{Title: "Failures per user", Query: "index=auth action=failure", By: []string{"user"}, Severity: "high", Enabled: true}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !Due(r, now) {
		t.Fatal("a new rule is due")
	}
	r, err = m.Build(ctx, r.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	st := r.Status
	// Not every user failed to sign in in the four weeks.
	if st.Build != 1 || st.Entities < 15 || st.Seen != st.Entities || st.Rows == 0 || !st.BuildEnd.Equal(lastDay(0)) || st.Shape != r.ShapeHash() {
		t.Errorf("status after the build: %+v", st)
	}
	sv, err := m.Saved.Get(SearchID(r.ID))
	if err != nil || !sv.Schedule.Enabled || sv.Query != r.AlertQuery() {
		t.Errorf("the saved search after the build: %+v %v", sv, err)
	}
	resolve := func(id string) (*chsql.BaselineDef, error) { return m.Resolve(ctx, id, "local", c) }
	hour := func(h int) (time.Time, time.Time) { return lastDay(h), lastDay(h + 1) }
	e, l := hour(devdata.SpikeHour)
	same(t, "the spike's hour", unusual(t, c, r.AlertQuery(), e, l, resolve, "user"), "user="+devdata.SpikeUser)
	e, l = hour(devdata.SpikeHour - 1)
	same(t, "the hour before", unusual(t, c, r.AlertQuery(), e, l, resolve, "user"))
	// The late user, new to the build, is not compared at all.
	e, l = hour(20)
	same(t, "the late user's burst", unusual(t, c, r.AlertQuery(), e, l, resolve, "user"))

	// The entity page: every tracked user, mallory among them.
	page, err := m.Entities(ctx, c, r.ID, EntityQuery{Q: "mall"})
	if err != nil || page.Total != 1 || len(page.Entities) != 1 || page.Entities[0].Label != devdata.SpikeUser || page.Entities[0].State != "ready" || page.Entities[0].Season != "week" {
		t.Errorf("entities: %+v %v", page, err)
	}

	// Suppressed, it does not fire.
	if _, _, err := m.Suppress(r.ID, []EntityRef{{Key: devdata.SpikeUser}}, "pen test", time.Time{}, "alice"); err != nil {
		t.Fatal(err)
	}
	e, l = hour(devdata.SpikeHour)
	same(t, "suppressed", unusual(t, c, r.AlertQuery(), e, l, resolve, "user"))
	if _, _, err := m.Unsuppress(r.ID, []string{devdata.SpikeUser}, "alice"); err != nil {
		t.Fatal(err)
	}
	// Reset, it warms up again: at once, and after the build that leaves
	// its history out.
	now = now.Add(time.Minute)
	if _, _, err := m.ResetEntities(r.ID, []EntityRef{{Key: devdata.SpikeUser}}, "alice"); err != nil {
		t.Fatal(err)
	}
	same(t, "reset", unusual(t, c, r.AlertQuery(), e, l, resolve, "user"))
	page, err = m.Entities(ctx, c, r.ID, EntityQuery{State: "reset"})
	if err != nil || page.Total != 1 || page.Entities[0].Label != devdata.SpikeUser || page.Entities[0].ResetAt == nil {
		t.Errorf("reset entities: %+v %v", page, err)
	}
	r, _ = m.Get(r.ID)
	if !Due(r, now) {
		t.Error("a reset makes the rule due")
	}
	// Built two hours on, the entity is back, seen since its reset.
	now = now.Add(2 * time.Hour)
	if r, err = m.Build(ctx, r.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if r.Status.Build != 2 || r.Status.Prev != 1 {
		t.Errorf("builds: %+v", r.Status)
	}
	same(t, "reset, built again", unusual(t, c, r.AlertQuery(), e, l, resolve, "user"))
	// Its failures before the reset are forgotten, and it has had none
	// since: it is not tracked until it fails again.
	page, err = m.Entities(ctx, c, r.ID, EntityQuery{Q: devdata.SpikeUser})
	if err != nil || page.Total != 0 {
		t.Errorf("after the reset's build: %+v %v", page, err)
	}
	// A third build drops the first.
	if r, err = m.Build(ctx, r.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	have, err := builds(ctx, c, testDB, ModelTable, r.ID)
	if err != nil || fmt.Sprint(have) != "[2 3]" {
		t.Errorf("builds kept: %v %v", have, err)
	}
	// Removing the rule removes its builds and its saved search.
	if err := m.remove(ctx, r, c); err != nil {
		t.Fatal(err)
	}
	if have, _ := builds(ctx, c, testDB, ModelTable, r.ID); len(have) != 0 {
		t.Errorf("builds after removal: %v", have)
	}
}

// New and rare values against the kept values: alice's new country, the
// new process and the rare one, each in its hour.
func TestValuesBuildAndCompare(t *testing.T) {
	c := open(t)
	ctx := context.Background()
	now := lastDay(1).Add(10 * time.Minute)
	m := manager(t, c, &now)
	geo, err := m.Create(Rule{Title: "New country per user", Query: "index=auth", Mode: "new", Field: "country", By: []string{"user"}, Enabled: true}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	rare, err := m.Create(Rule{Title: "Rare process", Query: "index=os", Mode: "rare", Field: "process", By: []string{"host"}, Enabled: true}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{geo.ID, rare.ID} {
		r, err := m.Build(ctx, id, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if r.Status.Build != 1 || r.Status.Rows == 0 {
			t.Errorf("%s: %+v", id, r.Status)
		}
	}
	resolve := func(id string) (*chsql.BaselineDef, error) { return m.Resolve(ctx, id, "local", c) }
	geo, _ = m.Get(geo.ID)
	rare, _ = m.Get(rare.ID)
	// The alert reads from eight hours back; the last hour is reported.
	window := func(h int) (time.Time, time.Time) { return lastDay(h + 1).Add(-8 * time.Hour), lastDay(h + 1) }
	e, l := window(devdata.NewCountryHour)
	same(t, "new country", unusual(t, c, geo.AlertQuery(), e, l, resolve, "user", "country"), "user="+devdata.NewCountryUser+" country="+devdata.NewCountry)
	e, l = window(devdata.NewCountryHour + 1)
	same(t, "the hour after", unusual(t, c, geo.AlertQuery(), e, l, resolve, "user", "country"))
	e, l = window(devdata.NewProcessHour)
	same(t, "rare process", unusual(t, c, rare.AlertQuery(), e, l, resolve, "host", "process"), "host="+devdata.NewProcessHost+" process="+devdata.NewProcess)
	e, l = window(6)
	same(t, "the rare miner's hour", unusual(t, c, rare.AlertQuery(), e, l, resolve, "host", "process"), "host="+devdata.RareHost+" process="+devdata.RareProcess)
	// A range that starts after the build's end would miss what was seen
	// between them, and is refused.
	_, err = search.Run(ctx, c, geo.AlertQuery(), search.Options{Database: testDB, Earliest: epoch(lastDay(5)), Latest: epoch(lastDay(6)), Indexes: chsql.EveryIndex, Baselines: resolve})
	if err == nil || !strings.Contains(err.Error(), "before this search's range starts") {
		t.Errorf("a range after the build's end: %v", err)
	}
}
