// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package guard

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

const rollDB = "logline_guard_test"

// rollTable makes a fresh events table in rollDB with 11 days of
// events (today and the ten before), 100 a day for each of web, os,
// _audit, _internal and keep30.
func rollTable(t *testing.T) (*ch.Client, context.Context) {
	t.Helper()
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, q := range []string{"DROP DATABASE IF EXISTS `" + rollDB + "`", "CREATE DATABASE `" + rollDB + "`", schema.TableStatement(rollDB, "events", false),
		"INSERT INTO `" + rollDB + "`.events (_time, _indextime, `index`, host, source, sourcetype, _raw) " +
			"SELECT toDateTime64(toDate(now(), 'UTC') - intDiv(number, 500), 3, 'UTC') + toIntervalSecond(number % 500), now64(3), " +
			"['web', 'os', '_audit', '_internal', 'keep30'][number % 5 + 1], 'h1', 'src', 'st', concat('event ', toString(number), ' ', repeat('x', 200)) FROM numbers(5500)"} {
		if err := client.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() { client.Exec(ctx, "DROP DATABASE IF EXISTS `"+rollDB+"`") }) // best effort: the next run drops it first
	return client, ctx
}

func count(t *testing.T, client *ch.Client, ctx context.Context, where string) int64 {
	t.Helper()
	res, err := client.Query(ctx, "SELECT count() FROM `"+rollDB+"`.events WHERE "+where)
	if err != nil {
		t.Fatal(err)
	}
	return num(res.Rows[0], 0)
}

func day(n int) string { return time.Now().UTC().AddDate(0, 0, -n).Format("20060102") }

func eventsBytes(t *testing.T, client *ch.Client, ctx context.Context) int64 {
	res, err := client.Query(ctx, "SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND database = '"+rollDB+"' AND table = 'events'")
	if err != nil {
		t.Fatal(err)
	}
	return num(res.Rows[0], 0)
}

// TestRollOffOnClickHouse plans and runs a roll-off against a real
// table: the oldest days first, today never, the protected index and
// the platform's own kept in the first pass, an index's minimum days
// kept, every kept event back after its day is dropped.
func TestRollOffOnClickHouse(t *testing.T) {
	client, ctx := rollTable(t)
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &Planner{Client: client, DB: rollDB, State: st}
	s := Defaults()
	s.IndexMinDays = map[string]int{"keep30": 30}
	total := eventsBytes(t, client, ctx)
	// A filesystem with the table on it, at 95%: the target of 85% asks
	// for a third of the table back.
	fs := FS{Key: "dev:test", Mount: "/test", Disks: []string{"default"}, EventsBytes: total}
	fs.Used = total * 3
	fs.Avail = fs.Used*100/95 - fs.Used
	pl, err := p.Plan(ctx, fs, s, 85)
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.Steps) == 0 || pl.Steps[0].Partition != day(10) {
		t.Fatalf("the oldest day first: %+v", pl)
	}
	for _, stp := range pl.Steps {
		if stp.Partition == day(0) {
			t.Fatal("today in the plan")
		}
		for _, ix := range stp.Indexes {
			switch ix.Index {
			case "_audit", "keep30":
				if !ix.Keep {
					t.Errorf("%s: %s would go", stp.Day, ix.Index)
				}
			case "_internal":
				if stp.Pass == 1 && !ix.Keep {
					t.Errorf("%s: _internal would go in the first pass", stp.Day)
				}
			}
		}
	}
	if !strings.Contains(pl.Summary(), "delete") {
		t.Errorf("summary: %s", pl.Summary())
	}
	// Run the first step: day 10's web and os go, its _audit, _internal
	// and keep30 stay, every one of them.
	before := count(t, client, ctx, fmt.Sprintf("_partition_id = '%s' AND `index` IN ('_audit', '_internal', 'keep30')", day(10)))
	gone, err := p.Run(ctx, pl.Steps[0])
	if err != nil {
		t.Fatal(err)
	}
	if gone != 200 {
		t.Errorf("events deleted: %d, want web's and os's 200", gone)
	}
	if n := count(t, client, ctx, fmt.Sprintf("_partition_id = '%s' AND `index` IN ('web', 'os')", day(10))); n != 0 {
		t.Errorf("web and os left on the dropped day: %d", n)
	}
	if n := count(t, client, ctx, fmt.Sprintf("_partition_id = '%s' AND `index` IN ('_audit', '_internal', 'keep30')", day(10))); n != before || n == 0 {
		t.Errorf("kept events after the drop: %d of %d", n, before)
	}
	if n := count(t, client, ctx, "_partition_id = '"+day(0)+"'"); n != 500 {
		t.Errorf("today: %d", n)
	}
	if n := count0(t, client, ctx, "SELECT count() FROM system.tables WHERE database = '"+rollDB+"' AND name = '"+SideTable+"'"); n != 0 {
		t.Errorf("the side table is left after the step")
	}
	if j, _ := p.readJournal(); j != nil {
		t.Errorf("a journal left: %+v", j)
	}
	// A second pass over the same day may take _internal (the platform's
	// own, not protected) but never _audit.
	pass2 := Step{Partition: day(10), Day: dayOf(day(10)), Action: StepDrop, Pass: 2, Indexes: []IndexRows{{Index: "_internal"}, {Index: "_audit", Keep: true}, {Index: "keep30", Keep: true}}}
	if _, err := p.Run(ctx, pass2); err != nil {
		t.Fatal(err)
	}
	if n := count(t, client, ctx, fmt.Sprintf("_partition_id = '%s' AND `index` = '_internal'", day(10))); n != 0 {
		t.Errorf("_internal after pass 2: %d", n)
	}
	if n := count(t, client, ctx, fmt.Sprintf("_partition_id = '%s' AND `index` = '_audit'", day(10))); n != 100 {
		t.Errorf("_audit after pass 2: %d", n)
	}
	// A day that holds only kept events is not planned again.
	pl2, err := p.Plan(ctx, fs, s, 85)
	if err != nil {
		t.Fatal(err)
	}
	for _, stp := range pl2.Steps {
		if stp.Partition == day(10) && stp.Pass == 1 {
			t.Errorf("day 10 planned again in pass 1: %+v", stp)
		}
	}
	// What ClickHouse frees on its own is counted first: parts a merge
	// replaced, as much as the plan needs, and nothing is deleted.
	merged := fs
	merged.Pending = pl.Need + 1
	if plm, err := p.Plan(ctx, merged, s, 85); err != nil || len(plm.Steps) != 0 || !strings.Contains(plm.Note, "nothing needs to go") {
		t.Errorf("with merged parts pending: %+v %v", plm, err)
	}
	// Nothing to do when the filesystem is below the target.
	low := fs
	low.Used, low.Avail = 10, 1000
	if pl3, err := p.Plan(ctx, low, s, 85); err != nil || len(pl3.Steps) != 0 || !pl3.Enough {
		t.Errorf("below target: %+v %v", pl3, err)
	}
	// A filesystem without ClickHouse disks frees nothing by a roll-off.
	if pl4, _ := p.Plan(ctx, FS{Key: "x", Mount: "/var/log", Used: 99, Avail: 1}, s, 85); len(pl4.Steps) != 0 || !strings.Contains(pl4.Note, "no ClickHouse disk") {
		t.Errorf("no disk: %+v", pl4)
	}
	if p.BackupRunning(ctx) {
		t.Error("a backup is running?")
	}
}

func count0(t *testing.T, client *ch.Client, ctx context.Context, sql string) int64 {
	t.Helper()
	res, err := client.Query(ctx, sql)
	if err != nil {
		t.Fatal(err)
	}
	return num(res.Rows[0], 0)
}

// TestRollOffRecoverWhileCopying is a step stopped while its events
// were being put aside: the journal is written before the side table is
// made, so the next start clears the side table even then.
func TestRollOffRecoverWhileCopying(t *testing.T) {
	client, ctx := rollTable(t)
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &Planner{Client: client, DB: rollDB, State: st}
	keep := []string{"_audit"}
	// What Run does first, then the copy, then the stop.
	if err := p.writeJournal(&Journal{Partition: day(8), Keep: keep, Phase: "aside"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.aside(ctx, day(8), keep); err != nil {
		t.Fatal(err)
	}
	if msg, err := p.Recover(ctx); err != nil || msg == "" {
		t.Fatalf("recover: %q %v", msg, err)
	}
	if n := count0(t, client, ctx, "SELECT count() FROM system.tables WHERE database = '"+rollDB+"' AND name = '"+SideTable+"'"); n != 0 {
		t.Error("the side table is left after Recover")
	}
	if got := count(t, client, ctx, "_partition_id = '"+day(8)+"'"); got != 500 {
		t.Errorf("day 8 after recovery: %d events, want all 500", got)
	}
}

// TestRollOffRecover is a step stopped after its events were put aside
// and before the replace: the day was never touched, and Recover clears
// the side table and the journal.
func TestRollOffRecover(t *testing.T) {
	client, ctx := rollTable(t)
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &Planner{Client: client, DB: rollDB, State: st}
	keep := []string{"_audit"}
	n, err := p.aside(ctx, day(9), keep)
	if err != nil || n != 100 {
		t.Fatalf("aside: %d %v", n, err)
	}
	if err := p.writeJournal(&Journal{Partition: day(9), Keep: keep, Rows: n, Phase: "aside"}); err != nil {
		t.Fatal(err)
	}
	msg, err := p.Recover(ctx)
	if err != nil || !strings.Contains(msg, "never out of the events table") {
		t.Fatalf("recover: %q %v", msg, err)
	}
	if got := count(t, client, ctx, "_partition_id = '"+day(9)+"'"); got != 500 {
		t.Errorf("day 9 after recovery: %d events, want all 500", got)
	}
	if n := count0(t, client, ctx, "SELECT count() FROM system.tables WHERE database = '"+rollDB+"' AND name = '"+SideTable+"'"); n != 0 {
		t.Error("the side table is left after Recover")
	}
	if msg, err := p.Recover(ctx); msg != "" || err != nil {
		t.Errorf("nothing to recover: %q %v", msg, err)
	}
	// A day whose kept indexes have no events left is a plain drop.
	step := Step{Partition: day(7), Day: dayOf(day(7)), Action: StepDrop, Indexes: []IndexRows{{Index: "web"}, {Index: "nothing-here", Keep: true}}}
	if gone, err := p.Run(ctx, step); err != nil || gone != 500 {
		t.Errorf("a day with nothing kept: %d %v", gone, err)
	}
	if got := count(t, client, ctx, "_partition_id = '"+day(7)+"'"); got != 0 {
		t.Errorf("day 7: %d", got)
	}
}

// TestRollOffReplicas is the race of two replicas of one shard rolling
// off the same days at once (D448-19): two ReplicatedMergeTree tables
// sharing a Keeper path in two databases, a planner each, every
// interleaving of the two steps. After each day both replicas hold
// exactly the day's kept events. Needs a ClickHouse with Keeper:
// LOGLINE_CH_KEEPER_DSN.
func TestRollOffReplicas(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_KEEPER_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_KEEPER_DSN not set (a ClickHouse with Keeper)")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dbs := []string{"logline_guard_r1", "logline_guard_r2"}
	path := fmt.Sprintf("/clickhouse/tables/logline_guard_test_%d/events", time.Now().UnixNano())
	for i, db := range dbs {
		stmt := strings.Replace(schema.TableStatement(db, "events", false), "ENGINE = MergeTree", fmt.Sprintf("ENGINE = ReplicatedMergeTree('%s', 'r%d')", path, i+1), 1)
		for _, q := range []string{"DROP DATABASE IF EXISTS `" + db + "` SYNC", "CREATE DATABASE `" + db + "`", stmt} {
			if err := client.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		db := db
		t.Cleanup(func() { client.Exec(ctx, "DROP DATABASE IF EXISTS `"+db+"` SYNC") }) // best effort: the next run drops it first
	}
	if err := client.Exec(ctx, "INSERT INTO `"+dbs[0]+"`.events (_time, _indextime, `index`, host, source, sourcetype, _raw) "+
		"SELECT toDateTime64(toDate(now(), 'UTC') - 1 - intDiv(number, 500), 3, 'UTC') + toIntervalSecond(number % 500), now64(3), "+
		"['web', 'os', '_audit', '_internal', 'keep30'][number % 5 + 1], 'h1', 'src', 'st', concat('event ', toString(number)) FROM numbers(4000)"); err != nil {
		t.Fatal(err)
	}
	syncAll := func() {
		for _, db := range dbs {
			if err := client.Exec(ctx, "SYSTEM SYNC REPLICA `"+db+"`.events"); err != nil {
				t.Fatal(err)
			}
		}
	}
	syncAll()
	cnt := func(db, where string) int64 {
		return count0(t, client, ctx, "SELECT count() FROM `"+db+"`.events WHERE "+where)
	}
	pa := &Planner{Client: client, DB: dbs[0]}
	pb := &Planner{Client: client, DB: dbs[1]}
	keep := []string{"_audit", "_internal"}
	step := func(d int) Step {
		return Step{Partition: day(d), Day: dayOf(day(d)), Action: StepDrop, Indexes: []IndexRows{{Index: "web"}, {Index: "os"}, {Index: "keep30"}, {Index: "_audit", Keep: true}, {Index: "_internal", Keep: true}}}
	}
	replace := func(p *Planner, d int) error {
		return p.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s REPLACE PARTITION ID %s FROM %s", p.table("events"), quote(day(d)), p.table(SideTable)))
	}
	check := func(d int, what string) {
		t.Helper()
		syncAll()
		for _, db := range dbs {
			kept := cnt(db, fmt.Sprintf("_partition_id = '%s' AND `index` IN (%s)", day(d), indexList(keep)))
			gone := cnt(db, fmt.Sprintf("_partition_id = '%s' AND `index` NOT IN (%s)", day(d), indexList(keep)))
			if kept != 200 || gone != 0 {
				t.Errorf("%s, day %d on %s: %d kept (want 200), %d of the others left", what, d, db, kept, gone)
			}
		}
	}
	// Each replica's step in turn, A's done before B plans: the race the
	// copy, drop and put back had (B copied nothing, then dropped what A
	// had put back).
	if _, err := pa.Run(ctx, step(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := pb.Run(ctx, step(1)); err != nil {
		t.Fatal(err)
	}
	check(1, "one after the other")
	// Interleaved by hand: both put aside, then both replace.
	for _, p := range []*Planner{pa, pb} {
		if _, err := p.aside(ctx, day(2), keep); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []*Planner{pa, pb} {
		if err := replace(p, 2); err != nil {
			t.Fatal(err)
		}
		p.dropSide(ctx)
	}
	check(2, "both aside, then both replace")
	// A puts aside and replaces between B's copy and B's replace.
	if _, err := pb.aside(ctx, day(3), keep); err != nil {
		t.Fatal(err)
	}
	if _, err := pa.Run(ctx, step(3)); err != nil {
		t.Fatal(err)
	}
	if err := replace(pb, 3); err != nil {
		t.Fatal(err)
	}
	pb.dropSide(ctx)
	check(3, "A's whole step inside B's")
	// At the same time, for the remaining days.
	for d := 4; d <= 8; d++ {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, p := range []*Planner{pa, pb} {
			wg.Add(1)
			go func(i int, p *Planner) {
				defer wg.Done()
				_, errs[i] = p.Run(ctx, step(d))
			}(i, p)
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("day %d: %v", d, err)
			}
		}
		check(d, "at the same time")
	}
}
