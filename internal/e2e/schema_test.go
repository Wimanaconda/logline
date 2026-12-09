// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/search"
)

// The events table as 1.1.0 created it: a token index over _raw itself,
// which no predicate the planner emits could use, and the server's
// default codec on the times.
const eventsTable110 = "CREATE TABLE `%s`.`events` (\n" +
	"    `_time` DateTime64(3, 'UTC'),\n" +
	"    `_indextime` DateTime64(3, 'UTC'),\n" +
	"    `index` LowCardinality(String),\n" +
	"    `host` LowCardinality(String),\n" +
	"    `source` String,\n" +
	"    `sourcetype` LowCardinality(String),\n" +
	"    `_raw` String CODEC(ZSTD(3)),\n" +
	"    `fields` JSON,\n" +
	"    INDEX raw_tokens `_raw` TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4\n" +
	") ENGINE = MergeTree\n" +
	"PARTITION BY toDate(`_time`)\n" +
	"ORDER BY (`index`, `sourcetype`, `_time`)"

// TestSchemaPendingNamesTheMutations: with merges held, a TTL change and
// a delete stay pending on the events table, Pending returns both
// commands as system.mutations words them, and Describe names each for
// doctor's `events schema` line (#268) instead of calling them skip-index
// builds. Once merges resume, both finish without a failure.
func TestSchemaPendingNamesTheMutations(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := "logline_test_pending"
	table := fmt.Sprintf("`%s`.`events`", db)
	if err := client.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", db)); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(db) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	defer client.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", db)) //nolint:errcheck // best effort: test cleanup
	// The TTL is set before merges are held: a MODIFY TTL waits for the
	// mutation it starts (alter_sync), where a MATERIALIZE TTL and a
	// DELETE return at once and stay pending while merges are stopped.
	for _, stmt := range []string{
		fmt.Sprintf("INSERT INTO %s (_time, _raw, host, source, sourcetype, `index`) SELECT now64(3), 'event ' || toString(number), 'h', 's', 'st', 'main' FROM numbers(100)", table),
		fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(_time) + INTERVAL 10 YEAR", table),
		fmt.Sprintf("SYSTEM STOP MERGES %s", table),
		fmt.Sprintf("ALTER TABLE %s MATERIALIZE TTL", table),
		fmt.Sprintf("ALTER TABLE %s DELETE WHERE 0", table),
	} {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(stmt, err)
		}
	}
	running, failure, err := schema.Pending(ctx, client, db)
	if err != nil || failure != "" {
		t.Fatalf("pending with merges stopped: %q, failure %q, err %v", running, failure, err)
	}
	if got := schema.Describe(running); got != "the retention TTL being re-applied and events being deleted" {
		t.Errorf("pending %q described as %q", running, got)
	}
	if err := client.Exec(ctx, fmt.Sprintf("SYSTEM START MERGES %s", table)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if running, failure, err = schema.Pending(ctx, client, db); err != nil || failure != "" {
			t.Fatalf("pending with merges resumed: %q, failure %q, err %v", running, failure, err)
		}
		if len(running) == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Errorf("still pending 20 s after merges resumed: %q", running)
}

func TestSchemaReconcileBringsAnOlderTableUp(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := "logline_test_schema"
	for _, stmt := range []string{fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", db), fmt.Sprintf("CREATE DATABASE `%s`", db), fmt.Sprintf(eventsTable110, db)} {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	defer client.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", db)) //nolint:errcheck // best effort: test cleanup

	stmts, err := schema.Plan(ctx, client, db)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DROP INDEX IF EXISTS raw_tokens",
		"ADD INDEX IF NOT EXISTS raw_tokens lower(_raw) TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4",
		"MATERIALIZE INDEX raw_tokens",
		"ADD INDEX IF NOT EXISTS raw_ngrams lower(_raw) TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 4",
		"MATERIALIZE INDEX raw_ngrams",
		"MODIFY COLUMN `_time` CODEC(Delta(8), ZSTD(1))",
		"MODIFY COLUMN `_indextime` CODEC(Delta(8), ZSTD(1))",
	}
	if len(stmts) != len(want) {
		t.Fatalf("plan has %d statements, want %d:\n%s", len(stmts), len(want), strings.Join(stmts, "\n"))
	}
	for i, w := range want {
		if !strings.Contains(stmts[i], w) {
			t.Errorf("statement %d is %q, want one with %q", i, stmts[i], w)
		}
	}
	applied, err := schema.Reconcile(ctx, client, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != len(want) {
		t.Errorf("%d statements applied, want %d", len(applied), len(want))
	}
	// The index builds run as mutations; whatever is still running is
	// a skip-index build, nothing failed, and the codec changes (metadata
	// only) left no mutation (#268).
	running, failure, err := schema.Pending(ctx, client, db)
	if err != nil || failure != "" {
		t.Errorf("pending: %q, failure %q, err %v", running, failure, err)
	}
	for _, c := range running {
		if !strings.Contains(c, "MATERIALIZE INDEX") || !strings.Contains(schema.Describe([]string{c}), "skip index") {
			t.Errorf("a pending mutation after the reconcile is %q (%s)", c, schema.Describe([]string{c}))
		}
	}
	// Reconciled, the table needs nothing more; nor does one Statements
	// creates.
	if stmts, err = schema.Plan(ctx, client, db); err != nil || len(stmts) != 0 {
		t.Errorf("after the reconcile: plan %q, err %v", stmts, err)
	}
	fresh := db + "_fresh"
	defer client.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", fresh)) //nolint:errcheck // best effort: test cleanup
	for _, stmt := range schema.Statements(fresh) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if stmts, err = schema.Plan(ctx, client, fresh); err != nil || len(stmts) != 0 {
		t.Errorf("a fresh table: plan %q, err %v", stmts, err)
	}

	// The reconciled table answers the planner's predicates over
	// lower(_raw), and the fixture's searches find what they did.
	if _, err := devdata.Load(ctx, client, db, false); err != nil {
		t.Fatal(err)
	}
	client.Database = db
	for query, want := range map[string]int{"index=os Accepted | stats count": 0, `index=os "Failed password" | stats count`: 0, "index=web curl* | stats count": 0} {
		res, err := search.Run(ctx, client, query, search.Options{Database: db, Earliest: "-60d", Latest: "now", Now: plan.FixedNow, Indexes: chsql.EveryIndex})
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		if len(res.Rows) != 1 {
			t.Fatalf("%s: %d rows", query, len(res.Rows))
		}
		if n, _ := res.Rows[0]["count"].(int64); n <= int64(want) {
			t.Errorf("%s: count %d, want some", query, n)
		}
	}
}
