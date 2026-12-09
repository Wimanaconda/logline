// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package install

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
)

// A table restored from a backup taken before 1.2.0 has 1.1.0's token
// index over _raw and no codecs. After the restore's schema step it has
// this version's indexes and codecs and keeps its events, and a second
// run has nothing to do. On a real ClickHouse (LOGLINE_CH_DSN).
func TestReconcileRestoredTable(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	const db = "logline_restore_schema_test"
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, stmt := range []string{
		"DROP DATABASE IF EXISTS `" + db + "` SYNC",
		"CREATE DATABASE `" + db + "`",
		// The events table as 1.1.0 created it (internal/schema at v1.1.0).
		"CREATE TABLE `" + db + "`.`events` (\n" +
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
			"ORDER BY (`index`, `sourcetype`, `_time`)",
		"INSERT INTO `" + db + "`.`events` (`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`) VALUES (now64(3), now64(3), 'main', 'h', 's', 'st', 'Error_Code 42 from an older release')",
	} {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	t.Cleanup(func() { client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+db+"` SYNC") }) // best effort: a leftover test database is dropped by the next run

	if plan, err := schema.Plan(ctx, client, db); err != nil || len(plan) == 0 {
		t.Fatalf("the 1.1.0 table should be behind this version: %v %v", plan, err)
	}
	var out bytes.Buffer
	reconcileRestored(ctx, &Log{Out: &out}, client, db)
	if !strings.Contains(out.String(), "ADD INDEX") || !strings.Contains(out.String(), "in the background") {
		t.Errorf("log:\n%s", out.String())
	}
	if plan, err := schema.Plan(ctx, client, db); err != nil || len(plan) != 0 {
		t.Errorf("still behind after the schema step: %v %v", plan, err)
	}
	res, err := client.Query(ctx, "SELECT name FROM system.data_skipping_indices WHERE database = '"+db+"' AND table = 'events' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range res.Rows {
		names = append(names, r[0].(string))
	}
	if strings.Join(names, ",") != "raw_ngrams,raw_tokens" {
		t.Errorf("indexes: %v", names)
	}
	if res, err := client.Query(ctx, "SELECT count() FROM `"+db+"`.`events` WHERE hasToken(lower(`_raw`), 'release')"); err != nil || res.Rows[0][0] != int64(1) {
		t.Errorf("the restored event is not found the 1.2.0 way: %v %v", res, err)
	}
	// Run again: nothing to do, and it says so.
	out.Reset()
	reconcileRestored(ctx, &Log{Out: &out}, client, db)
	if !strings.Contains(out.String(), "has this version's skip indexes and codecs") {
		t.Errorf("second run:\n%s", out.String())
	}
}
