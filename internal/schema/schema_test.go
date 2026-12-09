// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"strings"
	"testing"
)

func TestStatementsCarryTheIndexesAndCodecs(t *testing.T) {
	stmts := Statements("logline")
	if len(stmts) != 2 || !strings.HasPrefix(stmts[0], "CREATE DATABASE IF NOT EXISTS `logline`") {
		t.Fatalf("statements: %q", stmts)
	}
	create := stmts[1]
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS `logline`.`events`",
		"`_time` DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),",
		"`_indextime` DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),",
		"`_raw` String CODEC(ZSTD(3)),",
		"    INDEX raw_tokens lower(_raw) TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,\n",
		"    INDEX raw_ngrams lower(_raw) TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 4\n",
		"ORDER BY (`index`, `sourcetype`, `_time`)",
	} {
		if !strings.Contains(create, want) {
			t.Errorf("the CREATE misses %q:\n%s", want, create)
		}
	}
	// The indexes are over the expression the planner's term predicates
	// use, or they would serve nothing.
	for _, ix := range Indexes {
		if ix.Expr != "lower(_raw)" {
			t.Errorf("index %s is over %s", ix.Name, ix.Expr)
		}
	}
}

// TestDistributedStatement: the Distributed table has the events
// table's columns and nothing else, routes by the host's hash, and the
// cluster forms run ON CLUSTER with a replicated events table.
func TestDistributedStatement(t *testing.T) {
	d := DistributedStatement("logline", "logline")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS `logline`.`events_all` (",
		"    `_time` DateTime64(3, 'UTC'),\n",
		"    `fields` JSON\n",
		") ENGINE = Distributed(`logline`, `logline`, `events`, cityHash64(`host`))",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("the Distributed CREATE misses %q:\n%s", want, d)
		}
	}
	for _, bad := range []string{"CODEC", "INDEX", "ORDER BY", "PARTITION BY"} {
		if strings.Contains(d, bad) {
			t.Errorf("the Distributed CREATE carries %s:\n%s", bad, d)
		}
	}
	cs := ClusterStatements("logline_test", "logline")
	if len(cs) != 3 || cs[0] != "CREATE DATABASE IF NOT EXISTS `logline_test` ON CLUSTER `logline`" {
		t.Fatalf("cluster statements: %q", cs)
	}
	if !strings.HasPrefix(cs[1], "CREATE TABLE IF NOT EXISTS `logline_test`.`events` ON CLUSTER `logline` (") || !strings.Contains(cs[1], "ENGINE = ReplicatedMergeTree") {
		t.Errorf("the cluster events table:\n%s", cs[1])
	}
	if !strings.HasPrefix(cs[2], "CREATE TABLE IF NOT EXISTS `logline_test`.`events_all` ON CLUSTER `logline` (") {
		t.Errorf("the cluster Distributed table:\n%s", cs[2])
	}
	// The one-host statement is byte for byte what it was.
	if got := TableStatement("logline", "events", false); !strings.Contains(got, "`_raw` String CODEC(ZSTD(3)),\n    `fields` JSON,\n    INDEX raw_tokens") {
		t.Errorf("the plain table:\n%s", got)
	}
}

func TestSameIgnoresSpacesAndBackticks(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"lower(_raw)", "lower(`_raw`)", true},
		{"tokenbf_v1(32768, 3, 0)", "tokenbf_v1(32768,3,0)", true},
		{"CODEC(Delta(8), ZSTD(1))", "CODEC(Delta(8),ZSTD(1))", true},
		{"tokenbf_v1(32768, 3, 0)", "tokenbf_v1(65536, 3, 0)", false},
		{"_raw", "lower(_raw)", false},
	} {
		if got := same(c.a, c.b); got != c.want {
			t.Errorf("same(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestInsertSettings(t *testing.T) {
	if s := InsertSettings("events"); s != nil {
		t.Errorf("events: %v", s)
	}
	if s := InsertSettings(DistributedTable); s["async_insert"] != "0" || len(s) != 1 {
		t.Errorf("%s: %v", DistributedTable, s)
	}
}

// TestDescribeNamesEachMutationKind: doctor's `events schema` line words
// the pending mutations from system.mutations' command text (#268), so a
// TTL re-apply or a delete is not called a skip-index build. The commands
// come wrapped in parentheses, one ALTER's several joined with ", ".
func TestDescribeNamesEachMutationKind(t *testing.T) {
	for _, tc := range []struct {
		commands []string
		want     string
	}{
		{nil, ""},
		{[]string{"(MATERIALIZE INDEX raw_tokens)"}, "the skip index raw_tokens being built over the existing events"},
		{[]string{"(MATERIALIZE INDEX raw_tokens)", "(MATERIALIZE INDEX raw_ngrams)"}, "2 skip indexes (raw_tokens, raw_ngrams) being built over the existing events"},
		{[]string{"(MATERIALIZE INDEX raw_tokens), (MATERIALIZE INDEX raw_ngrams)"}, "2 skip indexes (raw_tokens, raw_ngrams) being built over the existing events"},
		{[]string{"(MATERIALIZE TTL)"}, "the retention TTL being re-applied"},
		{[]string{"(MATERIALIZE TTL)", "(MATERIALIZE TTL)"}, "the retention TTL being re-applied"},
		{[]string{"(MODIFY COLUMN `n` UInt64)"}, "the column n being changed"},
		{[]string{"(MODIFY COLUMN `n` UInt64)", "(MODIFY COLUMN `s` String)"}, "2 columns (n, s) being changed"},
		{[]string{"(DROP COLUMN s)"}, "the column s being dropped"},
		{[]string{"(CLEAR COLUMN m IN PARTITION tuple())"}, "the column m being dropped"},
		{[]string{"(DROP INDEX raw_tokens)"}, "the skip index raw_tokens being dropped"},
		{[]string{"(MATERIALIZE COLUMN m)"}, "the column m being filled in"},
		{[]string{"(MATERIALIZE PROJECTION p)"}, "the projection p being built"},
		{[]string{"(RENAME COLUMN m TO mm)"}, "the column m being renamed"},
		{[]string{"(DELETE WHERE n = 5)"}, "events being deleted"},
		{[]string{"(UPDATE _row_exists = 0 WHERE n = 7)"}, "events being deleted"},
		{[]string{"(APPLY DELETED MASK)"}, "events being deleted"},
		{[]string{"(UPDATE s = \\'y\\' WHERE n = 6)"}, "events being updated"},
		{[]string{"(DELETE WHERE n = 5)", "(UPDATE _row_exists = 0 WHERE n = 7)"}, "events being deleted"},
		// The release-run case: a TTL re-apply beside an index build is
		// not two index builds.
		{[]string{"(MATERIALIZE TTL)", "(MATERIALIZE INDEX raw_tokens)"}, "the retention TTL being re-applied and the skip index raw_tokens being built over the existing events"},
		{[]string{"(MATERIALIZE INDEX raw_tokens)", "(MATERIALIZE TTL)", "(DELETE WHERE n = 5)"}, "the skip index raw_tokens being built over the existing events, the retention TTL being re-applied and events being deleted"},
		// A command Describe does not know is quoted as it is; a bare
		// command without parentheses is read too.
		{[]string{"(FROB THE WIDGETS)"}, `"FROB THE WIDGETS"`},
		{[]string{"MATERIALIZE INDEX raw_tokens"}, "the skip index raw_tokens being built over the existing events"},
		{[]string{"MODIFY COLUMN"}, "a column being changed"},
	} {
		if got := Describe(tc.commands); got != tc.want {
			t.Errorf("Describe(%q):\n got %q\nwant %q", tc.commands, got, tc.want)
		}
	}
}
