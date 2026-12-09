// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// A build's settings are whole numbers as written or quoted strings: an
// owner whose name reads as a float is a string, and a name that is not a
// plain setting name never reaches the statement.
func TestInsertSettingsQuoted(t *testing.T) {
	r := &Rule{ID: "r1", Mode: spl.BaselineBand, By: []string{"host"}}
	sql := insertSQL("logline", r, 3, "SELECT 1", map[string]string{
		"max_execution_time": "120",
		"log_comment":        "nan",
		"insert_quorum":      "-1",
		"x = 1, y":           "2",
	})
	for _, want := range []string{"max_execution_time = 120", "log_comment = 'nan'", "insert_quorum = -1"} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL lacks %q:\n%s", want, sql)
		}
	}
	if strings.Contains(sql, "y = 2") || strings.Contains(sql, "x = 1") {
		t.Errorf("a setting that is not a plain name reached the SQL:\n%s", sql)
	}
	for _, v := range []string{"1e5", "0x1p3", "inf", "1_000"} {
		if got := insertSQL("logline", r, 3, "SELECT 1", map[string]string{"log_comment": v}); !strings.Contains(got, "log_comment = '"+v+"'") {
			t.Errorf("%q is not quoted:\n%s", v, got)
		}
	}
}

// The replicated path is one quoted literal whatever the database is
// called.
func TestReplicatedPathQuoted(t *testing.T) {
	got := engineFor("db'x", ModelTable, true)
	want := `ReplicatedMergeTree('/clickhouse/tables/1/db\'x/baseline_models', '{replica}')`
	if !strings.HasPrefix(got, "ReplicatedMergeTree('/clickhouse/tables/1/db\\'x/") || !strings.HasSuffix(got, "', '{replica}')") {
		t.Errorf("engineFor = %s, want the shape of %s", got, want)
	}
	if got := engineFor("logline", ModelTable, true); got != "ReplicatedMergeTree('/clickhouse/tables/1/logline/"+ModelTable+"', '{replica}')" {
		t.Errorf("an ordinary database's path changed: %s", got)
	}
}
