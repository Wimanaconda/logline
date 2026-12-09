// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/schema"
)

const retDB = "logline_retention_test"

// TestRetentionRules: a policy with rules is a TTL ClickHouse takes, and
// after a merge the events left are the ones the first matching rule, or
// the index, or the default, keeps (D133-1).
func TestRetentionRules(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+retDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+retDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(retDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	p := retention.Policy{DefaultDays: 90, Indexes: map[string]int{"web": 30, "keep": 0}, Rules: []retention.Rule{
		{Index: "web", Sourcetype: "nginx:access", Host: "keep-1", Days: 0},
		{Index: "web", Sourcetype: "nginx:access", Days: 7},
		{Index: "web", Host: "long-1", Days: 60},
		{Index: "os", Host: "build-01", Days: 3},
	}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MODIFY TTL %s", retDB, p.Clause(""))); err != nil {
		t.Fatalf("the TTL: %v\n%s", err, p.Clause(""))
	}
	now := time.Now().UTC()
	var rows []map[string]any
	add := func(name, index, sourcetype, host string, ageDays int) {
		ts := now.Add(-time.Duration(ageDays)*24*time.Hour - time.Hour)
		rows = append(rows, map[string]any{"_time": ts.Format("2006-01-02 15:04:05.000"), "_indextime": now.Format("2006-01-02 15:04:05.000"),
			"index": index, "host": host, "source": name, "sourcetype": sourcetype, "_raw": name, "fields": map[string]any{}})
	}
	// name: what the rules say about an event of that age.
	add("web-access-10d-gone", "web", "nginx:access", "web-1", 10)        // the 7-day rule
	add("web-access-5d-kept", "web", "nginx:access", "web-1", 5)          // inside it
	add("web-keep1-400d-kept", "web", "nginx:access", "keep-1", 400)      // the first rule: forever
	add("web-error-20d-kept", "web", "nginx:error", "web-1", 20)          // the index: 30 days
	add("web-error-40d-gone", "web", "nginx:error", "web-1", 40)          // past it
	add("web-long1-45d-kept", "web", "nginx:error", "long-1", 45)         // a rule longer than the index
	add("web-long1-access-10d-gone", "web", "nginx:access", "long-1", 10) // the earlier 7-day rule decides
	add("os-build-5d-gone", "os", "linux_secure", "build-01", 5)          // a rule in a default index
	add("os-other-60d-kept", "os", "linux_secure", "db-01", 60)           // the default: 90
	add("os-other-100d-gone", "os", "linux_secure", "db-01", 100)         // past it
	add("keep-500d-kept", "keep", "x", "h", 500)                          // an index kept forever
	if err := client.Insert(ctx, "`"+retDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	if err := client.Exec(ctx, "OPTIMIZE TABLE `"+retDB+"`.`events` FINAL"); err != nil {
		t.Fatal(err)
	}
	res, err := client.Query(ctx, "SELECT source FROM `"+retDB+"`.`events` ORDER BY source")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Rows {
		got = append(got, fmt.Sprint(r[0]))
	}
	want := []string{"keep-500d-kept", "os-other-60d-kept", "web-error-20d-kept", "web-keep1-400d-kept", "web-long1-45d-kept", "web-access-5d-kept"}
	wantSet := map[string]bool{}
	for _, w := range want {
		wantSet[w] = true
	}
	if len(got) != len(want) {
		t.Fatalf("left after the merge: %v, want %v", got, want)
	}
	for _, g := range got {
		if !wantSet[g] {
			t.Errorf("kept %s", g)
		}
	}
}
