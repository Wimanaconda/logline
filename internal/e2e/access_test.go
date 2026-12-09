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

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
)

const accessDB = "logline_access_test"

// The index condition the planner writes (chsql.IndexAccess) must select
// exactly the indexes auth.IndexAllowed says the patterns reach, on a real
// ClickHouse: the data sources page filters with the one and searches
// with the other. The fixture gets a few extra indexes with underscores,
// which are wildcards in LIKE, and the platform's own two.
func TestIndexAccess(t *testing.T) {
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
	counts := map[string]int{}
	for _, e := range devdata.Events() {
		counts[e.Index]++
	}
	at := plan.FixedNow.Add(-time.Hour).Format("2006-01-02 15:04:05.000")
	var extra []map[string]any
	for _, idx := range []string{"_audit", "_internal", "_internal", "web_x", "webzx", "app-prod"} {
		extra = append(extra, map[string]any{"_time": at, "_indextime": at, "index": idx, "host": "h", "source": "s", "sourcetype": "t", "_raw": "x", "fields": map[string]any{}})
		counts[idx]++
	}
	if err := client.Insert(ctx, "`"+accessDB+"`.`events`", extra); err != nil {
		t.Fatal(err)
	}
	client.Database = accessDB
	cases := [][]string{
		{"*"}, {"_*"}, {"*", "_*"}, {}, {"web"}, {"web", "os"}, {"web*"}, {"web_*"}, {"*-prod"}, {"*p"},
		{"_aud*"}, {"*", "_audit"}, {"_internal"}, {"a*p"}, {"nope"},
	}
	for _, patterns := range cases {
		want := 0
		for idx, n := range counts {
			if auth.IndexAllowed(patterns, idx) {
				want += n
			}
		}
		// index=* OR index=_* asks for everything, so only the access
		// condition limits what comes back.
		for _, q := range []string{"index=* OR index=_*", "index=_audit OR index=web OR index=app-prod"} {
			got := accessCount(t, client, q, patterns)
			w := want
			if !strings.Contains(q, "index=*") {
				w = 0
				for _, idx := range []string{"_audit", "web", "app-prod"} {
					if auth.IndexAllowed(patterns, idx) {
						w += counts[idx]
					}
				}
			}
			if got != w {
				t.Errorf("%q over %v: %d events, want %d", q, patterns, got, w)
			}
		}
	}
	// Only the explicit every-index list (the admin role, the terminal)
	// lifts the condition; no list at all reads nothing, as an empty one.
	if got := accessCount(t, client, "index=* OR index=_*", auth.EveryIndex()); got != total(counts) {
		t.Errorf("unrestricted: %d, want %d", got, total(counts))
	}
	if got := accessCount(t, client, "index=* OR index=_*", nil); got != 0 {
		t.Errorf("no index list: %d events, want none", got)
	}
}

func total(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func accessCount(t *testing.T, client *ch.Client, query string, patterns []string) int {
	t.Helper()
	pl, err := spl.Parse(query + " | stats count")
	if err != nil {
		t.Fatal(err)
	}
	opts := plan.CorpusOptions()
	opts.Database, opts.Indexes = accessDB, patterns
	p, err := plan.Build(pl, opts)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Query(context.Background(), p.SQL)
	if err != nil {
		t.Fatalf("%v: %v\n%s", patterns, err, p.SQL)
	}
	tab := search.ToTable(res, p.SQLEvents)
	if len(tab.Rows) != 1 {
		t.Fatalf("%v: %d rows", patterns, len(tab.Rows))
	}
	n, ok := tab.Rows[0]["count"].(int64)
	if !ok {
		t.Fatalf("%v: count is %s", patterns, fmt.Sprintf("%T", tab.Rows[0]["count"]))
	}
	return int(n)
}
