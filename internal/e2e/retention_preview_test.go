// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/schema"
)

const previewDB = "logline_retention_preview_test"

// TestRetentionPreview: the preview counts, for each rule, index and the
// default, the events it decides, those past it now and those reaching it
// within a day, as the rules are read: in order, the first match deciding.
func TestRetentionPreview(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+previewDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+previewDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(previewDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	var rows []map[string]any
	add := func(index, sourcetype, host string, age time.Duration) {
		ts := now.Add(-age)
		rows = append(rows, map[string]any{"_time": ts.Format("2006-01-02 15:04:05.000"), "_indextime": now.Format("2006-01-02 15:04:05.000"),
			"index": index, "host": host, "source": "s", "sourcetype": sourcetype, "_raw": "x", "fields": map[string]any{}})
	}
	day := 24 * time.Hour
	add("web", "nginx:access", "keep-1", 400*day)        // rule 1: forever
	add("web", "nginx:access", "web-1", 10*day)          // rule 2: past its 7 days
	add("web", "nginx:access", "web-1", 5*day)           // rule 2: inside
	add("web", "nginx:access", "web-1", 6*day+time.Hour) // rule 2: within a day of it
	add("web", "nginx:error", "web-1", 40*day)           // the index: past 30 days
	add("os", "linux_secure", "build-01", 5*day)         // rule 4: past 3 days
	add("os", "linux_secure", "db-01", 100*day)          // the default: past 90
	add("keep", "x", "h", 500*day)                       // an index kept forever
	if err := client.Insert(ctx, "`"+previewDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	p := retention.Policy{DefaultDays: 90, Indexes: map[string]int{"web": 30, "keep": 0}, Rules: []retention.Rule{
		{Index: "web", Sourcetype: "nginx:access", Host: "keep-1", Days: 0},
		{Index: "web", Sourcetype: "nginx:access", Days: 7},
		{Index: "web", Host: "long-1", Days: 60},
		{Index: "os", Host: "build-01", Days: 3},
	}}
	pv, err := retention.RunPreview(ctx, client, previewDB, "events", p)
	if err != nil {
		t.Fatal(err)
	}
	type counts struct{ events, due, next int64 }
	got := map[string]counts{}
	for _, e := range pv.Entries {
		got[e.Kind+" "+e.Describe] = counts{e.Events, e.Due, e.NextDay}
	}
	want := map[string]counts{
		"rule web sourcetype nginx:access host keep-1": {1, 0, 0},
		"rule web sourcetype nginx:access":             {3, 1, 1},
		"rule web host long-1":                         {0, 0, 0},
		"rule os host build-01":                        {1, 1, 0},
		"index keep":                                   {1, 0, 0},
		"index web":                                    {1, 1, 0},
		"default every other index":                    {1, 1, 0},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %+v, want %+v", k, got[k], w)
		}
	}
	if pv.Events != 8 || pv.Due != 4 || pv.NextDay != 1 {
		t.Errorf("totals: %d events, %d due, %d within a day", pv.Events, pv.Due, pv.NextDay)
	}
	var b bytes.Buffer
	pv.Print(&b)
	if !strings.Contains(b.String(), "rule 2: web sourcetype nginx:access") || !strings.Contains(b.String(), "4 events are past their retention") {
		t.Errorf("printed:\n%s", b.String())
	}
	// A policy that keeps everything: one entry, nothing due.
	pv, err = retention.RunPreview(ctx, client, previewDB, "events", retention.Policy{})
	if err != nil || len(pv.Entries) != 1 || pv.Events != 8 || pv.Due != 0 {
		t.Errorf("keep everything: %v %+v", err, pv)
	}
}
