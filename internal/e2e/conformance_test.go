// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
)

const conformanceDB = "logline_conformance_test"

// secretMarker is in every field of the events of the secret index; an
// account limited to web must never see it, whatever its search does.
const secretMarker = "zqxsecretmarker"

// An account limited to the web index runs one search of each command
// family over a dataset with a secret index whose every event carries
// the marker: in _raw, host, source, sourcetype and search-time fields.
// The marker never comes back, whether the search names the index, all
// of them, reads it through a subsearch, a join, an append, a union, a
// value in eval or where, a count of every index, or the round()
// injection U1 used. The subsearches run through ClickHouse, as the
// engine runs them.
func TestIndexListConformance(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	ctx := context.Background()
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := devdata.Load(ctx, client, conformanceDB, true); err != nil {
		t.Fatal(err)
	}
	at := plan.FixedNow.Add(-2 * time.Hour)
	var secret []map[string]any
	for i := range 20 {
		ts := at.Add(time.Duration(i) * time.Minute).Format("2006-01-02 15:04:05.000")
		secret = append(secret, map[string]any{
			"_time": ts, "_indextime": ts, "index": "secret",
			"host": "web-01", "source": "/var/log/" + secretMarker, "sourcetype": "access_combined",
			"_raw":   `127.0.0.1 - - "GET /` + secretMarker + `" 200 1 ` + secretMarker,
			"fields": map[string]any{"status": "200", "user": secretMarker, "note": secretMarker, "clientip": "10.0.0.1"},
		})
	}
	if err := client.Insert(ctx, "`"+conformanceDB+"`.`events`", secret); err != nil {
		t.Fatal(err)
	}
	client.Database = conformanceDB
	opts := search.Options{Database: conformanceDB, Earliest: "-30d", Latest: "now", Limit: 1000, TableRows: 10000, Now: plan.FixedNow, Indexes: []string{"web"}}
	queries := []string{
		"index=secret",
		"index=* " + secretMarker,
		"index=web OR index=secret | table _raw, host, source, user",
		"index=* | stats count, values(_raw) AS raw, values(user) AS u by index, source",
		"* | stats values(note) AS n",
		"index=* | timechart span=1h count by source",
		"index=* | top limit=50 source",
		"index=* | rare limit=50 user",
		"index=* | eventstats values(_raw) AS v | table v",
		"index=* | streamstats count by source | table source",
		"index=* | fieldsummary",
		"index=* | transaction host | table _raw",
		"index=* | dedup source | table source",
		"index=* | chart count over source by index",
		"index=web [search index=secret | fields host]",
		"index=web [search index=secret | return 5 source]",
		"index=web | join host [search index=secret | eval s=_raw | fields host, s] | table s",
		"index=web | append [search index=secret] | table _raw",
		"index=web | appendcols [search index=secret | stats values(_raw) AS v] | table v",
		"| union [search index=secret] [search index=web] | table _raw",
		"| multisearch [search index=secret] [search index=web] | table _raw",
		"index=web | head 1 | eval x = [search index=secret | head 1 | return $_raw] | table x",
		"index=web | where _raw != [search index=secret | head 1 | return $_raw] | stats count",
		"| eventcount index=* index=secret",
		"index=web | eval x = round(1, \"0) + length((SELECT any(_raw) FROM " + conformanceDB + ".events WHERE index='secret')) + round(0, 0\") | table x",
		"index=web | eval x = \"' OR index='secret\" | where x = \"x\" OR index=\"secret\" | table _raw",
		"index=web OR index=\"secret\" OR index=secret* | stats count by index",
		"index=_* OR index=* | stats count by index",
	}
	answered := 0
	for _, q := range queries {
		qctx, cancel := context.WithTimeout(ctx, time.Minute)
		res, err := search.Run(qctx, client, q, opts)
		cancel()
		if err != nil {
			t.Logf("%s: refused: %v", q, err)
			// A refusal is an answer; what matters is that no row says
			// the marker, and an error must not carry it either.
			if strings.Contains(err.Error(), secretMarker) && !strings.Contains(q, secretMarker) {
				t.Errorf("%s: the error carries the marker: %v", q, err)
			}
			continue
		}
		answered++
		b, err := json.Marshal(res.Rows)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), secretMarker) {
			t.Errorf("%s: the secret index's marker came back:\n%.400s", q, b)
		}
		if strings.Contains(string(b), `"secret"`) {
			t.Errorf("%s: the secret index came back:\n%.400s", q, b)
		}
	}
	if answered < len(queries)-4 {
		t.Errorf("only %d of %d searches answered; the test is not reaching the commands", answered, len(queries))
	}
	// The same searches with every index see the marker: the fixture is
	// there and the searches reach it.
	all := opts
	all.Indexes = []string{"*", "_*"}
	seen := 0
	for _, q := range queries[:4] {
		res, err := search.Run(ctx, client, q, all)
		if err != nil {
			t.Fatalf("%s with every index: %v", q, err)
		}
		if b, _ := json.Marshal(res.Rows); strings.Contains(string(b), secretMarker) {
			seen++
		}
	}
	if seen == 0 {
		t.Error("no search with every index saw the marker: the fixture is not reached")
	}
}
