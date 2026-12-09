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

	"github.com/Wimanaconda/logline/internal/bench"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/devdata"
)

func TestBenchSearchFindsEveryPlantedNeedle(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := "logline_test_bench"
	defer client.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", db)) //nolint:errcheck // best effort: test cleanup
	if _, err := devdata.Load(ctx, client, db, true); err != nil {
		t.Fatal(err)
	}
	client.Database = db
	r, err := bench.Search(ctx, bench.SearchOptions{Client: client, Database: db, Needles: 2, Repeat: 1, Common: "password", Clean: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Planted != 2 || r.Rows == 0 || len(r.Indexes) != 2 {
		t.Errorf("planted %d, rows %d, indexes %v", r.Planted, r.Rows, r.Indexes)
	}
	if len(r.Results) != 4 {
		t.Fatalf("%d results", len(r.Results))
	}
	for _, n := range r.Results[:3] {
		for _, run := range []bench.SearchRun{n.Off, n.On} {
			if run.Error != "" || run.Rows != 2 {
				t.Errorf("%s: %+v", n.Query, run)
			}
			if run.ReadRows == 0 {
				t.Errorf("%s: nothing read according to system.query_log: %+v", n.Query, run)
			}
		}
	}
	if common := r.Results[3]; common.Off.Error != "" || common.Off.Rows == 0 {
		t.Errorf("the common word found nothing: %+v", common.Off)
	}
	if !r.Cleaned {
		t.Error("the needles were not deleted")
	}
	if text := bench.FormatSearch(r); !strings.Contains(text, "| Search | Compiled to |") || !strings.Contains(text, "hasToken(lower(_raw), ...)") {
		t.Errorf("format:\n%s", text)
	}
}
