// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/spl"
)

// The default bucket cap is ClickHouse's max_result_rows for the
// default limits.
func TestDefaultMaxBuckets(t *testing.T) {
	if got := limits.Defaults().ClickHouseResultRows(); got != spl.DefaultMaxBuckets {
		t.Errorf("limits.Defaults().ClickHouseResultRows() = %d, spl.DefaultMaxBuckets = %d", got, spl.DefaultMaxBuckets)
	}
	big := Options{ResultLimit: 200_001, EventLimit: 20_001}
	if got := big.maxBuckets(); got != 400_003 {
		t.Errorf("maxBuckets with larger caps = %d", got)
	}
	if got := (Options{EventLimit: 1000}).maxBuckets(); got != spl.DefaultMaxBuckets {
		t.Errorf("maxBuckets with small caps = %d", got)
	}
}

// A timechart that would fill in more buckets than the cap is refused
// when it is planned, with or without a split, and one under it plans.
func TestTimechartBucketCap(t *testing.T) {
	refused := []string{
		"index=web earliest=0 | timechart span=1s count",
		"index=web earliest=0 | timechart span=1s count by host",
		"index=web earliest=-30d | timechart span=10s count",
		"index=web earliest=0 | timechart span=1m count by host",
	}
	for _, q := range refused {
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Build(pl, CorpusOptions())
		if err == nil || !strings.Contains(err.Error(), "use a larger span or a shorter range") || !strings.Contains(err.Error(), "timechart would draw") {
			t.Errorf("%s: error %v", q, err)
		}
	}
	for _, q := range []string{
		"index=web earliest=0 | timechart span=1d count by host",
		"index=web earliest=-30d | timechart span=1m count",
		"index=web earliest=0 | timechart span=1s cont=false count by host",
		"index=web earliest=0 | timechart span=1mon count",
	} {
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Build(pl, CorpusOptions()); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// The pivot counts its series: buckets under the cap times many series
// over it is refused before the table is built.
func TestPivotBucketCap(t *testing.T) {
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	p := &exec.Pivot{RowField: "_time", SeriesField: "host", Values: []string{"count"}, Zero: []string{"count"},
		Start: start, End: start.Add(1000 * time.Second), Step: time.Second, FillN: 1, FillUnit: "SECOND", MaxBuckets: 5000}
	var rows []exec.Row
	for i := range 10 {
		rows = append(rows, exec.Row{"_time": start, "host": string(rune('a' + i)), "count": int64(1)})
	}
	if _, err := p.Apply(&exec.Table{Columns: []string{"_time", "host", "count"}, Rows: rows[:4]}); err != nil {
		t.Errorf("4 series of 1000 buckets: %v", err)
	}
	_, err := p.Apply(&exec.Table{Columns: []string{"_time", "host", "count"}, Rows: rows})
	if err == nil || !strings.Contains(err.Error(), "timechart would draw 10000 buckets") {
		t.Errorf("10 series of 1000 buckets: error %v", err)
	}
	// The range alone is checked before any bucket is built.
	p.End = start.Add(2 * time.Hour)
	if _, err := p.Apply(&exec.Table{Columns: []string{"_time", "host", "count"}}); err == nil {
		t.Errorf("7200 buckets under a cap of 5000: no error")
	}
}

// An in-process timechart (after a command the query cannot hold) is
// bounded the same way.
func TestInProcessTimechartBucketCap(t *testing.T) {
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	env := &exec.Env{Earliest: start.AddDate(-5, 0, 0), Latest: start, MaxBuckets: 1000}
	tc := &exec.Timechart{Cmd: &spl.TimechartCmd{Span: "1h", Cont: true, Aggs: []spl.Agg{{Func: "count"}}}, Env: env}
	_, err := tc.Apply(&exec.Table{Columns: []string{"_time"}, Rows: []exec.Row{{"_time": start.Add(-time.Hour)}}})
	if err == nil || !strings.Contains(err.Error(), "timechart would draw") {
		t.Errorf("error %v", err)
	}
}
