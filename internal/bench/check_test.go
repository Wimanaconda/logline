// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func goodReport(at time.Time) Report {
	var r Report
	r.At = at
	r.Ingest.PerSecond = 2810
	r.Ingest.LagP95Ms = 950
	r.ClickHouse.MaxPartsInPart = 4
	r.ClickHouse.RejectedInserts = 7 // history from before the run
	r.Vector = &VectorFigures{Discarded: 3, BufferEvents: map[string]float64{"clickhouse": 900}}
	r.Searches = []Timing{{Query: "index=web | stats count by status", Ms: 40, Rows: 5}, {Query: "index=* | head 100", Ms: 90, Rows: 100, LimitedBy: "max_events"}}
	return r
}

func TestCheckPasses(t *testing.T) {
	t0 := time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)
	reports := []Report{goodReport(t0), goodReport(t0.Add(5 * time.Minute)), goodReport(t0.Add(10 * time.Minute))}
	reports[0].Ingest.PerSecond = 400  // the window before the load
	reports[2].Ingest.PerSecond = 1200 // the window after it
	if fails := Check(reports, CheckOptions{Rate: 2800}); len(fails) != 0 {
		t.Fatalf("a good run failed: %v", fails)
	}
	if fails := Check(reports[1:2], CheckOptions{Rate: 2800}); len(fails) != 2 {
		// A lone report is read as it is: 7 rejected inserts and 3 discards.
		t.Fatalf("a lone report with history: %v", fails)
	}
	s := Summary(reports)
	if !strings.Contains(s, "events/s") || strings.Count(s, "\n") != 4 || !strings.Contains(s, "950ms") {
		t.Errorf("summary:\n%s", s)
	}
}

func TestCheckFails(t *testing.T) {
	t0 := time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)
	reports := []Report{goodReport(t0), goodReport(t0.Add(5 * time.Minute)), goodReport(t0.Add(10 * time.Minute))}
	mid := &reports[1]
	mid.Ingest.PerSecond = 2000
	mid.Ingest.LagP95Ms = 12000
	mid.ClickHouse.MaxPartsInPart = 250
	mid.ClickHouse.Errors = map[string]string{"system.parts": "not enough privileges"}
	mid.Vector.BufferEvents["clickhouse"] = 500000
	mid.Searches = append(mid.Searches, Timing{Query: "index=app | stats avg(x)", Ms: 9000}, Timing{Query: "index=os | head", Error: "timeout"})
	reports[2].ClickHouse.RejectedInserts = 9
	reports[2].Vector.Discarded = 10
	reports[2].Vector.Errors = 2
	fails := Check(reports, CheckOptions{Rate: 2800})
	want := []string{
		"indexed 2000 events a second, under 90% of the 2800",
		"lag p95 12s, over 5s",
		"250 active parts in one partition, over 100",
		"system.parts could not be read",
		"500000 events waiting in Vector's clickhouse buffer, over 168000",
		"search took 9000 ms, over 5000",
		"search failed: index=os | head: timeout",
		"ClickHouse rejected 2 inserts",
		"Vector discarded 7 events",
		"Vector counted 2 errors",
	}
	all := strings.Join(fails, "\n")
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in:\n%s", w, all)
		}
	}
	if len(fails) != len(want) {
		t.Errorf("%d failures, want %d:\n%s", len(fails), len(want), all)
	}
	// The thresholds can be loosened.
	loose := Check(reports, CheckOptions{Rate: 2800, MinRateShare: 0.5, LagP95: time.Minute, MaxParts: 1000, MaxBuffer: 1e6, SearchMs: 10000})
	if len(loose) != 5 {
		t.Errorf("loose thresholds: %v", loose)
	}
}

func TestReadReports(t *testing.T) {
	r := goodReport(time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC))
	line, _ := json.Marshal(r)
	reports, err := ReadReports(strings.NewReader(string(line) + "\n\n" + string(line) + "\n"))
	if err != nil || len(reports) != 2 || reports[1].Ingest.PerSecond != 2810 {
		t.Fatalf("lines: %d %v", len(reports), err)
	}
	indented, _ := json.MarshalIndent(r, "", "  ")
	reports, err = ReadReports(strings.NewReader(string(indented)))
	if err != nil || len(reports) != 1 || reports[0].Vector == nil {
		t.Fatalf("one indented report: %d %v", len(reports), err)
	}
	if _, err := ReadReports(strings.NewReader("not json")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := ReadReports(strings.NewReader("")); err == nil {
		t.Error("empty input accepted")
	}
}
