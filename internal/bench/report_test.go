// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// steadyStep is a step that held: five reports at the rate, flat lag,
// a few parts, the services busy but far from the cores.
func steadyStep(rate float64, at time.Time) Step {
	s := Step{Name: "1x", Rate: rate, Burst: 2, BurstEvery: "5m", BurstFor: "30s"}
	for i := 0; i < 5; i++ {
		r := goodReport(at.Add(time.Duration(i) * 5 * time.Minute))
		r.Cores = 16
		r.Ingest.Events = int64(rate * 300)
		r.Ingest.PerSecond = rate * 1.05
		r.Ingest.LagP50Ms, r.Ingest.LagMaxMs = 330, 1000
		r.ClickHouse.BytesOnDisk = 300<<20 + int64(i)*50<<20
		r.ClickHouse.Compression = 9
		r.ClickHouse.InsertsPerSecond, r.ClickHouse.RowsPerInsert = 1.1, rate
		r.Processes = []Process{{Name: "clickhouse", CPUPercent: 20 + float64(i), RSS: 1 << 30}, {Name: "vector", CPUPercent: 45, RSS: 190 << 20}, {Name: "logline", CPUPercent: 2, RSS: 30 << 20}, {Name: "logline", CPUPercent: 1, RSS: 20 << 20}}
		s.Reports = append(s.Reports, r)
	}
	return s
}

func TestSummarizeAndRowsForAStepThatHeld(t *testing.T) {
	at := time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC)
	s := steadyStep(2800, at)
	s.Backup = &BackupWindow{Start: at.Add(9 * time.Minute), End: at.Add(11 * time.Minute), Seconds: 120, OK: true}
	f := Summarize(s, CheckOptions{})
	if !f.Held {
		t.Fatal("the step held")
	}
	if len(f.Steady) != 3 {
		t.Fatalf("steady reports %d, want 3", len(f.Steady))
	}
	if f.Events != 5*2800*300 {
		t.Errorf("events %d", f.Events)
	}
	if f.Duration != 20*time.Minute {
		t.Errorf("duration %s", f.Duration)
	}
	// Four reports after the first, 200 MiB of growth.
	wantBytes := float64(200<<20) / float64(4*2800*300)
	if f.BytesPerEvent < wantBytes-0.01 || f.BytesPerEvent > wantBytes+0.01 {
		t.Errorf("bytes an event %.2f, want %.2f", f.BytesPerEvent, wantBytes)
	}
	if f.DiskPerDay <= 0 {
		t.Error("disk a day not computed")
	}
	// The two logline processes add up per report.
	if f.CPU["logline"].Max != 3 || f.RSS["logline"].Max != 50<<20 {
		t.Errorf("logline cpu %v rss %v", f.CPU["logline"], f.RSS["logline"])
	}
	if f.CPU["clickhouse"].Min != 20 || f.CPU["clickhouse"].Max != 24 {
		t.Errorf("clickhouse cpu %v", f.CPU["clickhouse"])
	}
	if f.BackupReports != 1 || f.BackupSearchMax != 90 {
		t.Errorf("backup reports %d, search max %.0f", f.BackupReports, f.BackupSearchMax)
	}
	if f.SearchCut != 5 {
		t.Errorf("searches cut by a cap %d, want 5", f.SearchCut)
	}
	if gave := Gave(f, CheckOptions{}); len(gave) != 0 {
		t.Errorf("gave: %v", gave)
	}
	rows := Rows([]Step{s}, "a 16-core host", "large", CheckOptions{})
	for _, want := range []string{
		"| a 16-core host | large | 2,800 a second asked with 30s bursts at 5,600 every 5m, 2,940 to 2,940 indexed (10.6 million an hour) |",
		"| 950 ms (p50 up to 330 ms, max 1.00 s) |",
		"| 20 to 24% of a core; 45% of a core (of 16 cores) |",
		"| 1.0 GiB to 1.0 GiB; 190.0 MiB |",
		"compressed 9.0x",
		"| 20m0s, 4,200,000 events, a backup of 2m0s halfway | 2026-11-10 |",
	} {
		if !strings.Contains(rows, want) {
			t.Errorf("rows miss %q:\n%s", want, rows)
		}
	}
	details := Details([]Step{s}, CheckOptions{})
	if !strings.Contains(details, "backup halfway took 2m0s; while it ran (1 report) searches up to 90 ms") {
		t.Errorf("details:\n%s", details)
	}
}

func TestGaveNamesWhatGave(t *testing.T) {
	at := time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC)
	s := steadyStep(28000, at)
	s.Name = "10x"
	for i := range s.Reports {
		r := &s.Reports[i]
		r.Ingest.PerSecond = 19000                    // under 90% of 28,000
		r.Ingest.LagP95Ms = 1000 * float64(int(1)<<i) // 1 s doubling to 16 s
		r.ClickHouse.MaxPartsInPart = 40 + int64(i)*40
		r.Vector.BufferEvents = map[string]float64{"clickhouse": 400000 * float64(i+1)} // a minute at the rate is 1,680,000
		r.Processes[0].CPUPercent = 1500                                                // of 16 cores
		r.Processes[0].RSS = int64(1+i) << 30
	}
	s.Reports[4].Searches = append(s.Reports[4].Searches, Timing{Query: "index=* | stats count by host", Ms: 7000})
	s.Restarts = map[string]int64{"logline-vector": 1, "logline": 0}
	f := Summarize(s, CheckOptions{})
	if f.Held {
		t.Fatal("the step did not hold")
	}
	gave := strings.Join(Gave(f, CheckOptions{}), "\n")
	for _, want := range []string{
		"indexed 19,000 to 19,000 a second of the 28,000 asked for",
		"lag p95 grew from 2.00 s to 8.00 s over the step (queueing)",
		"200 active parts in one partition, over 100",
		"Vector's buffer grew to 2,000,000 events",
		"clickhouse used 1500% of a core, near the host's 16 cores",
		"ClickHouse's memory grew from 2.0 GiB to 4.0 GiB",
		"a search took 7.00 s, over 5.00 s: index=* | stats count by host",
		"logline-vector restarted 1 time",
	} {
		if !strings.Contains(gave, want) {
			t.Errorf("gave misses %q:\n%s", want, gave)
		}
	}
	if strings.Contains(gave, "logline restarted") {
		t.Errorf("a unit with no restarts was named:\n%s", gave)
	}
	// A generator that fell short is what gave, and the pipeline is
	// judged against what was sent.
	s.SentPerSecond = 20000
	f = Summarize(s, CheckOptions{})
	gave = strings.Join(Gave(f, CheckOptions{}), "\n")
	if !strings.Contains(gave, "the generator sent 20,000 a second of the 28,000 asked for: the host running it, not the pipeline, fell short") {
		t.Errorf("a short generator was not named:\n%s", gave)
	}
	if strings.Contains(gave, "ingest did not keep up") {
		t.Errorf("19,000 indexed of 20,000 sent is the pipeline keeping up:\n%s", gave)
	}
	s.SentPerSecond = 0
	held := steadyStep(2800, at)
	v := Verdict([]Step{held, s}, CheckOptions{})
	if !strings.Contains(v, "1x (2,800 a second): held") || !strings.Contains(v, "10x (28,000 a second): gave") {
		t.Errorf("verdict:\n%s", v)
	}
	if !strings.Contains(v, "The host holds 2,800 a second (10.1 million an hour) and gave at 28,000 a second; the first thing to give: indexed 19,000") {
		t.Errorf("verdict:\n%s", v)
	}
	if v2 := Verdict([]Step{held}, CheckOptions{}); !strings.Contains(v2, "held every step up to 2,800 a second (10.1 million an hour); its ceiling is above that") {
		t.Errorf("verdict with every step held:\n%s", v2)
	}
	// A step below one that held gave for a reason other than the load:
	// the ceiling is the highest step that held, and the lower step is
	// named as something to look at.
	low := steadyStep(1000, at)
	low.Name = "0x"
	low.Reports[1].Searches = append(low.Reports[1].Searches, Timing{Query: "index=web | head 1", Error: "boom"})
	v3 := Verdict([]Step{low, held, s}, CheckOptions{})
	if !strings.Contains(v3, "The host holds 2,800 a second (10.1 million an hour) and gave at 28,000 a second") {
		t.Errorf("a lower step that gave moved the ceiling:\n%s", v3)
	}
	if !strings.Contains(v3, "Below the ceiling, 0x (1 search failed) gave for something other than the load") {
		t.Errorf("the lower step was not named:\n%s", v3)
	}
}

func TestReadStep(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("step.json", `{"name":"4x","rate":11200,"burst":2,"burst_every":"5m","burst_for":"30s"}`)
	at := time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 3; i++ {
		b, err := json.Marshal(goodReport(at.Add(time.Duration(i) * 5 * time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	write("run.jsonl", strings.Join(lines, "\n")+"\n")
	write("backup.json", `{"start":"2026-11-10T03:05:00Z","end":"2026-11-10T03:06:30Z","seconds":90,"ok":true}`)
	write("restarts.txt", "logline 0\nlogline-vector 0\nlogline-clickhouse 0\nnot a line\n")
	write("load.log", "sending 11200 events a second\n    10s  last 10s: sent 223832 (22381 a second)  total: sent 223832 (22381 a second)\n  1200s  last 0s: sent 224 (180658 a second)  total: sent 14784000 (12320 a second)\n")
	s, err := ReadStep(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "4x" || s.Rate != 11200 || s.Burst != 2 || len(s.Reports) != 3 {
		t.Errorf("step %+v with %d reports", s, len(s.Reports))
	}
	if s.SentPerSecond != 12320 {
		t.Errorf("sent a second %v, want the last total's 12320", s.SentPerSecond)
	}
	if s.Backup == nil || s.Backup.Seconds != 90 || !s.Backup.OK {
		t.Errorf("backup %+v", s.Backup)
	}
	if len(s.Restarts) != 3 || s.Restarts["logline-vector"] != 0 {
		t.Errorf("restarts %v", s.Restarts)
	}

	// A step that says when it started and how long it ran keeps only
	// the reports inside that window: the duration, one more
	// measurement interval (the reports' window, a minute here) and a
	// minute of slack, so reports up to 03:12 of six at 5-minute steps.
	write("step.json", `{"name":"4x","rate":11200,"started":"2026-11-10T03:00:00Z","step_duration":"10m"}`)
	for i := 3; i < 6; i++ {
		b, err := json.Marshal(goodReport(at.Add(time.Duration(i) * 5 * time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	write("run.jsonl", strings.Join(lines, "\n")+"\n")
	s, err = ReadStep(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Reports) != 3 || s.Ignored != 3 {
		t.Errorf("%d reports kept, %d ignored; want 3 and 3", len(s.Reports), s.Ignored)
	}
	if d := Details([]Step{s}, CheckOptions{}); !strings.Contains(d, "3 reports after the step's window ignored") {
		t.Errorf("details:\n%s", d)
	}

	// The name falls back to the directory's, and a step without a rate
	// is refused.
	write("step.json", `{"rate":2800}`)
	s, err = ReadStep(dir)
	if err != nil || s.Name != filepath.Base(dir) {
		t.Errorf("name %q, err %v", s.Name, err)
	}
	write("step.json", `{"name":"x"}`)
	if _, err := ReadStep(dir); err == nil || !strings.Contains(err.Error(), "rate") {
		t.Errorf("a step without a rate was read: %v", err)
	}
	if _, err := ReadStep(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing directory was read")
	}
}

func TestCommas(t *testing.T) {
	for v, want := range map[float64]string{0: "0", 999: "999", 1000: "1,000", 28000: "28,000", 4200000: "4,200,000", 2812.6: "2,813", -1500: "-1,500"} {
		if got := commas(v); got != want {
			t.Errorf("commas(%v) = %q, want %q", v, got, want)
		}
	}
}
