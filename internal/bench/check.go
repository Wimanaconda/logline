// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// The checklist of docs/BENCH.md ("The 24-hour run"), applied to the
// reports bench measure wrote: one for a short run, one per interval
// for a long one. A run passes when the rate held, the lag stayed
// short, ClickHouse rejected nothing and kept its parts merged, Vector
// discarded nothing and its buffers stayed small, and the searches
// stayed fast. The nightly run (scripts/bench-ci.sh) fails on these.

// CheckOptions are the thresholds; the zero value takes the defaults.
type CheckOptions struct {
	// Rate is what the generator was asked for; 0 skips the rate check.
	Rate float64
	// MinRateShare is the share of Rate the indexed rate must reach
	// (default 0.9).
	MinRateShare float64
	// LagP95 is the most the p95 lag may be (default 5 s).
	LagP95 time.Duration
	// MaxParts is the most active parts one partition may have (default
	// 100; merges keep up far below that).
	MaxParts int64
	// MaxBuffer is the most events one Vector buffer may hold (default a
	// minute at Rate, or 100,000 without a rate).
	MaxBuffer float64
	// SearchMs is the slowest a search under load may be (default 5,000).
	SearchMs float64
}

func (o CheckOptions) withDefaults() CheckOptions {
	if o.MinRateShare <= 0 {
		o.MinRateShare = 0.9
	}
	if o.LagP95 <= 0 {
		o.LagP95 = 5 * time.Second
	}
	if o.MaxParts <= 0 {
		o.MaxParts = 100
	}
	if o.MaxBuffer <= 0 {
		if o.Rate > 0 {
			o.MaxBuffer = 60 * o.Rate
		} else {
			o.MaxBuffer = 100000
		}
	}
	if o.SearchMs <= 0 {
		o.SearchMs = 5000
	}
	return o
}

// ReadReports reads what bench measure wrote: one JSON object, or one
// per line.
func ReadReports(r io.Reader) ([]Report, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var reports []Report
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rep Report
		if err := json.Unmarshal(line, &rep); err != nil {
			// Not one report per line: the whole file is one, indented.
			var one Report
			if err2 := json.Unmarshal(data, &one); err2 != nil {
				return nil, fmt.Errorf("not a bench measure report: %v", err)
			}
			return []Report{one}, nil
		}
		reports = append(reports, rep)
	}
	if len(reports) == 0 {
		return nil, fmt.Errorf("no report in the input")
	}
	return reports, nil
}

// Check applies the checklist and returns the failures, one line each;
// none means the run passed. The counters ClickHouse and Vector keep
// since they started (rejected inserts, discards, errors) are judged by
// their rise over the run when there are several reports, so a host
// with history before the run is not blamed for it; a lone report is
// read as it is. The rate check skips the first and the last of several
// reports, whose windows straddle the start and the end of the load.
func Check(reports []Report, o CheckOptions) []string {
	o = o.withDefaults()
	var fails []string
	add := func(i int, format string, args ...any) {
		fails = append(fails, fmt.Sprintf("report %d (%s): ", i+1, reports[i].At.UTC().Format("15:04:05"))+fmt.Sprintf(format, args...))
	}
	n := len(reports)
	for i, r := range reports {
		edge := n > 1 && (i == 0 || i == n-1)
		if o.Rate > 0 && !edge && r.Ingest.PerSecond < o.MinRateShare*o.Rate {
			add(i, "indexed %.0f events a second, under %.0f%% of the %.0f asked for", r.Ingest.PerSecond, o.MinRateShare*100, o.Rate)
		}
		if lag := time.Duration(r.Ingest.LagP95Ms * float64(time.Millisecond)); lag > o.LagP95 {
			add(i, "lag p95 %s, over %s", lag.Round(time.Millisecond), o.LagP95)
		}
		if r.ClickHouse.MaxPartsInPart > o.MaxParts {
			add(i, "%d active parts in one partition, over %d: merges are not keeping up", r.ClickHouse.MaxPartsInPart, o.MaxParts)
		}
		for table, err := range r.ClickHouse.Errors {
			add(i, "%s could not be read: %s", table, err)
		}
		if r.Vector != nil {
			if r.Vector.Error != "" {
				add(i, "Vector's metrics could not be read: %s", r.Vector.Error)
			}
			for sink, events := range r.Vector.BufferEvents {
				if events > o.MaxBuffer {
					add(i, "%.0f events waiting in Vector's %s buffer, over %.0f", events, sink, o.MaxBuffer)
				}
			}
		}
		for _, s := range r.Searches {
			if s.Error != "" {
				add(i, "search failed: %s: %s", s.Query, s.Error)
			} else if s.Ms > o.SearchMs {
				add(i, "search took %.0f ms, over %.0f: %s", s.Ms, o.SearchMs, s.Query)
			}
		}
	}
	// The counters since the services started: their rise over the run.
	first, last := reports[0], reports[n-1]
	rise := func(a, b float64) float64 {
		if n == 1 {
			return b
		}
		return b - a
	}
	if v := rise(float64(first.ClickHouse.RejectedInserts), float64(last.ClickHouse.RejectedInserts)); v > 0 {
		add(n-1, "ClickHouse rejected %.0f inserts (too many parts)", v)
	}
	if first.Vector != nil && last.Vector != nil {
		if v := rise(first.Vector.Discarded, last.Vector.Discarded); v > 0 {
			add(n-1, "Vector discarded %.0f events", v)
		}
		if v := rise(first.Vector.Errors, last.Vector.Errors); v > 0 {
			add(n-1, "Vector counted %.0f errors", v)
		}
	}
	return fails
}

// Summary is one line per report for reading a run at a glance.
func Summary(reports []Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-9s %9s %9s %7s %6s %9s %8s %10s %9s\n", "at", "events/s", "lag p95", "parts", "merges", "rejected", "discard", "buffer", "search max")
	for _, r := range reports {
		var buffer float64
		discard := "-"
		if r.Vector != nil {
			for _, v := range r.Vector.BufferEvents {
				buffer = max(buffer, v)
			}
			discard = fmt.Sprintf("%.0f", r.Vector.Discarded)
		}
		var searchMax float64
		for _, s := range r.Searches {
			searchMax = max(searchMax, s.Ms)
		}
		fmt.Fprintf(&b, "%-9s %9.0f %9s %7d %6d %9d %8s %10.0f %7.0f ms\n", r.At.UTC().Format("15:04:05"), r.Ingest.PerSecond,
			(time.Duration(r.Ingest.LagP95Ms * float64(time.Millisecond))).Round(time.Millisecond), r.ClickHouse.MaxPartsInPart, r.ClickHouse.Merges,
			r.ClickHouse.RejectedInserts, discard, buffer, searchMax)
	}
	return b.String()
}
