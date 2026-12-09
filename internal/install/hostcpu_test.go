// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"testing"
	"time"
)

// The gauge samples briefly on its first read, then reads the span
// since the report before; a read a moment after another reuses it, a
// long gap samples again, and counters that cannot be read give nothing.
func TestCPUGauge(t *testing.T) {
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var busy, total uint64 = 1000, 4000
	readable := true
	var waited []time.Duration
	g := &cpuGauge{
		read: func() (uint64, uint64, bool) { return busy, total, readable },
		now:  func() time.Time { return clock },
		wait: func(d time.Duration) {
			waited = append(waited, d)
			clock = clock.Add(d)
			busy, total = busy+30, total+120 // 25% busy during the sample
		},
	}
	pct, ok := g.percent()
	if !ok || pct != 25 || len(waited) != 1 {
		t.Fatalf("first read: %v %v, waited %v; want 25%% after one sample", pct, ok, waited)
	}

	// Thirty seconds later, 60% busy since: no sample, the span since.
	clock = clock.Add(30 * time.Second)
	busy, total = busy+1800, total+3000
	if pct, ok = g.percent(); !ok || pct != 60 || len(waited) != 1 {
		t.Fatalf("second read: %v %v, waited %v; want 60%% without a sample", pct, ok, waited)
	}

	// A second viewer a moment after sees the same figure.
	clock = clock.Add(time.Second)
	busy, total = busy+100, total+100
	if pct, ok = g.percent(); !ok || pct != 60 {
		t.Fatalf("read within the gap: %v %v; want the last 60%%", pct, ok)
	}

	// After a long gap the span would be stale: sample again.
	clock = clock.Add(time.Hour)
	busy, total = busy+99999, total+100000
	if pct, ok = g.percent(); !ok || pct != 25 || len(waited) != 2 {
		t.Fatalf("after a gap: %v %v, waited %v; want a fresh 25%% sample", pct, ok, waited)
	}

	// Counters that went back keep the last figure.
	clock = clock.Add(30 * time.Second)
	busy, total = 10, 20
	if pct, ok = g.percent(); !ok || pct != 25 {
		t.Fatalf("counters reset: %v %v; want the last 25%%", pct, ok)
	}

	// Not readable (not Linux): nothing.
	readable = false
	clock = clock.Add(30 * time.Second)
	if _, ok = g.percent(); ok {
		t.Fatal("an unreadable /proc/stat gave a figure")
	}
	empty := &cpuGauge{read: func() (uint64, uint64, bool) { return 0, 0, false }, now: time.Now, wait: func(time.Duration) { t.Fatal("sampled without a first read") }}
	if _, ok = empty.percent(); ok {
		t.Fatal("an unreadable host gave a figure")
	}
}
