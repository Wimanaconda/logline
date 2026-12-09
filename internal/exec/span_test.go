// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// TestBucketInZone: a span of a day or longer starts at the zone's
// midnight, a day with a daylight-saving change is 25 hours long, and a
// shorter span counts from the epoch whatever the zone (D132-3).
func TestBucketInZone(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	day, _ := parseSpan("1d")
	// 23:30 UTC on 24 October is 01:30 on the 25th in Berlin (summer time).
	ts := time.Date(2026, 10, 24, 23, 30, 0, 0, time.UTC)
	if got, want := day.bucketIn(ts, berlin), time.Date(2026, 10, 25, 0, 0, 0, 0, berlin); !got.Equal(want) {
		t.Errorf("day bucket = %v, want %v", got, want)
	}
	if got := day.bucketIn(ts, nil); !got.Equal(time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("UTC day bucket = %v", got)
	}
	// Summer time ends on the 25th: that day is 25 hours.
	start := time.Date(2026, 10, 25, 0, 0, 0, 0, berlin)
	if got := day.nextIn(start, berlin).Sub(start); got != 25*time.Hour {
		t.Errorf("the change day lasts %v", got)
	}
	hour, _ := parseSpan("4h")
	if got := hour.bucketIn(ts, berlin); !got.Equal(time.Date(2026, 10, 24, 20, 0, 0, 0, time.UTC)) {
		t.Errorf("4h bucket = %v, want 20:00 UTC", got)
	}
	month, _ := parseSpan("1mon")
	if got := month.bucketIn(time.Date(2026, 10, 31, 23, 30, 0, 0, time.UTC), berlin); !got.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, berlin)) {
		t.Errorf("month bucket = %v", got)
	}
}

// TestTimechartInZone: timechart span=1d in the engine buckets and fills
// by the zone's days, across the change.
func TestTimechartInZone(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	pl, err := spl.Parse(`| timechart span=1d count`)
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Loc: berlin, Earliest: time.Date(2026, 10, 24, 0, 0, 0, 0, berlin), Latest: time.Date(2026, 10, 27, 0, 0, 0, 0, berlin)}
	step, err := FromCommand(pl.Commands[0], env)
	if err != nil {
		t.Fatal(err)
	}
	in := &Table{Columns: []string{"_time"}, Rows: []Row{
		{"_time": time.Date(2026, 10, 24, 22, 30, 0, 0, time.UTC)}, // the 25th in Berlin
		{"_time": time.Date(2026, 10, 25, 22, 30, 0, 0, time.UTC)}, // 23:30 on the 25th
	}}
	out, err := step.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range out.Rows {
		got = append(got, r["_time"].(time.Time).In(berlin).Format("01-02 15:04")+"="+Format(r["count"]))
	}
	want := []string{"10-24 00:00=0", "10-25 00:00=2", "10-26 00:00=0"}
	if len(got) != len(want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %s, want %s", i, got[i], want[i])
		}
	}
}
