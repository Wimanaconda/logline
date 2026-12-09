// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"testing"
	"time"
)

func TestParseTime(t *testing.T) {
	now := time.Date(2026, 11, 5, 14, 37, 22, 0, time.UTC) // a Thursday
	cases := []struct{ in, want string }{
		{"now", "2026-11-05T14:37:22Z"},
		{"-15m", "2026-11-05T14:22:22Z"},
		{"-15m@m", "2026-11-05T14:22:00Z"},
		{"@h", "2026-11-05T14:00:00Z"},
		{"@d", "2026-11-05T00:00:00Z"},
		{"-1d@d", "2026-11-04T00:00:00Z"},
		{"@d-1d", "2026-11-04T00:00:00Z"},
		{"-1d@d+3h", "2026-11-04T03:00:00Z"},
		{"@w0", "2026-11-01T00:00:00Z"},
		{"@w1", "2026-11-02T00:00:00Z"},
		{"@w", "2026-11-01T00:00:00Z"},
		{"-1w@w1", "2026-10-26T00:00:00Z"},
		{"@mon", "2026-11-01T00:00:00Z"},
		{"-1mon@mon", "2026-10-01T00:00:00Z"},
		{"@q", "2026-10-01T00:00:00Z"},
		{"@y", "2026-01-01T00:00:00Z"},
		{"+1h", "2026-11-05T15:37:22Z"},
		{"-90s", "2026-11-05T14:35:52Z"},
		{"-2hours", "2026-11-05T12:37:22Z"},
		{"1762300000", "2025-11-04T23:46:40Z"},
		{"11/02/2026:00:00:00", "2026-11-02T00:00:00Z"},
		{"2026-11-02T10:00:00", "2026-11-02T10:00:00Z"},
		{"2026-11-02", "2026-11-02T00:00:00Z"},
	}
	for _, c := range cases {
		got, err := ParseTime(c.in, now)
		if err != nil {
			t.Errorf("ParseTime(%q): %v", c.in, err)
			continue
		}
		if s := got.Format(time.RFC3339); s != c.want {
			t.Errorf("ParseTime(%q) = %s, want %s", c.in, s, c.want)
		}
	}
	for _, bad := range []string{"", "-1x", "@z", "yesterday", "-15m@"} {
		if _, err := ParseTime(bad, now); err == nil {
			t.Errorf("ParseTime(%q): expected error", bad)
		}
	}
}

func TestParseRelative(t *testing.T) {
	steps, err := ParseRelative("-1d@w1+3h")
	if err != nil {
		t.Fatal(err)
	}
	want := []RelStep{{N: -1, Unit: UnitDay}, {Snap: true, Unit: UnitWeek, Weekday: 1}, {N: 3, Unit: UnitHour}}
	if len(steps) != len(want) {
		t.Fatalf("steps = %+v, want %+v", steps, want)
	}
	for i := range want {
		if steps[i] != want[i] {
			t.Errorf("step %d = %+v, want %+v", i, steps[i], want[i])
		}
	}
	if steps, err := ParseRelative("now"); err != nil || len(steps) != 0 {
		t.Errorf(`ParseRelative("now") = %v, %v; want no steps`, steps, err)
	}
	for _, bad := range []string{"", "yesterday", "1762300000", "-1x", "@", "@w9"} {
		if _, err := ParseRelative(bad); err == nil {
			t.Errorf("ParseRelative(%q): expected error", bad)
		}
	}
}

func TestApplyRelativeInLocation(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	// 2026-11-02 03:30 UTC is still 1 November in New York (EST, UTC-5).
	at := time.Date(2026, 11, 2, 3, 30, 0, 0, time.UTC)
	cases := []struct{ mod, want string }{
		{"@d", "2026-11-01T04:00:00Z"},    // midnight 1 November, EDT
		{"@mon", "2026-11-01T04:00:00Z"},  // DST ends at 2:00 on 1 November
		{"-1d@d", "2026-10-31T04:00:00Z"}, // 31 October, EDT
		{"@d+1d", "2026-11-02T05:00:00Z"}, // the next local midnight is in EST
		{"@w1", "2026-10-26T04:00:00Z"},   // Monday before
	}
	for _, c := range cases {
		steps, err := ParseRelative(c.mod)
		if err != nil {
			t.Fatal(err)
		}
		if got := ApplyRelative(steps, at.In(ny)).UTC().Format(time.RFC3339); got != c.want {
			t.Errorf("%s in New York = %s, want %s", c.mod, got, c.want)
		}
	}
}

func TestParseTimeIn(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC) // 07:00 EST
	cases := []struct{ in, want string }{
		{"now", "2026-11-05T12:00:00Z"},
		{"-1h", "2026-11-05T11:00:00Z"},
		{"@d", "2026-11-05T05:00:00Z"},
		{"-4d@d", "2026-11-01T04:00:00Z"}, // 1 November started in daylight time
		{"-3d@d+12h", "2026-11-02T17:00:00Z"},
		{"11/02/2026:00:00:00", "2026-11-02T05:00:00Z"},
		{"2026-11-02T10:00:00", "2026-11-02T15:00:00Z"},
		// An explicit offset or an epoch is the same instant anywhere.
		{"2026-11-02T10:00:00Z", "2026-11-02T10:00:00Z"},
		{"2026-11-02T10:00:00+01:00", "2026-11-02T09:00:00Z"},
		{"1762300000", "2025-11-04T23:46:40Z"},
	}
	for _, c := range cases {
		got, err := ParseTimeIn(c.in, now, ny)
		if err != nil {
			t.Errorf("ParseTimeIn(%q): %v", c.in, err)
			continue
		}
		if got.Location() != time.UTC {
			t.Errorf("ParseTimeIn(%q) is in %s, want UTC", c.in, got.Location())
		}
		if s := got.Format(time.RFC3339); s != c.want {
			t.Errorf("ParseTimeIn(%q) = %s, want %s", c.in, s, c.want)
		}
	}
	if got, _ := ParseTimeIn("@d", now, nil); got.Format(time.RFC3339) != "2026-11-05T00:00:00Z" {
		t.Errorf("nil location is not UTC: %s", got)
	}
}
