// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
)

func at(day, hour int) time.Time { return time.Date(2026, 11, day, hour, 0, 0, 0, time.UTC) }

func TestReadCoveredAfterRetention(t *testing.T) {
	s := &Summary{Span: "1h", RetentionDays: 2, Covered: []chsql.TimeRange{{From: at(1, 0), To: at(3, 0)}, {From: at(10, 0)}}}
	got := s.ReadCovered(at(12, 10))
	// Two days back from 12th 10:10, the next whole bucket on: the 10th
	// 11:00; the first range has gone.
	if len(got) != 1 || !got[0].From.Equal(at(10, 11)) || !got[0].Open() {
		t.Fatalf("%v", got)
	}
	s.RetentionDays = 0
	if got := s.ReadCovered(at(12, 10)); len(got) != 2 {
		t.Fatalf("kept: %v", got)
	}
}

func TestLag(t *testing.T) {
	now := at(5, 12)
	view := &Summary{Mode: ModeView, State: StateActive, Covered: []chsql.TimeRange{{From: at(1, 0)}}}
	if l := view.Lag(now); l != 0 {
		t.Errorf("live view lag %s", l)
	}
	roll := &Summary{Mode: ModeRollup, State: StateActive, Boundary: at(5, 9), Covered: []chsql.TimeRange{{From: at(1, 0), To: at(5, 9)}}}
	if l := roll.Lag(now); l != 3*time.Hour {
		t.Errorf("roll-up lag %s", l)
	}
	paused := &Summary{Mode: ModeView, State: StatePaused, Boundary: at(5, 11), Covered: []chsql.TimeRange{{From: at(1, 0), To: at(5, 11)}}}
	if l := paused.Lag(now); l != time.Hour {
		t.Errorf("paused view lag %s", l)
	}
}

func TestCloseOpen(t *testing.T) {
	got := closeOpen([]chsql.TimeRange{{From: at(1, 0), To: at(2, 0)}, {From: at(3, 0)}}, at(4, 0))
	if len(got) != 2 || !got[1].To.Equal(at(4, 0)) {
		t.Fatalf("%v", got)
	}
	// An open range that starts after the end goes.
	if got := closeOpen([]chsql.TimeRange{{From: at(5, 0)}}, at(4, 0)); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestNewBackfill(t *testing.T) {
	s := &Summary{Span: "5m", Boundary: at(5, 12), Covered: []chsql.TimeRange{{From: at(5, 12)}}}
	b := newBackfill(s, at(1, 0), "admin", at(5, 11))
	if b == nil || !b.To.Equal(at(5, 12)) || !b.Next.Equal(at(5, 12)) || b.Steps != 5 || b.Total() != int64(4*24*3600+12*3600) {
		t.Fatalf("%+v", b)
	}
	// Nothing left to fill.
	if b := newBackfill(s, at(5, 12), "admin", at(5, 11)); b != nil {
		t.Fatalf("%+v", b)
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"web_errors", "a", "Web.errors-5m"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "5m", "has space", "x|y", "a=b"} {
		if err := ValidName(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}
