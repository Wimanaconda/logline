// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"context"
	"flag"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/state"
)

var update = flag.Bool("update", false, "rewrite the golden fills in testdata/fills")

// simEvent is an event of the simulation: its time, when it was indexed,
// and when it is in ClickHouse.
type simEvent struct {
	at, indexed, visible time.Time
}

func (e simEvent) matches(p chsql.FillPart) bool {
	if e.at.Before(p.Range.From) || !p.Range.Open() && !e.at.Before(p.Range.To) {
		return false
	}
	if !p.IndexedFrom.IsZero() && e.indexed.Before(p.IndexedFrom) {
		return false
	}
	return p.IndexedTo.IsZero() || e.indexed.Before(p.IndexedTo)
}

func put(t *testing.T, m *Manager, all ...*Summary) {
	t.Helper()
	var d document
	if err := state.UpdateJSON(m.State, Document, &d, func() error { d.Summaries = all; return nil }); err != nil {
		t.Fatal(err)
	}
}

func covers(rs []chsql.TimeRange, t time.Time) bool {
	for _, r := range rs {
		if !t.Before(r.From) && (r.Open() || t.Before(r.To)) {
			return true
		}
	}
	return false
}

// TestLateEventsCountedOnce runs a roll-up and a view with their
// backfills over eight hours of ticks against events that arrive in
// time, minutes late, hours late, or slow to reach ClickHouse. Each fill
// is applied to the events in ClickHouse at its tick, and a view's
// materialized view counts each event of its times as it arrives. No
// event is ever counted twice, and every event that is at most half an
// hour late and in ClickHouse within a minute of being indexed is
// counted once wherever the summary covers its time.
func TestLateEventsCountedOnce(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := plan.FixedNow
	now := start
	rng := rand.New(rand.NewPCG(351, 1))
	var events []simEvent
	for i := 0; i < 4000; i++ {
		at := start.Add(-6 * time.Hour).Add(time.Duration(rng.Int64N(int64(12 * time.Hour))))
		late := time.Duration(1+rng.IntN(5)) * time.Second
		switch n := rng.IntN(100); {
		case n < 15:
			late = time.Duration(rng.Int64N(int64(50 * time.Minute)))
		case n < 18:
			late = 2*time.Hour + time.Duration(rng.Int64N(int64(time.Hour)))
		}
		slow := time.Duration(rng.IntN(5000)) * time.Millisecond
		if rng.IntN(100) < 3 {
			slow = 5*time.Minute + time.Duration(rng.Int64N(int64(5*time.Minute)))
		}
		indexed := at.Add(late).Truncate(time.Millisecond)
		events = append(events, simEvent{at: at, indexed: indexed, visible: indexed.Add(slow)})
	}

	counts := map[string][]int{}
	m := &Manager{State: st, Database: "logline", Now: func() time.Time { return now },
		Options: func(string) plan.Options { return plan.CorpusOptions() }}
	m.insertHook = func(s *Summary, parts []chsql.FillPart) error {
		c := counts[s.ID]
		for i, e := range events {
			if e.visible.After(now) {
				continue
			}
			n := 0
			for _, p := range parts {
				if e.matches(p) {
					n++
				}
			}
			if n > 1 {
				t.Fatalf("%s: one insert reads the event at %s indexed %s %d times: %+v", s.Name, e.at, e.indexed, n, parts)
			}
			c[i] += n
		}
		return nil
	}

	query := "index=web | stats count by host"
	roll := &Summary{ID: "r1", Name: "roll", Query: query, Indexes: []string{"web"}, Span: "5m", Kind: "stats", Mode: ModeRollup, State: StateActive,
		Boundary: start.Add(-Settle).Truncate(5 * time.Minute), IndexedTo: markAt(start)}
	roll.Backfill = newBackfill(roll, start.Add(-6*time.Hour), "admin", start)
	view := &Summary{ID: "v1", Name: "view", Query: query, Indexes: []string{"web"}, Span: "5m", Kind: "stats", Mode: ModeView, State: StateActive,
		Boundary: start.Add(Settle).Truncate(5 * time.Minute).Add(5 * time.Minute), IndexedTo: markAt(start)}
	view.Covered = []chsql.TimeRange{{From: view.Boundary}}
	view.Backfill = newBackfill(view, start.Add(-6*time.Hour), "admin", start)
	put(t, m, roll, view)
	counts[roll.ID], counts[view.ID] = make([]int, len(events)), make([]int, len(events))

	ctx := context.Background()
	last := start
	for now = start; now.Before(start.Add(8 * time.Hour)); now = now.Add(Every) {
		// The view's materialized view: every event of its times as it
		// arrives.
		for i, e := range events {
			if !e.visible.After(last) || e.visible.After(now) || e.at.Before(view.Boundary) {
				continue
			}
			counts[view.ID][i]++
		}
		last = now
		m.Tick(ctx)
	}

	for _, id := range []string{roll.ID, view.ID} {
		s, err := m.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if s.Error != "" || s.Backfill == nil || s.Backfill.State != BackfillDone {
			t.Fatalf("%s: %+v", s.Name, s)
		}
		missed, late := 0, 0
		for i, e := range events {
			c := counts[id][i]
			if c > 1 {
				t.Errorf("%s: the event at %s indexed %s is counted %d times", s.Name, e.at, e.indexed, c)
			}
			if !covers(s.Covered, e.at) {
				continue
			}
			if e.indexed.Sub(e.at) <= 30*time.Minute && e.visible.Sub(e.indexed) <= time.Minute {
				if c != 1 {
					t.Errorf("%s: the event at %s indexed %s, in ClickHouse at %s, is not counted", s.Name, e.at, e.indexed, e.visible)
				}
				if e.indexed.Sub(e.at) > time.Minute {
					late++
				}
			} else if c == 0 {
				missed++
			}
		}
		if late == 0 || missed == 0 {
			t.Errorf("%s: %d late events counted, %d beyond the look-back or slow missed: the simulation should have both", s.Name, late, missed)
		}
		// The roll-up's last hour takes late events; the view's backfill
		// next to its boundary has left the look-back.
		floor := s.lateFloor(s.IndexedTo)
		if s.Mode == ModeRollup && (len(s.Refill) != 1 || !s.Refill[0].From.Equal(floor) || !s.Refill[0].To.Equal(s.Boundary)) {
			t.Errorf("%s: refill %v, floor %s, boundary %s", s.Name, s.Refill, floor, s.Boundary)
		}
		if s.Mode == ModeView && len(s.Refill) != 0 {
			t.Errorf("%s: refill %v, floor %s", s.Name, s.Refill, floor)
		}
	}
}

// A summary made before the look-back (no mark) reads a backfill's
// buckets whole until its first step sets the mark, and corrects nothing
// at that step; one with the look-back off reads every bucket whole and
// keeps nothing to refill.
func TestLateStepWithoutMark(t *testing.T) {
	now := plan.FixedNow
	s := &Summary{Span: "5m", Mode: ModeRollup, Boundary: now.Add(-2 * time.Hour), Refill: []chsql.TimeRange{{From: now.Add(-3 * time.Hour), To: now.Add(-2 * time.Hour)}}}
	if parts, refill := boundedParts(chsql.TimeRange{From: now.Add(-3 * time.Hour), To: now.Add(-2 * time.Hour)}, s.lateFloor(s.IndexedTo), s.IndexedTo); len(parts) != 1 || !parts[0].IndexedTo.IsZero() || len(refill) != 0 {
		t.Fatalf("a backfill without a mark: %+v %v", parts, refill)
	}
	r, ok := s.planLate(now)
	if !ok || !r.rolls || len(r.parts) != 2 || !r.parts[0].IndexedTo.IsZero() || r.parts[1].IndexedTo.IsZero() || len(r.refill) != 1 {
		t.Fatalf("%+v", r)
	}
	if !r.apply(s) || !s.IndexedTo.Equal(markAt(now)) || len(s.Refill) != 1 {
		t.Fatalf("%+v", s)
	}
	// The next step adds the events indexed since the mark.
	r, ok = s.planLate(now.Add(10 * time.Minute))
	if !ok || len(r.parts) != 2 || !r.parts[0].IndexedFrom.Equal(markAt(now)) || len(r.refill) != 1 {
		t.Fatalf("%+v", r)
	}

	off := 0
	s = &Summary{Span: "5m", Mode: ModeRollup, Boundary: now.Add(-time.Hour), IndexedTo: markAt(now.Add(-time.Hour)), LookBackMinutes: &off}
	r, ok = s.planLate(now)
	if !ok || len(r.parts) != 1 || !r.parts[0].IndexedTo.IsZero() || len(r.refill) != 0 || !r.apply(s) || len(s.Refill) != 0 {
		t.Fatalf("%+v %+v", r, s)
	}
	// A view with nothing to refill does not step once it has a mark.
	v := &Summary{Span: "5m", Mode: ModeView, IndexedTo: markAt(now.Add(-time.Hour))}
	if _, ok := v.planLate(now); ok {
		t.Fatal("a view with nothing to refill stepped")
	}
}

func TestRangeTrims(t *testing.T) {
	rs := []chsql.TimeRange{{From: at(1, 0), To: at(1, 4)}, {From: at(1, 6), To: at(1, 8)}}
	if got := keepFrom(rs, at(1, 3)); len(got) != 2 || !got[0].From.Equal(at(1, 3)) {
		t.Fatalf("%v", got)
	}
	if got := keepFrom(rs, time.Time{}); got != nil {
		t.Fatalf("%v", got)
	}
	if got := cutFrom(rs, at(1, 7)); len(got) != 2 || !got[1].To.Equal(at(1, 7)) {
		t.Fatalf("%v", got)
	}
	if got := cutFrom(rs, at(1, 0)); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	parts, refill := boundedParts(chsql.TimeRange{From: at(1, 0), To: at(1, 4)}, at(1, 2), at(1, 5))
	if len(parts) != 2 || !parts[0].IndexedTo.IsZero() || !parts[1].IndexedTo.Equal(at(1, 5)) || len(refill) != 1 || !refill[0].From.Equal(at(1, 2)) {
		t.Fatalf("%+v %v", parts, refill)
	}
}

// TestFillGoldens writes the statements of a roll-up's steps and a
// backfill's on one host and on a cluster of shards (testdata/fills),
// regenerated with -update.
func TestFillGoldens(t *testing.T) {
	now := plan.FixedNow
	mark := markAt(now.Add(-time.Minute))
	ranges := func(rs ...chsql.TimeRange) []chsql.TimeRange { return rs }
	tr := func(from, to time.Time) chsql.TimeRange { return chsql.TimeRange{From: from, To: to} }
	base := func() *Summary {
		return &Summary{ID: "k9", Name: "web_hosts", Query: "index=web status>=500 | stats count, dc(clientip) by host", Indexes: []string{"web"}, Span: "5m",
			Kind: "stats", Mode: ModeRollup, State: StateActive, Owner: "admin"}
	}
	cases := []struct {
		name string
		s    func() *Summary
		// backfill, when set, is the range a backfill step fills.
		backfill *chsql.TimeRange
	}{
		{"rollup_first_step", func() *Summary {
			s := base()
			s.Boundary = now.Add(-10 * time.Minute).Truncate(5 * time.Minute)
			return s
		}, nil},
		{"rollup_late_events", func() *Summary {
			s := base()
			s.Boundary, s.IndexedTo = now.Add(-5*time.Minute).Truncate(5*time.Minute), mark
			s.Refill = ranges(tr(now.Add(-time.Hour).Truncate(5*time.Minute), s.Boundary))
			return s
		}, nil},
		{"rollup_catch_up", func() *Summary {
			s := base()
			s.Boundary, s.IndexedTo = now.Add(-6*time.Hour).Truncate(time.Hour), mark
			s.Refill = ranges(tr(s.Boundary.Add(-30*time.Minute), s.Boundary))
			return s
		}, nil},
		{"rollup_look_back_off", func() *Summary {
			s := base()
			off := 0
			s.LookBackMinutes = &off
			s.Boundary, s.IndexedTo = now.Add(-10*time.Minute).Truncate(5*time.Minute), mark
			return s
		}, nil},
		{"view_late_events", func() *Summary {
			s := base()
			s.Mode, s.Boundary, s.IndexedTo = ModeView, now.Add(-20*time.Minute), mark.Add(-2*time.Minute)
			s.Refill = ranges(tr(now.Add(-50*time.Minute), s.Boundary))
			return s
		}, nil},
		{"backfill_step", func() *Summary {
			s := base()
			s.Mode, s.Boundary, s.IndexedTo = ModeView, now.Add(10*time.Minute), mark
			return s
		}, &chsql.TimeRange{From: now.Add(-24 * time.Hour).Truncate(5 * time.Minute), To: now.Add(-Settle).Truncate(5 * time.Minute)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, cluster := range []bool{false, true} {
				m := &Manager{Database: "logline", Options: func(string) plan.Options { return plan.CorpusOptions() },
					Cluster: func() string {
						if cluster {
							return "logline"
						}
						return ""
					}}
				s := c.s()
				var sb strings.Builder
				var parts []chsql.FillPart
				if c.backfill != nil {
					var refill []chsql.TimeRange
					parts, refill = boundedParts(*c.backfill, s.lateFloor(s.IndexedTo), s.IndexedTo)
					sb.WriteString("-- backfill " + rangeText(*c.backfill) + " at the mark " + stamp(s.IndexedTo) + "\n")
					sb.WriteString("-- refill after: " + rangesText(plan.MergeRanges(append(s.Refill, refill...))) + "\n")
				} else {
					r, ok := s.planLate(now)
					if !ok {
						t.Fatal("no step")
					}
					parts = r.parts
					sb.WriteString("-- step at " + stamp(now) + ": mark " + stamp(r.prev) + " to " + stamp(r.mark) + ", floor " + stamp(r.floor) + "\n")
					if r.rolls {
						sb.WriteString("-- rolls up " + rangeText(chsql.TimeRange{From: r.from, To: r.to}) + "\n")
					}
					if !r.apply(s) {
						t.Fatal("not applied")
					}
					sb.WriteString("-- refill after: " + rangesText(s.Refill) + "\n")
				}
				sql, settings, err := m.insertSQL(s, parts)
				if err != nil {
					t.Fatal(err)
				}
				keys := make([]string, 0, len(settings))
				for k := range settings {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					sb.WriteString("-- setting " + k + " = " + settings[k] + "\n")
				}
				sb.WriteString(sql + "\n")
				golden := filepath.Join("testdata", "fills", c.name+".txt")
				if cluster {
					golden = filepath.Join("testdata", "fills", c.name+".cluster.txt")
				}
				if *update {
					if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(golden, []byte(sb.String()), 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatalf("missing golden file; run with -update: %v", err)
				}
				if strings.ReplaceAll(string(want), "\r\n", "\n") != sb.String() {
					t.Errorf("fill differs from %s; run go test ./internal/summary -update to accept\n got:\n%s", golden, sb.String())
				}
			}
		})
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "none"
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func rangeText(r chsql.TimeRange) string { return stamp(r.From) + " to " + stamp(r.To) }

func rangesText(rs []chsql.TimeRange) string {
	if len(rs) == 0 {
		return "none"
	}
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = rangeText(r)
	}
	return strings.Join(parts, ", ")
}
