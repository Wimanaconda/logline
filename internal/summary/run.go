// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// Every is how often the fills run.
const Every = 10 * time.Second

// stepBudget bounds the time one tick spends on backfill steps, so the
// roll-ups of every summary keep their pace.
const stepBudget = 30 * time.Second

// Run fills the summaries until ctx ends: the roll-ups and backfills on
// the leader (leads nil is a single host, which always does), the
// counts of their use on every engine.
func (m *Manager) Run(ctx context.Context, leads func() bool) {
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := m.flushHits(); err != nil {
			m.logger().Warn("summaries: the counts of their use were not written", "err", err.Error())
		}
		if leads != nil && !leads() {
			continue
		}
		m.Tick(ctx)
	}
}

// Tick runs one round of the fills: a step for each active summary (a
// roll-up's closed buckets and the late events, lateStep), then
// backfill steps while the budget lasts.
func (m *Manager) Tick(ctx context.Context) {
	all, err := m.List()
	if err != nil {
		m.logger().Warn("summaries: the list was not read", "err", err.Error())
		return
	}
	m.keepExpanded(ctx, all)
	for _, s := range all {
		if s.State != StateActive {
			continue
		}
		if err := m.lateStep(ctx, s); err != nil {
			m.logger().Warn("summaries: a step failed; it is tried again", "summary", s.Name, "err", err.Error())
		}
	}
	if m.HoldBackfills != nil && m.HoldBackfills() {
		return
	}
	deadline := m.now().Add(stepBudget)
	for _, s := range all {
		for s.Backfill != nil && s.Backfill.State == BackfillRunning && m.now().Before(deadline) && ctx.Err() == nil {
			next, did, err := m.BackfillStep(ctx, s.ID)
			if err != nil {
				m.logger().Warn("summaries: a backfill step failed", "summary", s.Name, "err", err.Error())
				break
			}
			if !did {
				break
			}
			s = next
		}
	}
}

// keepExpanded gives each summary made before the expanded search was
// kept (Summary.ExpandedQuery) its search with today's macros, with a
// line in the engine's log, and stops one whose expanded search names
// indexes outside the ones its readers are checked for: a materialized
// view fills without asking, so it cannot wait for the next fill's
// check. all is updated in place.
func (m *Manager) keepExpanded(ctx context.Context, all []*Summary) {
	for _, s := range all {
		if s.ExpandedQuery != "" {
			continue
		}
		text, err := spl.Expand(s.Query)
		if err != nil {
			m.logger().Warn("summaries: a summary's macros do not expand; its fills fail until they do", "summary", s.Name, "id", s.ID, "err", err.Error())
			continue
		}
		if _, err := m.update(s.ID, func(x *Summary) error {
			if x.ExpandedQuery != "" {
				return state.ErrUnchanged
			}
			x.ExpandedQuery = text
			return nil
		}); err != nil && !errors.Is(err, state.ErrUnchanged) {
			m.logger().Warn("summaries: a summary's expanded search was not kept", "summary", s.Name, "id", s.ID, "err", err.Error())
			continue
		}
		s.ExpandedQuery = text
		m.logger().Info("summaries: a summary made before its expanded search was kept now fills from its search with today's macros",
			"summary", s.Name, "id", s.ID, "owner", s.Owner, "expanded_query", text, "indexes", strings.Join(s.Indexes, ","))
		var refused *RefusedError
		if err := checkIndexes(s, text); errors.As(err, &refused) && s.Refused == "" {
			m.refuse(ctx, s, refused)
			s.State, s.Refused = StatePaused, refused.Error()
		}
	}
}

// insertSQL is the statement that fills parts of the summary from the
// events, and its settings: on a cluster each shard's states go through
// the Distributed table, written before the statement returns.
func (m *Manager) insertSQL(s *Summary, parts []chsql.FillPart) (string, map[string]string, error) {
	sql, err := m.fillParts(s, nil, parts)
	if err != nil {
		return "", nil, err
	}
	settings := map[string]string{"async_insert": "0"}
	if c := m.cluster(); c != "" {
		sql = "INSERT INTO " + m.qualified(s.AllTable()) + "\nSELECT *\nFROM cluster(" + chsql.Literal(c) + ", view(\n" + sql + "\n))"
		settings["distributed_foreground_insert"] = "1"
		settings["prefer_localhost_replica"] = "0"
	} else {
		sql = "INSERT INTO " + m.qualified(s.Table()) + "\n" + sql
	}
	return sql, settings, nil
}

// insert fills parts of the summary from the events.
func (m *Manager) insert(ctx context.Context, s *Summary, parts []chsql.FillPart) error {
	// The check comes first, whatever then inserts.
	if _, err := fillText(s); err != nil {
		return err
	}
	if m.insertHook != nil {
		return m.insertHook(s, parts)
	}
	sql, settings, err := m.insertSQL(s, parts)
	if err != nil {
		return err
	}
	return m.Client.InsertFrom(ctx, sql, nil, settings)
}

// Late events (D351-1). A roll-up or a backfill reads a bucket once, and
// an event that arrives after that, its time in the bucket, would be
// left out. A summary keeps an index-time mark (IndexedTo, Settle behind
// now when it steps): a fill reads the buckets within the look-back of
// the mark with the events indexed before the mark only, and records
// them (Refill); each step adds to those buckets the events indexed
// between the last mark and the new one, then moves the mark. The
// index-time ranges of the reads never overlap, so an event is counted
// once, and every event of a bucket within the look-back is counted once
// it is indexed (Settle being the longest an indexed event takes to be
// in ClickHouse). The rows are only ever added to: no mutation, the same
// states the shards merge, the same insert through the Distributed table
// on a cluster. A bucket out of the look-back keeps what it has. A
// materialized view needs none of it: it counts every event inserted
// after it exists.

// lateRun is what one step of a summary does.
type lateRun struct {
	// prev and mark are the index-time marks before and after the step;
	// floor is the first bucket within the look-back of mark.
	prev, mark, floor time.Time
	// rolls says a roll-up inserts the buckets [from, to).
	rolls    bool
	from, to time.Time
	// parts are what the step inserts; refill the times it read with the
	// mark, which later steps add late events to.
	parts  []chsql.FillPart
	refill []chsql.TimeRange
}

// planLate is a summary's step at now, false when it has nothing to do:
// a roll-up's buckets that closed since its last step (a day at most),
// and the events indexed since the last mark in the buckets a fill read
// within the look-back. A summary with no buckets to roll up steps once a
// lateEvery, and not at all when it has none to take late events into.
func (s *Summary) planLate(now time.Time) (lateRun, bool) {
	r := lateRun{prev: s.IndexedTo, mark: markAt(now)}
	if r.mark.Before(r.prev) {
		r.mark = r.prev // a clock that went back keeps the mark
	}
	if s.Mode == ModeRollup {
		span := s.SpanDuration()
		r.from, r.to = s.Boundary, r.mark.Truncate(span)
		if r.to.Sub(r.from) > maxRollup {
			r.to = r.from.Add(maxRollup)
		}
		r.rolls = r.to.After(r.from)
	}
	late := !r.prev.IsZero() && len(s.Refill) > 0 && r.mark.After(r.prev)
	if !r.rolls && !r.prev.IsZero() && (!late || r.mark.Sub(r.prev) < lateEvery) {
		return r, false
	}
	r.floor = s.lateFloor(r.mark)
	if late {
		for _, t := range s.Refill {
			r.parts = append(r.parts, chsql.FillPart{Range: t, IndexedFrom: r.prev, IndexedTo: r.mark})
		}
	}
	if r.rolls {
		parts, refill := boundedParts(chsql.TimeRange{From: r.from, To: r.to}, r.floor, r.mark)
		r.parts, r.refill = append(r.parts, parts...), refill
	}
	return r, true
}

// apply records a step that inserted its parts; false when the summary
// moved on meanwhile (another engine stepped it).
func (r lateRun) apply(x *Summary) bool {
	if !x.IndexedTo.Equal(r.prev) || r.rolls && !x.Boundary.Equal(r.from) {
		return false
	}
	x.IndexedTo = r.mark
	x.Refill = keepFrom(plan.MergeRanges(append(x.Refill, r.refill...)), r.floor)
	if r.rolls {
		x.Boundary = r.to
		x.Covered = plan.MergeRanges(append(x.Covered, chsql.TimeRange{From: r.from, To: r.to}))
	}
	return true
}

// lateStep runs a summary's step (planLate) and records it.
func (m *Manager) lateStep(ctx context.Context, s *Summary) error {
	r, ok := s.planLate(m.now())
	if !ok {
		return nil
	}
	var err error
	if len(r.parts) > 0 {
		err = m.insert(ctx, s, r.parts)
	}
	if refused := (*RefusedError)(nil); errors.As(err, &refused) {
		m.refuse(ctx, s, refused)
		return nil
	}
	_, uerr := m.update(s.ID, func(x *Summary) error {
		if err != nil {
			what := "late events: "
			if r.rolls {
				what = "roll-up: "
			}
			x.Error = what + err.Error()
			return nil
		}
		if r.apply(x) {
			x.Error = ""
		}
		return nil
	})
	if err != nil {
		return err
	}
	return uerr
}

// boundedParts are the fill parts of t at the mark with the floor: the
// times before the floor whole, the rest with the events indexed before
// the mark; and those rest, which later steps add late events to. With
// no floor or no mark (a summary made before the look-back, before its
// first step) t is read whole.
func boundedParts(t chsql.TimeRange, floor, mark time.Time) ([]chsql.FillPart, []chsql.TimeRange) {
	if floor.IsZero() || mark.IsZero() || !t.To.After(floor) {
		return []chsql.FillPart{{Range: t}}, nil
	}
	var parts []chsql.FillPart
	if t.From.Before(floor) {
		parts = append(parts, chsql.FillPart{Range: chsql.TimeRange{From: t.From, To: floor}})
		t.From = floor
	}
	return append(parts, chsql.FillPart{Range: t, IndexedTo: mark}), []chsql.TimeRange{t}
}

// keepFrom keeps the times of rs from t on; none with no t.
func keepFrom(rs []chsql.TimeRange, t time.Time) []chsql.TimeRange {
	if t.IsZero() {
		return nil
	}
	var out []chsql.TimeRange
	for _, r := range rs {
		if !r.To.After(t) {
			continue
		}
		if r.From.Before(t) {
			r.From = t
		}
		out = append(out, r)
	}
	return out
}

// cutFrom keeps the times of rs before t.
func cutFrom(rs []chsql.TimeRange, t time.Time) []chsql.TimeRange {
	var out []chsql.TimeRange
	for _, r := range rs {
		if !r.From.Before(t) {
			continue
		}
		if r.To.After(t) {
			r.To = t
		}
		out = append(out, r)
	}
	return out
}

// BackfillStep runs one step of a summary's backfill: a waiting part
// that has settled, else the next day back from where it reached. It
// says whether it did anything.
func (m *Manager) BackfillStep(ctx context.Context, id string) (*Summary, bool, error) {
	s, err := m.Get(id)
	if err != nil {
		return nil, false, err
	}
	b := s.Backfill
	if b == nil || b.State != BackfillRunning || s.State != StateActive {
		return s, false, nil
	}
	span := s.SpanDuration()
	now := m.now().UTC()
	settled := now.Add(-Settle).Truncate(span)
	var run, wait chsql.TimeRange
	waitIdx := -1
	for i, w := range b.Waiting {
		if !w.To.After(settled) {
			run, waitIdx = w, i
			break
		}
	}
	next := b.Next
	if waitIdx < 0 {
		if !b.Next.After(b.From) {
			if len(b.Waiting) > 0 {
				return s, false, nil // what is left has not settled yet
			}
			s, err := m.update(id, func(x *Summary) error {
				if x.Backfill != nil && x.Backfill.State == BackfillRunning {
					x.Backfill.State, x.Backfill.Ended = BackfillDone, &now
				}
				return nil
			})
			return s, false, err
		}
		from := b.Next.Add(-Chunk)
		if from.Before(b.From) {
			from = b.From
		}
		to := b.Next
		next = from
		if settled.After(from) {
			run = chsql.TimeRange{From: from, To: minTime(to, settled)}
		}
		if to.After(settled) {
			wait = chsql.TimeRange{From: maxTime(from, settled), To: to}
		}
	}
	// Within the look-back of the mark, the events indexed before it, as
	// a roll-up reads (lateStep): the steps add the rest.
	var ierr error
	var refill []chsql.TimeRange
	if !run.From.IsZero() && run.To.After(run.From) {
		var parts []chsql.FillPart
		parts, refill = boundedParts(run, s.lateFloor(s.IndexedTo), s.IndexedTo)
		ierr = m.insert(ctx, s, parts)
	}
	if refused := (*RefusedError)(nil); errors.As(ierr, &refused) {
		// Stopped, not failed: the backfill goes on after a rebuild
		// checks the summary again.
		m.refuse(ctx, s, refused)
		s, err := m.Get(id)
		return s, false, err
	}
	s, err = m.update(id, func(x *Summary) error {
		xb := x.Backfill
		if xb == nil || xb.State != BackfillRunning || !xb.Next.Equal(b.Next) || len(xb.Waiting) != len(b.Waiting) {
			return nil // cancelled or moved on meanwhile
		}
		if ierr != nil {
			xb.State, xb.Error, xb.Ended = BackfillFailed, ierr.Error(), &now
			return nil
		}
		if waitIdx >= 0 {
			xb.Waiting = append(xb.Waiting[:waitIdx:waitIdx], xb.Waiting[waitIdx+1:]...)
		} else {
			xb.Next = next
			if !wait.From.IsZero() && wait.To.After(wait.From) {
				xb.Waiting = append(xb.Waiting, wait)
			}
		}
		if !run.From.IsZero() && run.To.After(run.From) {
			xb.Filled += int64(run.To.Sub(run.From) / time.Second)
			x.Covered = plan.MergeRanges(append(x.Covered, run))
			// What it read with the mark takes the events indexed after
			// it at the next steps, a mark moved meanwhile included: the
			// index times never overlap.
			x.Refill = plan.MergeRanges(append(x.Refill, refill...))
		}
		xb.Done++
		if !xb.Next.After(xb.From) && len(xb.Waiting) == 0 {
			xb.State, xb.Ended = BackfillDone, &now
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if ierr != nil {
		return s, false, fmt.Errorf("filling %s to %s: %w", run.From.Format(time.RFC3339), run.To.Format(time.RFC3339), ierr)
	}
	return s, true, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
