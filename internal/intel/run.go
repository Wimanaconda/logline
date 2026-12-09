// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"errors"
	"time"
)

// SystemActor is who the schedule's refreshes are made by.
const SystemActor = "system"

// tick is how often the schedule looks for a feed that is due.
const tick = 30 * time.Second

// Due are the enabled feeds whose schedule says they are due now: never
// refreshed, or refreshed at least their Every ago (a failure retries
// after a quarter of it, at most an hour later).
func Due(feeds []Feed, now time.Time) []Feed {
	var out []Feed
	for _, f := range feeds {
		if !f.Enabled || f.Kind == KindList && f.Status.Batch > 0 && f.Status.State != "failing" {
			continue
		}
		if f.Status.LastRun.IsZero() {
			out = append(out, f)
			continue
		}
		if f.Every == 0 {
			continue
		}
		wait := time.Duration(f.Every) * time.Second
		if f.Status.State == "failing" {
			wait = min(wait/4, time.Hour)
			if wait < 5*time.Minute {
				wait = 5 * time.Minute
			}
		}
		if !f.Status.LastRun.Add(wait).After(now) {
			out = append(out, f)
		}
	}
	return out
}

// NextRun is when a feed's schedule fetches it next; zero for none.
func NextRun(f Feed) time.Time {
	if !f.Enabled || f.Every == 0 || f.Kind == KindList {
		return time.Time{}
	}
	if f.Status.LastRun.IsZero() {
		return time.Now().UTC()
	}
	return f.Status.LastRun.Add(time.Duration(f.Every) * time.Second)
}

// Run refreshes the feeds on their schedules and rebuilds hourly, so
// expired indicators leave, while leader says this engine leads (a
// single host always does). It returns when ctx ends.
func (m *Manager) Run(ctx context.Context, leader func() bool) {
	t := time.NewTicker(tick)
	defer t.Stop()
	lastLost := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if leader != nil && !leader() {
			continue
		}
		feeds, err := m.Feeds()
		if err != nil {
			m.logger().Warn("intel: the feeds do not read", "err", err.Error())
			continue
		}
		now := m.now()
		// A restored host, or a ClickHouse that lost the table, has the
		// feeds' documents but not their rows: they are fetched again.
		if now.Sub(lastLost) > 10*time.Minute {
			lastLost = now
			for _, f := range m.lost(ctx, feeds) {
				f.Status.LastRun, f.Status.Batch = time.Time{}, 0
				feeds = replaceFeed(feeds, f)
			}
		}
		for _, f := range Due(feeds, now) {
			if ctx.Err() != nil {
				return
			}
			if err := m.begin(f.ID, SystemActor, "fetching"); err != nil {
				continue // a person's refresh is running
			}
			_, err := m.refresh(ctx, f.ID, SystemActor, false)
			m.end(f.ID, err)
			if err != nil {
				m.logger().Warn("intel: a scheduled refresh failed", "feed", f.ID, "err", err.Error())
			}
		}
		if _, err := m.Build(ctx, SystemActor, false); err != nil && !errors.Is(err, ErrNone) {
			m.logger().Warn("intel: the hourly build failed", "err", err.Error())
		}
	}
}

func replaceFeed(feeds []Feed, f Feed) []Feed {
	for i := range feeds {
		if feeds[i].ID == f.ID {
			feeds[i] = f
		}
	}
	return feeds
}

// lost are the enabled feeds whose batch ClickHouse no longer holds.
func (m *Manager) lost(ctx context.Context, feeds []Feed) []Feed {
	n, err := m.first()
	if err != nil {
		return nil
	}
	var out []Feed
	for _, f := range feeds {
		if !f.Enabled || f.Status.Batch == 0 || f.Status.Count == 0 {
			continue
		}
		got, err := batchCount(ctx, n.Client, m.DB, f.ID, f.Status.Batch)
		if err != nil {
			if repl, rerr := m.replicated(ctx, n); rerr == nil {
				if ensureTables(ctx, n.Client, m.DB, repl) == nil {
					out = append(out, f)
				}
			}
			continue
		}
		if got == 0 {
			out = append(out, f)
		}
	}
	return out
}
