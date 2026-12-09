// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// The lines about refusals in index=_internal (D-FW-15): at most one
// per scope and address a minute, carrying how many refusals it stands
// for, and at most MaxLinesPerMinute an engine; past that one line a
// minute says how many more addresses were refused. A scan of
// thousands of addresses cannot flood the index, and one line per
// address still answers "was 203.0.113.7 refused at 10:02".

// MaxLinesPerMinute is the most refusal lines an engine writes a
// minute.
const MaxLinesPerMinute = 100

type lineKey struct {
	scope string
	addr  netip.Addr
	would bool
}

type denyLog struct {
	mu      sync.Mutex
	logger  *slog.Logger
	node    string
	window  time.Time
	lines   int
	more    map[netip.Addr]bool // addresses refused past the cap this minute
	last    map[lineKey]time.Time
	pending map[lineKey]int64 // refusals since the key's last line
}

func newDenyLog(logger *slog.Logger, node string) *denyLog {
	return &denyLog{logger: logger, node: node, more: map[netip.Addr]bool{}, last: map[lineKey]time.Time{}, pending: map[lineKey]int64{}}
}

// note records a refusal (or, would, a monitored one) and writes its
// line when the limits allow.
func (l *denyLog) note(scope string, a netip.Addr, would bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	k := lineKey{scope, a, would}
	l.pending[k]++
	if t, ok := l.last[k]; ok && now.Sub(t) < time.Minute {
		return
	}
	if l.lines >= MaxLinesPerMinute {
		l.more[a] = true
		return
	}
	n := l.pending[k]
	delete(l.pending, k)
	l.last[k] = now
	l.lines++
	if would {
		l.logger.Info("firewall: would refuse", "scope", scope, "address", a.String(), "count", n, "node", l.node)
		return
	}
	l.logger.Warn("firewall: refused", "scope", scope, "address", a.String(), "count", n, "node", l.node)
}

// tick ends the minute when it is over, from the guard's loop, so the
// line about the addresses past the cap comes without waiting for the
// next refusal.
func (l *denyLog) tick(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
}

func (l *denyLog) roll(now time.Time) {
	if now.Sub(l.window) < time.Minute {
		return
	}
	if len(l.more) > 0 {
		// The lines reached their limit; the counts in index=_metrics
		// have every refusal.
		l.logger.Warn(fmt.Sprintf("firewall: refused %d more addresses", len(l.more)), "count", len(l.more), "node", l.node)
	}
	l.window, l.lines = now, 0
	l.more = map[netip.Addr]bool{}
	// A key's last line is kept ten minutes, so a refusal that comes back
	// within them carries the count since; one that does not is
	// forgotten (its refusals are in index=_metrics).
	for k, t := range l.last {
		if now.Sub(t) >= 10*time.Minute {
			delete(l.last, k)
			delete(l.pending, k)
		}
	}
	// A key refused only past the cap has no line yet; its count goes
	// with its next line. The map is bounded for a scan that never ends.
	if len(l.pending) > 4*MaxPeersInMemory {
		l.pending = map[lineKey]int64{}
	}
}
