// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"math"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/selfmetrics"
)

// cpuGauge says how busy the host's CPUs were lately, for the Health
// page's "CPU now": the share of all CPU time that was busy since the
// report before (the page asks every 30 seconds, so that is the last
// half minute), or, on the first report or after a long gap, over a
// short sample taken before the report's own work starts, so the checks
// and queries of the report do not count as the host's load.
type cpuGauge struct {
	mu   sync.Mutex
	read func() (busy, total uint64, ok bool)
	now  func() time.Time
	wait func(time.Duration)

	at          time.Time
	busy, total uint64
	pct         float64
	have        bool // pct is a measured share
}

// The span the gauge reads over: a report within minGap of the last one
// reuses its figure (two viewers a moment apart see the same), one more
// than maxGap after it (or the first) samples for sample first.
const (
	cpuMinGap = 2 * time.Second
	cpuMaxGap = 10 * time.Minute
	cpuSample = 300 * time.Millisecond
)

var hostCPU = &cpuGauge{
	read: func() (uint64, uint64, bool) { return selfmetrics.ReadCPU("") },
	now:  time.Now,
	wait: time.Sleep,
}

// percent is the busy share in percent, rounded to a tenth; false where
// the host's CPU times cannot be read (not Linux, no /proc).
func (g *cpuGauge) percent() (float64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.have && now.Sub(g.at) < cpuMinGap {
		return g.pct, true
	}
	if g.at.IsZero() || now.Sub(g.at) > cpuMaxGap {
		b, t, ok := g.read()
		if !ok {
			return 0, false
		}
		g.at, g.busy, g.total = now, b, t
		g.wait(cpuSample)
		now = g.now()
	}
	b, t, ok := g.read()
	if !ok {
		return 0, false
	}
	db, dt := float64(b)-float64(g.busy), float64(t)-float64(g.total)
	g.at, g.busy, g.total = now, b, t
	if dt <= 0 || db < 0 {
		// No ticks passed, or the counters went back (a different
		// /proc): keep the last figure, or none.
		return g.pct, g.have
	}
	g.pct, g.have = math.Round(1000*db/dt)/10, true
	return g.pct, true
}
