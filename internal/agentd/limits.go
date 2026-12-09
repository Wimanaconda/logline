// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

// Bucket is a token bucket: Take waits until n tokens are there, refilled
// at rate per second up to one second's worth.
type Bucket struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	last   time.Time
}

// NewBucket makes a full bucket.
func NewBucket(rate int) *Bucket {
	return &Bucket{rate: float64(rate), tokens: float64(rate), last: time.Now()}
}

// SetRate changes the rate, keeping the tokens it has (up to the new cap).
func (b *Bucket) SetRate(rate int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rate = float64(rate)
	if b.tokens > b.rate {
		b.tokens = b.rate
	}
}

// Take waits for n tokens; a request larger than the bucket takes it all
// and waits for the rest, so one big event never blocks for ever. It
// reports whether it had to wait.
func (b *Bucket) Take(ctx context.Context, n int) (bool, error) {
	waited := false
	for {
		b.mu.Lock()
		now := time.Now()
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > b.rate {
			b.tokens = b.rate
		}
		b.last = now
		need := float64(n)
		if need > b.rate {
			need = b.rate
		}
		if b.tokens >= need {
			b.tokens -= float64(n) // may go below zero for a big one; it pays back
			b.mu.Unlock()
			return waited, nil
		}
		wait := time.Duration((need - b.tokens) / b.rate * float64(time.Second))
		b.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		waited = true
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return waited, ctx.Err()
		case <-t.C:
		}
	}
}

// Governor keeps the agent under its CPU and memory budgets: it measures
// the process's CPU time and memory every Every, slows the inputs (Pace)
// when the CPU is over the target, and stops them (Pause) when memory is
// over the hard ceiling.
type Governor struct {
	Every time.Duration

	target  atomic.Value // float64, percent of one core
	softMB  atomic.Int64
	delay   atomic.Int64 // nanoseconds Pace sleeps
	cpu     atomic.Value // float64, the last measure
	memMB   atomic.Value // float64
	over    atomic.Bool  // memory over the hard ceiling
	overFor time.Duration

	// OnStuck is called when memory stays over the hard ceiling for a
	// minute: the agent logs and exits, for its service manager to
	// restart it.
	OnStuck func(mb float64)
}

// NewGovernor makes a governor with the budgets of s.
func NewGovernor(cpuPercent float64, memoryMB int) *Governor {
	g := &Governor{Every: 5 * time.Second}
	g.SetBudgets(cpuPercent, memoryMB)
	g.cpu.Store(0.0)
	g.memMB.Store(0.0)
	return g
}

// SetBudgets changes the CPU target and the memory ceiling; the soft one
// is Go's memory limit.
func (g *Governor) SetBudgets(cpuPercent float64, memoryMB int) {
	g.target.Store(cpuPercent)
	g.softMB.Store(int64(memoryMB))
	debug.SetMemoryLimit(int64(memoryMB) << 20)
}

// hardMB is the ceiling past which reading stops.
func (g *Governor) hardMB() float64 { return float64(g.softMB.Load()) * 2.5 }

// Run measures until ctx ends.
func (g *Governor) Run(ctx context.Context) {
	t := time.NewTicker(g.Every)
	defer t.Stop()
	lastCPU, lastAt := processCPUTime(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now, cpuNow := time.Now(), processCPUTime()
		pct := 0.0
		if wall := now.Sub(lastAt); wall > 0 && cpuNow >= lastCPU {
			pct = float64(cpuNow-lastCPU) / float64(wall) * 100
		}
		lastCPU, lastAt = cpuNow, now
		g.cpu.Store(pct)
		g.adjust(pct)
		mb := memoryMB()
		g.memMB.Store(mb)
		if mb > g.hardMB() {
			if !g.over.Swap(true) {
				debug.FreeOSMemory()
			}
			g.overFor += g.Every
			if g.overFor >= time.Minute && g.OnStuck != nil {
				g.OnStuck(mb)
			}
		} else {
			g.over.Store(false)
			g.overFor = 0
		}
	}
}

// adjust moves the pacing delay toward the CPU target: doubled (plus a
// step) when over it, halved when well under.
func (g *Governor) adjust(pct float64) {
	target, _ := g.target.Load().(float64)
	d := time.Duration(g.delay.Load())
	switch {
	case pct > target:
		d = d*2 + 5*time.Millisecond
		if d > time.Second {
			d = time.Second
		}
	case pct < target*0.6:
		d /= 2
		if d < time.Millisecond {
			d = 0
		}
	}
	g.delay.Store(int64(d))
}

// Pace is what an input calls between chunks of work: it sleeps the
// pacing delay, and waits while memory is over the ceiling.
func (g *Governor) Pace(ctx context.Context) error {
	for g.over.Load() {
		t := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	d := time.Duration(g.delay.Load())
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Throttled says whether a budget is slowing the agent now.
func (g *Governor) Throttled() bool { return g.delay.Load() > 0 || g.over.Load() }

// MemoryOver says whether reading is stopped for memory.
func (g *Governor) MemoryOver() bool { return g.over.Load() }

// Last is the last CPU and memory measure.
func (g *Governor) Last() (cpuPercent, memMB float64) {
	c, _ := g.cpu.Load().(float64)
	m, _ := g.memMB.Load().(float64)
	return c, m
}

var memSample = []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}

// memoryMB is the memory Go has from the OS, less what it has given back:
// close to the resident size, without a system call.
func memoryMB() float64 {
	metrics.Read(memSample)
	total, released := memSample[0].Value.Uint64(), memSample[1].Value.Uint64()
	if released > total {
		released = 0
	}
	return float64(total-released) / (1 << 20)
}

// LimitRuntime sets what the agent asks of Go: one thread for Go code
// (the inputs wait on I/O, not on CPU) unless GOMAXPROCS says otherwise,
// and a garbage collector that runs a little more often to keep the heap
// small.
func LimitRuntime() {
	if envSet("GOMAXPROCS") {
		return
	}
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(50)
}
