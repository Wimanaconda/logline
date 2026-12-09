// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// committer takes the positions the engine has acknowledged.
type committer interface {
	Commit(source string, pos any)
}

// item is one event on its way, with where it came from.
type item struct {
	ev     agent.Event
	size   int
	c      committer
	source string
	pos    any
}

// byteSem bounds the bytes waiting in the pipeline, so a burst cannot grow
// the agent's memory: Emit waits for room.
type byteSem struct {
	mu   sync.Mutex
	used int64
	max  int64
	wake chan struct{}
}

func newByteSem(max int64) *byteSem { return &byteSem{max: max, wake: make(chan struct{})} }

func (s *byteSem) acquire(ctx context.Context, n int64) error {
	for {
		s.mu.Lock()
		if s.used == 0 || s.used+n <= s.max {
			s.used += n
			s.mu.Unlock()
			return nil
		}
		w := s.wake
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w:
		}
	}
}

func (s *byteSem) release(n int64) {
	s.mu.Lock()
	s.used -= n
	close(s.wake)
	s.wake = make(chan struct{})
	s.mu.Unlock()
}

// Batch limits: what one request carries at most, and how long the first
// event of a batch waits for others.
const (
	batchEvents  = 1000
	batchBytes   = 1 << 20
	batchLinger  = time.Second
	pipelineHeld = 4 << 20 // bytes waiting to be sent, at most
)

// Sender sends a batch and returns once the engine has it durably.
type Sender interface {
	SendEvents(ctx context.Context, evs []agent.Event) error
}

// Pipeline takes events from the inputs, holds them to the budgets,
// batches them, sends one batch at a time, and commits the positions of a
// batch once it is acknowledged. Nothing is written to disk on the way: a
// batch not acknowledged is sent again, from memory or, after a restart,
// from the sources themselves (D118-3).
type Pipeline struct {
	Log    *slog.Logger
	Sender Sender
	Gov    *Governor
	// OnCertRefused is called when the engine refuses a batch over the
	// client certificate: the agent checks in, which renews an expired
	// one or says it is refused for good.
	OnCertRefused func()

	q      chan item
	sem    *byteSem
	events *Bucket
	bytes  *Bucket

	// blocked is set while sending is refused (the agent was removed);
	// the batch waits until it clears.
	blocked atomic.Bool
	// paused is why the engine asked the agent to wait ("" when it did
	// not): its resource protection holds new events back. The batch
	// waits, as for blocked, until a check-in clears it.
	paused atomic.Value // string
	kick   chan struct{}

	sent, sentBytes, batches, errs, dropped atomic.Int64
	lastErr                                 atomic.Value // string
	// checkinS is the check-in interval, the wait after the engine's
	// firewall refused a batch.
	checkinS atomic.Int64
}

// NewPipeline makes a pipeline with the throughput budgets of s.
func NewPipeline(log *slog.Logger, sender Sender, gov *Governor, s agent.Settings) *Pipeline {
	s = s.WithDefaults()
	p := &Pipeline{Log: log, Sender: sender, Gov: gov, q: make(chan item, 8192), sem: newByteSem(pipelineHeld),
		events: NewBucket(s.EventsPerSec), bytes: NewBucket(s.BytesPerSec), kick: make(chan struct{}, 1)}
	p.lastErr.Store("")
	p.paused.Store("")
	p.checkinS.Store(int64(s.CheckinSeconds))
	return p
}

// Pause holds sending while the engine asks it to (reason not ""), and
// lets it go on when reason is "". It says whether that changed.
func (p *Pipeline) Pause(reason string) bool {
	prev, _ := p.paused.Swap(reason).(string)
	if prev != "" && reason == "" {
		p.Kick()
	}
	return prev != reason && (prev == "" || reason == "")
}

// Paused is why the engine asked the agent to wait, "" when it did not.
func (p *Pipeline) Paused() string {
	s, _ := p.paused.Load().(string)
	return s
}

// SetBudgets changes the throughput budgets.
func (p *Pipeline) SetBudgets(s agent.Settings) {
	s = s.WithDefaults()
	p.checkinS.Store(int64(s.CheckinSeconds))
	p.events.SetRate(s.EventsPerSec)
	p.bytes.SetRate(s.BytesPerSec)
}

// Emit hands one event to the pipeline, waiting for the budgets and for
// room; it returns only with the event queued or ctx done.
func (p *Pipeline) Emit(ctx context.Context, it item) error {
	if it.size == 0 {
		it.size = len(it.ev.Raw) + 64
	}
	if _, err := p.events.Take(ctx, 1); err != nil {
		return err
	}
	if _, err := p.bytes.Take(ctx, it.size); err != nil {
		return err
	}
	if err := p.sem.acquire(ctx, int64(it.size)); err != nil {
		return err
	}
	select {
	case p.q <- it:
		return nil
	case <-ctx.Done():
		p.sem.release(int64(it.size))
		return ctx.Err()
	}
}

// Block stops sending (true) or lets it go on (false).
func (p *Pipeline) Block(b bool) {
	p.blocked.Store(b)
	if !b {
		p.Kick()
	}
}

// Kick ends a wait between retries at once (after a check-in that says
// the engine is back).
func (p *Pipeline) Kick() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// Run batches and sends until ctx ends.
func (p *Pipeline) Run(ctx context.Context) {
	for {
		var batch []item
		select {
		case <-ctx.Done():
			return
		case it := <-p.q:
			batch = append(batch, it)
		}
		size := batch[0].size
		linger := time.NewTimer(batchLinger)
	fill:
		for len(batch) < batchEvents && size < batchBytes {
			select {
			case it := <-p.q:
				batch = append(batch, it)
				size += it.size
			case <-linger.C:
				break fill
			case <-ctx.Done():
				linger.Stop()
				return
			}
		}
		linger.Stop()
		if !p.deliver(ctx, batch) {
			return
		}
		p.commit(batch)
		var held int64
		for _, it := range batch {
			held += int64(it.size)
		}
		p.sem.release(held)
	}
}

// deliver sends a batch until it is acknowledged or ctx ends: errors are
// retried with backoff (a second, doubling to a minute, with jitter); a
// batch the engine calls invalid is split, and a single event it refuses
// three times is given up and counted.
func (p *Pipeline) deliver(ctx context.Context, batch []item) bool {
	evs := make([]agent.Event, len(batch))
	for i, it := range batch {
		evs[i] = it.ev
	}
	return p.deliverEvents(ctx, evs, 0)
}

func (p *Pipeline) deliverEvents(ctx context.Context, evs []agent.Event, depth int) bool {
	backoff := time.Second
	invalid := 0
	for {
		for p.blocked.Load() || p.Paused() != "" {
			if !p.sleep(ctx, time.Minute) {
				return false
			}
		}
		err := p.Sender.SendEvents(ctx, evs)
		if err == nil {
			var b int64
			for _, e := range evs {
				b += int64(len(e.Raw))
			}
			p.sent.Add(int64(len(evs)))
			p.sentBytes.Add(b)
			p.batches.Add(1)
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		p.errs.Add(1)
		p.lastErr.Store(err.Error())
		var se *SendError
		if errors.As(err, &se) {
			switch se.Kind {
			case "too_large", "invalid":
				if len(evs) > 1 && depth < 20 {
					half := len(evs) / 2
					return p.deliverEvents(ctx, evs[:half], depth+1) && p.deliverEvents(ctx, evs[half:], depth+1)
				}
				invalid++
				if invalid >= 3 {
					p.dropped.Add(int64(len(evs)))
					p.Log.Warn("an event the engine refuses three times is given up", "input", evs[0].Input, "err", err.Error())
					return true
				}
			case "revoked":
				p.Block(true)
				continue
			case "certificate":
				if p.OnCertRefused != nil {
					p.OnCertRefused()
				}
			case "firewall":
				// The engine's firewall refuses the address: the check-in
				// logs it; sending waits the check-in interval, not a
				// tight loop.
				backoff = max(backoff, time.Duration(p.checkinS.Load())*time.Second)
			}
			if se.RetryAfter > backoff {
				backoff = se.RetryAfter
			}
		}
		p.Log.Warn("sending failed; retrying", "events", len(evs), "in", backoff.Round(time.Second).String(), "err", err.Error())
		if !p.sleep(ctx, backoff+time.Duration(rand.Int64N(int64(backoff/4)+1))) {
			return false
		}
		backoff *= 2
		if backoff > time.Minute {
			backoff = time.Minute
		}
	}
}

func (p *Pipeline) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	case <-p.kick:
		return true
	}
}

// commit hands each source its last position in the batch.
func (p *Pipeline) commit(batch []item) {
	type key struct {
		c      committer
		source string
	}
	last := map[key]any{}
	var order []key
	for _, it := range batch {
		if it.c == nil {
			continue
		}
		k := key{it.c, it.source}
		if _, ok := last[k]; !ok {
			order = append(order, k)
		}
		last[k] = it.pos
	}
	for _, k := range order {
		k.c.Commit(k.source, last[k])
	}
}

// Counters are the pipeline's totals for the status.
func (p *Pipeline) Counters() (sent, bytes, batches, errs, dropped int64, lastErr string) {
	le, _ := p.lastErr.Load().(string)
	return p.sent.Load(), p.sentBytes.Load(), p.batches.Load(), p.errs.Load(), p.dropped.Load(), le
}

// Held is the bytes waiting to be sent.
func (p *Pipeline) Held() int64 {
	p.sem.mu.Lock()
	defer p.sem.mu.Unlock()
	return p.sem.used
}
