// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"sync"
	"time"
)

// background is the work the server starts that outlives the request
// asking for it: the inbox's notices to a destination, an inbox item's
// change followed to its incidents, an agent's status written to
// _internal, intel builds and removals, mailed notices, dashboard
// reports, a finished job kept in ClickHouse. Close cancels its context and waits for it, so nothing the
// server started writes to its state after it is closed.
type background struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
}

// backgroundWait is how long Close waits for the background work once
// its context is cancelled; each piece honours the context, so this is
// only a bound for one that does not.
const backgroundWait = 10 * time.Second

// goBackground runs f in its own goroutine under the server's
// background context. After Close it does not run at all.
func (s *Server) goBackground(f func(ctx context.Context)) {
	b := &s.bg
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	if b.ctx == nil {
		b.ctx, b.cancel = context.WithCancel(context.Background())
	}
	ctx := b.ctx
	b.wg.Add(1)
	b.mu.Unlock()
	go func() {
		defer b.wg.Done()
		f(ctx)
	}()
}

// waitBackground waits for the background work started so far. Tests
// call it once the requests that start work have returned.
func (s *Server) waitBackground() {
	s.bg.wg.Wait()
}

// closeBackground refuses new background work, cancels what runs, and
// waits for it up to backgroundWait. It reports whether everything
// finished in time.
func (s *Server) closeBackground() bool {
	b := &s.bg
	b.mu.Lock()
	b.closed = true
	cancel := b.cancel
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(done)
	}()
	t := time.NewTimer(backgroundWait)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}
