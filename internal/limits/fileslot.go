// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package limits

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// FileSlots are host-wide search slots for processes that are not the
// engine, `logline spl run` first (D135-8): N lock files in a directory,
// one held per search. A lock is the operating system's and goes with the
// process, so a search killed with its terminal frees its slot.
type FileSlots struct {
	Dir  string
	N    int
	Wait time.Duration // how long Acquire waits for a free slot
	// Poll is how often a waiting Acquire tries again (default 250ms).
	Poll time.Duration
}

// SlotsBusyError is an Acquire that waited its time and found none free.
type SlotsBusyError struct {
	N    int
	Wait time.Duration
}

func (e *SlotsBusyError) Error() string {
	return fmt.Sprintf("all %d command-line search slots stayed busy for %s; try again when a search ends", e.N, e.Wait)
}

// Acquire takes a free slot and returns its release. With every slot
// held, it calls waiting once and tries again until Wait passes or ctx
// ends.
func (s FileSlots) Acquire(ctx context.Context, waiting func()) (func(), error) {
	if s.N <= 0 {
		return func() {}, nil
	}
	if err := os.MkdirAll(s.Dir, 0o770); err != nil {
		return nil, err
	}
	ownLikeParent(s.Dir)
	poll := s.Poll
	if poll <= 0 {
		poll = 250 * time.Millisecond
	}
	deadline := time.Now().Add(s.Wait)
	told := false
	for {
		for i := range s.N {
			release, ok, err := tryLock(filepath.Join(s.Dir, fmt.Sprintf("slot-%d.lock", i)))
			if err != nil {
				return nil, err
			}
			if ok {
				return release, nil
			}
		}
		if !time.Now().Before(deadline) {
			return nil, &SlotsBusyError{N: s.N, Wait: s.Wait}
		}
		if !told && waiting != nil {
			waiting()
			told = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}
