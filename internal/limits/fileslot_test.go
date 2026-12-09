// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package limits

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestFileSlots: N holders at once; the next waits, says so once, and
// gets a slot when one is released, or gives up after its wait (D135-8).
func TestFileSlots(t *testing.T) {
	s := FileSlots{Dir: t.TempDir(), N: 2, Wait: 300 * time.Millisecond, Poll: 10 * time.Millisecond}
	ctx := context.Background()
	r1, err := s.Acquire(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.Acquire(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	told := 0
	start := time.Now()
	_, err = s.Acquire(ctx, func() { told++ })
	var busy *SlotsBusyError
	if !errors.As(err, &busy) || busy.N != 2 || told != 1 || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("third with two held: %v, told %d, after %s", err, told, time.Since(start))
	}
	// A slot freed while one waits goes to it.
	go func() { time.Sleep(50 * time.Millisecond); r1() }()
	r3, err := s.Acquire(ctx, nil)
	if err != nil {
		t.Fatalf("after a release: %v", err)
	}
	// A cancelled wait stops at once.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Acquire(cctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	r2()
	r3()
	// No slots configured: nothing to hold.
	if r, err := (FileSlots{Dir: t.TempDir()}).Acquire(ctx, nil); err != nil || r == nil {
		t.Errorf("zero slots: %v", err)
	}
}
