// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package limits

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func caps(global, user, admin int) Limits {
	return Limits{Concurrency: global, PerUser: user, PerAdmin: admin}
}

func search(id, user string, admin bool) Search {
	return Search{ID: id, User: user, Admin: admin, Query: "index=web"}
}

func TestLimiterCaps(t *testing.T) {
	l := NewLimiter(caps(4, 2, 3))
	a1, err := l.TryAcquire(search("a1", "alice", false), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.TryAcquire(search("a2", "alice", false), nil); err != nil {
		t.Fatal(err)
	}
	// alice is at her cap of 2.
	_, err = l.TryAcquire(search("a3", "alice", false), nil)
	var busy *BusyError
	if !errors.As(err, &busy) || busy.Scope != "user" || busy.Running != 2 || busy.Cap != 2 || busy.RetryAfter != 5*time.Second {
		t.Fatalf("alice's third: %v", err)
	}
	// An admin gets a higher per-account cap.
	for i := 1; i <= 2; i++ {
		if _, err := l.TryAcquire(search(fmt.Sprint("r", i), "root", true), nil); err != nil {
			t.Fatalf("admin search %d: %v", i, err)
		}
	}
	// The host is full now (4), so even the admin's third is refused, by
	// the global cap.
	_, err = l.TryAcquire(search("r3", "root", true), nil)
	if !errors.As(err, &busy) || busy.Scope != "global" || busy.Running != 4 || busy.Cap != 4 {
		t.Fatalf("over the global cap: %v", err)
	}
	// Releasing one frees a slot, and releasing twice frees only one.
	a1.Release()
	a1.Release()
	if st := l.Status(); st.Running != 3 || st.ByUser["alice"] != 1 {
		t.Fatalf("after release: %+v", st)
	}
	if _, err := l.TryAcquire(search("r3", "root", true), nil); err != nil {
		t.Fatalf("admin's third after a release: %v", err)
	}
	if _, err := l.TryAcquire(search("r4", "root", true), nil); !errors.As(err, &busy) {
		t.Fatalf("full again: %v", err)
	}
	// Duplicate ids are refused, so every running search can be cancelled.
	if _, err := l.TryAcquire(search("r3", "bob", false), nil); err == nil {
		t.Fatal("a duplicate id was admitted")
	}
}

func TestLimiterReleaseOnPanic(t *testing.T) {
	l := NewLimiter(caps(1, 1, 1))
	run := func() {
		slot, err := l.TryAcquire(search("p1", "alice", false), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer slot.Release()
		panic("the search blew up")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected the panic")
			}
		}()
		run()
	}()
	if st := l.Status(); st.Running != 0 || len(st.ByUser) != 0 {
		t.Fatalf("a panic leaked the slot: %+v", st)
	}
	if _, err := l.TryAcquire(search("p2", "alice", false), nil); err != nil {
		t.Fatalf("after the panic: %v", err)
	}
}

func TestLimiterReleaseOnEveryReturn(t *testing.T) {
	l := NewLimiter(caps(1, 1, 1))
	// A search that fails, one cancelled through the limiter, and one
	// that succeeds all give their slot back.
	work := func(id string, fail bool) (err error) {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		slot, err := l.TryAcquire(search(id, "alice", false), cancel)
		if err != nil {
			return err
		}
		defer slot.Release()
		if fail {
			return errors.New("ClickHouse said no")
		}
		if id == "cancelled" {
			l.Cancel(id, errors.New("stop"))
			<-ctx.Done()
			return context.Cause(ctx)
		}
		return nil
	}
	for _, c := range []struct {
		id   string
		fail bool
	}{{"ok", false}, {"failed", true}, {"cancelled", false}, {"ok2", false}} {
		err := work(c.id, c.fail)
		if c.id == "ok" || c.id == "ok2" {
			if err != nil {
				t.Fatalf("%s: %v", c.id, err)
			}
		}
		if st := l.Status(); st.Running != 0 {
			t.Fatalf("%s leaked its slot: %+v", c.id, st)
		}
	}
}

func TestLimiterCancel(t *testing.T) {
	l := NewLimiter(caps(2, 2, 2))
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	slot, _ := l.TryAcquire(search("c1", "alice", false), cancel)
	defer slot.Release()
	stopped := errors.New("cancelled by admin")
	got, ok := l.Cancel("c1", stopped)
	if !ok || got.User != "alice" {
		t.Fatalf("cancel: %v %+v", ok, got)
	}
	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), stopped) {
		t.Errorf("cause = %v", context.Cause(ctx))
	}
	if _, ok := l.Cancel("nope", stopped); ok {
		t.Error("cancelled a search that does not exist")
	}
}

// Acquire waits for a slot, which a queue of search jobs builds on.
func TestLimiterAcquireWaits(t *testing.T) {
	l := NewLimiter(caps(1, 1, 1))
	first, _ := l.TryAcquire(search("q1", "alice", false), nil)
	got := make(chan error, 1)
	go func() {
		slot, err := l.Acquire(context.Background(), search("q2", "bob", false), nil)
		if err == nil {
			slot.Release()
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("Acquire did not wait: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	first.Release()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Acquire did not wake up when a slot freed")
	}
	// A waiter whose context ends gives up.
	hold, _ := l.TryAcquire(search("q3", "alice", false), nil)
	defer hold.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(ctx, search("q4", "bob", false), nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Acquire with an expired context: %v", err)
	}
}

func TestLimiterConcurrent(t *testing.T) {
	l := NewLimiter(caps(5, 5, 5))
	var wg sync.WaitGroup
	var mu sync.Mutex
	maxSeen := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			slot, err := l.Acquire(context.Background(), search(fmt.Sprint("s", i), fmt.Sprint("u", i%10), false), nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer slot.Release()
			mu.Lock()
			if n := l.Status().Running; n > maxSeen {
				maxSeen = n
			}
			mu.Unlock()
			time.Sleep(time.Millisecond)
		}(i)
	}
	wg.Wait()
	if maxSeen > 5 {
		t.Errorf("%d ran at once, cap 5", maxSeen)
	}
	if st := l.Status(); st.Running != 0 {
		t.Errorf("leaked: %+v", st)
	}
}
