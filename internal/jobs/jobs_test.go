// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/limits"
)

// fakeRun holds every search open until it is finished by the test, and
// records in which order they started.
type fakeRun struct {
	mu      sync.Mutex
	started []string
	finish  map[string]chan any
	begun   chan string
}

func newFake() *fakeRun {
	return &fakeRun{finish: map[string]chan any{}, begun: make(chan string, 64)}
}

func (f *fakeRun) run(ctx context.Context, j *Job) (any, error) {
	ch := make(chan any, 1)
	f.mu.Lock()
	f.started = append(f.started, j.Query)
	f.finish[j.ID] = ch
	f.mu.Unlock()
	f.begun <- j.Query
	select {
	case v := <-ch:
		return v, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (f *fakeRun) done(id string, v any) {
	f.mu.Lock()
	ch := f.finish[id]
	f.mu.Unlock()
	ch <- v
}

func (f *fakeRun) wait(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-f.begun:
		if got != want {
			t.Fatalf("started %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%q did not start", want)
	}
}

// waitAll waits for these searches to start, in any order: jobs started
// by one dispatch run in their own goroutines.
func (f *fakeRun) waitAll(t *testing.T, want ...string) {
	t.Helper()
	seen := map[string]bool{}
	for range want {
		select {
		case got := <-f.begun:
			seen[got] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("started %v, want %v", seen, want)
		}
	}
	for _, w := range want {
		if !seen[w] {
			t.Fatalf("started %v, want %v", seen, want)
		}
	}
}

func (f *fakeRun) idle(t *testing.T) {
	t.Helper()
	select {
	case got := <-f.begun:
		t.Fatalf("%q started, want nothing", got)
	case <-time.After(50 * time.Millisecond):
	}
}

var cancelled = errors.New("cancelled")

func newManager(f *fakeRun, l limits.Limits, now *time.Time) *Manager {
	return New(Config{Limiter: limits.NewLimiter(l), Run: f.run, Cancelled: cancelled, Timeout: time.Minute,
		DefaultTTL: time.Minute, MaxTTL: 2 * time.Minute, PerUser: 4, Total: 6, Now: func() time.Time { return *now }})
}

func state(t *testing.T, m *Manager, id string) Snapshot {
	t.Helper()
	s, ok := m.Get(id)
	if !ok {
		t.Fatalf("job %s is gone", id)
	}
	return s
}

func TestQueueOrderAndCaps(t *testing.T) {
	f := newFake()
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	m := newManager(f, limits.Limits{Concurrency: 2, PerUser: 1, PerAdmin: 2}, &now)
	ann, bob := Owner{User: "ann"}, Owner{User: "bob"}

	// Ann's first runs; her second waits on her cap, and Bob's, submitted
	// after it, is let past it.
	a1, _ := m.Submit(ann, "a1", nil, 0)
	a2, _ := m.Submit(ann, "a2", nil, 0)
	b1, _ := m.Submit(bob, "b1", nil, 0)
	f.waitAll(t, "a1", "b1")
	f.idle(t)
	if s := state(t, m, a2.ID); s.State != Queued || s.QueueAhead != 0 {
		t.Errorf("a2: %+v", s)
	}
	// Bob's second waits on the host cap behind Ann's second.
	b2, _ := m.Submit(bob, "b2", nil, 0)
	if s := state(t, m, b2.ID); s.State != Queued || s.QueueAhead != 1 {
		t.Errorf("b2: %+v", s)
	}
	if st := m.Status(); st.Queued != 2 || st.Running != 2 {
		t.Errorf("status: %+v", st)
	}
	// Ann's first finishes: her second runs. Bob's first finishes: his second.
	f.done(a1.ID, "r1")
	f.wait(t, "a2")
	f.done(b1.ID, "r2")
	f.wait(t, "b2")
	s := state(t, m, a1.ID)
	if s.State != Done || s.Result != "r1" || s.Finished.IsZero() || !s.Expires.Equal(now.Add(time.Minute)) {
		t.Errorf("a1: %+v", s)
	}
	f.done(a2.ID, nil)
	f.done(b2.ID, nil)
	<-a2.Done()
	<-b2.Done()
	if l := m.List("ann"); len(l) != 2 || l[0].ID != a2.ID || l[1].ID != a1.ID {
		t.Errorf("ann's list: %+v", l)
	}
	if l := m.List(""); len(l) != 4 {
		t.Errorf("all: %d", len(l))
	}
	// The results expire together, a minute on.
	now = now.Add(61 * time.Second)
	if l := m.List(""); len(l) != 0 {
		t.Errorf("after expiry: %+v", l)
	}
	if _, ok := m.Get(a1.ID); ok {
		t.Error("expired job still readable")
	}
}

func TestCancelAndDelete(t *testing.T) {
	f := newFake()
	now := time.Now()
	m := newManager(f, limits.Limits{Concurrency: 1, PerUser: 1, PerAdmin: 1}, &now)
	ann := Owner{User: "ann"}
	r1, _ := m.Submit(ann, "running", nil, 0)
	q1, _ := m.Submit(ann, "queued", nil, 0)
	f.wait(t, "running")

	// A queued job cancels at once and frees nothing.
	if s, ok := m.Cancel(q1.ID); !ok || s.State != Cancelled {
		t.Fatalf("cancel queued: %v %+v", ok, s)
	}
	<-q1.Done()
	// A running job's search is cancelled with the cause; the job reads
	// as cancelled, not failed, once the search returns.
	if s, ok := m.Cancel(r1.ID); !ok || s.State != Running {
		t.Fatalf("cancel running: %v %+v", ok, s)
	}
	<-r1.Done()
	if s := state(t, m, r1.ID); s.State != Cancelled || !errors.Is(s.Err, cancelled) {
		t.Errorf("after cancel: %+v", s)
	}
	// Cancelling a finished job changes nothing.
	if s, _ := m.Cancel(r1.ID); s.State != Cancelled {
		t.Errorf("recancel: %+v", s)
	}
	// Delete forgets it; a running one is cancelled first.
	r2, _ := m.Submit(ann, "second", nil, 0)
	f.wait(t, "second")
	if _, ok := m.Delete(r2.ID); !ok {
		t.Fatal("delete")
	}
	<-r2.Done()
	if _, ok := m.Get(r2.ID); ok {
		t.Error("deleted job still readable")
	}
	if _, ok := m.Delete("nope"); ok {
		t.Error("deleted a job that does not exist")
	}
	// Wait returns when the job ends, or when the caller gives up.
	r3, _ := m.Submit(ann, "third", nil, 0)
	f.wait(t, "third")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if s, ok := m.Wait(ctx, r3.ID); !ok || s.State != Running {
		t.Errorf("wait gave up: %v %+v", ok, s)
	}
	go func() { time.Sleep(10 * time.Millisecond); f.done(r3.ID, 3) }()
	if s, ok := m.Wait(context.Background(), r3.ID); !ok || s.State != Done || s.Result != 3 {
		t.Errorf("wait: %v %+v", ok, s)
	}
}

func TestFullAndTTL(t *testing.T) {
	f := newFake()
	now := time.Now()
	m := newManager(f, limits.Limits{Concurrency: 1, PerUser: 1, PerAdmin: 1}, &now)
	ann := Owner{User: "ann"}
	// The TTL is bounded by the maximum.
	j, _ := m.Submit(ann, "first", nil, time.Hour)
	if j.TTL != 2*time.Minute {
		t.Errorf("ttl %v", j.TTL)
	}
	f.wait(t, "first")
	f.done(j.ID, nil)
	<-j.Done()
	// Four held: one finished, three queued or running. A fifth drops the
	// finished one; a sixth has nothing to drop and is refused.
	ids := []string{}
	for _, q := range []string{"b", "c", "d", "e"} {
		x, err := m.Submit(ann, q, nil, 0)
		if err != nil {
			t.Fatalf("submit %s: %v", q, err)
		}
		ids = append(ids, x.ID)
	}
	f.wait(t, "b")
	if _, ok := m.Get(j.ID); ok {
		t.Error("the finished job was kept over the cap")
	}
	_, err := m.Submit(ann, "f", nil, 0)
	var full *FullError
	if !errors.As(err, &full) || full.Scope != "user" || full.Held != 4 || full.Cap != 4 {
		t.Errorf("sixth: %v", err)
	}
	// The host cap counts everyone: Bob fills it and is refused too.
	bob := Owner{User: "bob"}
	m.Submit(bob, "x", nil, 0)
	m.Submit(bob, "y", nil, 0)
	if _, err := m.Submit(bob, "z", nil, 0); !errors.As(err, &full) || full.Scope != "global" {
		t.Errorf("host full: %v", err)
	}
	for _, id := range ids {
		m.Cancel(id)
	}
}

func TestTimeout(t *testing.T) {
	f := newFake()
	now := time.Now()
	m := New(Config{Limiter: limits.NewLimiter(limits.Limits{}), Run: f.run, Cancelled: cancelled, Timeout: 20 * time.Millisecond, Now: func() time.Time { return now }})
	j, _ := m.Submit(Owner{User: "ann"}, "slow", nil, 0)
	f.wait(t, "slow")
	<-j.Done()
	if s := state(t, m, j.ID); s.State != Failed || !errors.Is(s.Err, context.DeadlineExceeded) {
		t.Errorf("timed out: %+v", s)
	}
}

// TestReuse: the newest finished job of the same owner, index list and
// request, young enough and still held, is found; a running job, another
// account, a token's narrower list, an old one or an expired one is not.
func TestReuse(t *testing.T) {
	f := newFake()
	now := time.Now()
	m := newManager(f, limits.Limits{Concurrency: 2, PerUser: 2, PerAdmin: 2}, &now)
	ann := Owner{User: "ann"}
	same := func(req any) bool { return req == "q1" }
	j, _ := m.Submit(ann, "q", "q1", 0)
	f.wait(t, "q")
	if _, ok := m.Reuse(ann, time.Minute, same); ok {
		t.Error("a running job was reused")
	}
	f.done(j.ID, "result")
	<-j.Done()
	if s, ok := m.Reuse(ann, time.Minute, same); !ok || s.ID != j.ID || s.Result != "result" {
		t.Errorf("finished job: %v %v", s.ID, ok)
	}
	if _, ok := m.Reuse(ann, time.Minute, func(req any) bool { return req == "q2" }); ok {
		t.Error("another request matched")
	}
	if _, ok := m.Reuse(Owner{User: "bob"}, time.Minute, same); ok {
		t.Error("another account reused ann's")
	}
	if _, ok := m.Reuse(Owner{User: "ann", Indexes: []string{"web"}}, time.Minute, same); ok {
		t.Error("a token's narrower list reused the whole access's")
	}
	now = now.Add(30 * time.Second)
	if _, ok := m.Reuse(ann, 20*time.Second, same); ok {
		t.Error("an older job than the age was reused")
	}
	now = now.Add(time.Minute) // past the one-minute TTL
	if _, ok := m.Reuse(ann, time.Hour, same); ok {
		t.Error("an expired job was reused")
	}
	if got := m.TTL(0); got != time.Minute {
		t.Errorf("TTL(0) = %v", got)
	}
}

// TestFairQueue: a freed slot goes to the account running the fewest
// searches, not to the oldest job, so Ann's backlog does not keep Bob's
// one job waiting (D135-6).
func TestFairQueue(t *testing.T) {
	f := newFake()
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	m := newManager(f, limits.Limits{Concurrency: 2, PerUser: 2, PerAdmin: 2}, &now)
	ann, bob := Owner{User: "ann"}, Owner{User: "bob"}
	a1, _ := m.Submit(ann, "a1", nil, 0)
	a2, _ := m.Submit(ann, "a2", nil, 0)
	f.waitAll(t, "a1", "a2")
	a3, _ := m.Submit(ann, "a3", nil, 0)
	m.Submit(bob, "b1", nil, 0)
	f.idle(t)
	// Ann runs two, Bob none: the slot is Bob's although a3 is older.
	f.done(a1.ID, nil)
	f.wait(t, "b1")
	f.idle(t)
	// Ann runs one, Bob one: equal, so the oldest, a3.
	f.done(a2.ID, nil)
	f.wait(t, "a3")
	f.done(a3.ID, nil)
	<-a3.Done()
}
