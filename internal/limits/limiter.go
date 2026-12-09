// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package limits

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Search describes one running search for the limiter, the Health page and
// cancellation.
type Search struct {
	ID      string    `json:"id"` // the request id, also the ClickHouse query_id
	User    string    `json:"user"`
	Admin   bool      `json:"admin"`
	Via     string    `json:"via,omitempty"` // session or token
	Query   string    `json:"query"`
	Started time.Time `json:"started"`
	// Cap is the account's own cap on running searches when its role sets
	// one (auth.SearchLimits); 0 takes PerUser or PerAdmin.
	Cap int `json:"cap,omitempty"`
}

// Limiter caps how many searches run at once: Concurrency in all, and
// PerUser per account (PerAdmin for an admin, or the search's own Cap
// when its role sets one). An API token counts against the account that
// owns it, since a search is keyed by its user. It also keeps the running
// searches so one can be cancelled by id.
//
// TryAcquire refuses at once when a cap is full, which is what a
// synchronous search wants; Acquire waits for a slot, which is what a
// queue of search jobs wants.
type Limiter struct {
	// RetryAfter is what a refused caller is told to wait.
	RetryAfter time.Duration

	mu       sync.Mutex
	caps     Limits
	running  map[string]*Slot
	perUser  map[string]int
	released chan struct{} // closed, then replaced, whenever a slot frees
}

// NewLimiter returns a limiter with l's caps (Concurrency, PerUser,
// PerAdmin); the defaults fill any that are unset.
func NewLimiter(l Limits) *Limiter {
	return &Limiter{
		RetryAfter: 5 * time.Second,
		caps:       l.WithDefaults(Defaults()),
		running:    map[string]*Slot{},
		perUser:    map[string]int{},
		released:   make(chan struct{}),
	}
}

// Slot is a running search's place under the caps. Release it exactly
// when the search ends; releasing twice is harmless, so a defer next to an
// explicit early release is fine.
type Slot struct {
	Search
	l      *Limiter
	cancel context.CancelCauseFunc
	once   sync.Once
}

// Release gives the slot back.
func (s *Slot) Release() {
	s.once.Do(func() {
		l := s.l
		l.mu.Lock()
		delete(l.running, s.ID)
		if l.perUser[s.User]--; l.perUser[s.User] <= 0 {
			delete(l.perUser, s.User)
		}
		close(l.released)
		l.released = make(chan struct{})
		l.mu.Unlock()
	})
}

// BusyError is a search refused because a cap is full.
type BusyError struct {
	Scope      string // "user" (the account's cap) or "global"
	User       string
	Running    int // searches running in that scope
	Cap        int
	RetryAfter time.Duration
}

func (e *BusyError) Error() string {
	if e.Scope == "user" {
		return fmt.Sprintf("too many searches running for %s: %d of %d; wait for one to finish or cancel it", e.User, e.Running, e.Cap)
	}
	return fmt.Sprintf("too many searches running on this server: %d of %d; try again shortly", e.Running, e.Cap)
}

// userCap is the account's cap: its role's when set, else the admin's or
// the user's.
func (l *Limiter) userCap(s Search) int {
	if s.Cap > 0 {
		return s.Cap
	}
	if s.Admin {
		return l.caps.PerAdmin
	}
	return l.caps.PerUser
}

// tryLocked takes a slot if the caps allow it. l.mu is held.
func (l *Limiter) tryLocked(s Search, cancel context.CancelCauseFunc) (*Slot, *BusyError) {
	if _, dup := l.running[s.ID]; dup || s.ID == "" {
		// Ids are request ids; a duplicate would make one search
		// uncancellable, so refuse it rather than guess.
		return nil, &BusyError{Scope: "global", Running: len(l.running), Cap: l.caps.Concurrency, RetryAfter: l.RetryAfter}
	}
	if n, max := l.perUser[s.User], l.userCap(s); n >= max {
		return nil, &BusyError{Scope: "user", User: s.User, Running: n, Cap: max, RetryAfter: l.RetryAfter}
	}
	if len(l.running) >= l.caps.Concurrency {
		return nil, &BusyError{Scope: "global", Running: len(l.running), Cap: l.caps.Concurrency, RetryAfter: l.RetryAfter}
	}
	if s.Started.IsZero() {
		s.Started = time.Now()
	}
	slot := &Slot{Search: s, l: l, cancel: cancel}
	l.running[s.ID] = slot
	l.perUser[s.User]++
	return slot, nil
}

// TryAcquire takes a slot for s or says which cap is full. cancel, when
// set, is what Cancel calls to stop the search.
func (l *Limiter) TryAcquire(s Search, cancel context.CancelCauseFunc) (*Slot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot, busy := l.tryLocked(s, cancel)
	if busy != nil {
		return nil, busy
	}
	return slot, nil
}

// Acquire waits until s can take a slot, or ctx ends. Waiters are not
// served in order; a queue that needs fairness keeps its own order and
// calls Acquire for the job at its head.
func (l *Limiter) Acquire(ctx context.Context, s Search, cancel context.CancelCauseFunc) (*Slot, error) {
	for {
		l.mu.Lock()
		slot, busy := l.tryLocked(s, cancel)
		wait := l.released
		l.mu.Unlock()
		if busy == nil {
			return slot, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}

// Released returns a channel that closes the next time a slot frees. A
// queue fetches it before trying for a slot, so a release in between
// still wakes it.
func (l *Limiter) Released() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.released
}

// Cancel stops the running search with this id, with cause as the cancel
// cause, and reports whether there was one. The search releases its slot
// itself when it returns.
func (l *Limiter) Cancel(id string, cause error) (Search, bool) {
	l.mu.Lock()
	slot, ok := l.running[id]
	l.mu.Unlock()
	if !ok {
		return Search{}, false
	}
	if slot.cancel != nil {
		slot.cancel(cause)
	}
	return slot.Search, true
}

// Get returns the running search with this id.
func (l *Limiter) Get(id string) (Search, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot, ok := l.running[id]
	if !ok {
		return Search{}, false
	}
	return slot.Search, true
}

// Status is what the Health page shows: what runs, against the caps.
type Status struct {
	Running     int            `json:"running"`
	Concurrency int            `json:"concurrency"`
	PerUser     int            `json:"per_user"`
	PerAdmin    int            `json:"per_admin"`
	ByUser      map[string]int `json:"by_user"`
	Searches    []Search       `json:"searches"` // oldest first
}

// Status returns a snapshot.
func (l *Limiter) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := Status{Running: len(l.running), Concurrency: l.caps.Concurrency, PerUser: l.caps.PerUser, PerAdmin: l.caps.PerAdmin,
		ByUser: map[string]int{}, Searches: []Search{}}
	for u, n := range l.perUser {
		st.ByUser[u] = n
	}
	for _, slot := range l.running {
		st.Searches = append(st.Searches, slot.Search)
	}
	sort.Slice(st.Searches, func(i, j int) bool { return st.Searches[i].Started.Before(st.Searches[j].Started) })
	return st
}
