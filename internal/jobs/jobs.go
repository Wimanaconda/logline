// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package jobs runs searches asynchronously: a job is submitted, waits in a
// queue for a slot under the concurrency caps, runs, and keeps its result
// for a while so the client can collect it. The HTTP side (the search
// itself, the result's shape, the error bodies) belongs to the server; this
// package is the queue, the states and the retention.
package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/limits"
)

// State is where a job is in its life.
type State string

const (
	Queued    State = "queued"    // waiting for a slot under the caps
	Running   State = "running"   // its search is running
	Done      State = "done"      // finished; the result is ready
	Failed    State = "failed"    // the search failed; Err says why
	Cancelled State = "cancelled" // cancelled while queued or running
)

// Finished says the job is over, whichever way.
func (s State) Finished() bool { return s == Done || s == Failed || s == Cancelled }

// Owner is the account a job runs as.
type Owner struct {
	User  string
	Admin bool
	Via   string // session or token
	IP    string
	// RequestID is the request that submitted the job; its audit lines
	// carry it so the job's search ties back to who asked for it.
	RequestID string
	// System says the job is the platform's own (a built-in alert), run
	// with every index rather than the owner's.
	System bool
	// JobsCap is how many jobs the owner may hold when its role sets a
	// cap (auth.SearchLimits); 0 takes the manager's PerUser. SearchCap
	// is the owner's cap on running searches the same way.
	JobsCap   int
	SearchCap int
	// Indexes is a token's own index list, narrowing the owner's access
	// when the search runs; nil is the owner's whole access.
	Indexes []string
}

// Job is one asynchronous search.
type Job struct {
	ID    string
	Owner Owner
	// Query is what the limiter and the Health page show.
	Query string
	// Request is the server's search request as submitted, run by Config.Run.
	Request any
	TTL     time.Duration

	mu       sync.Mutex
	state    State
	created  time.Time
	started  time.Time
	finished time.Time
	expires  time.Time
	result   any
	err      error
	cancel   context.CancelCauseFunc
	done     chan struct{}
	// cancelled is set by Cancel so a search that ends with any error
	// after a cancel reads as cancelled, not failed.
	cancelled bool
}

// Snapshot is a job's state at one moment, safe to read without the lock.
type Snapshot struct {
	ID       string
	Owner    Owner
	Query    string
	Request  any
	TTL      time.Duration
	State    State
	Created  time.Time
	Started  time.Time // zero while queued
	Finished time.Time // zero until finished
	Expires  time.Time // zero until finished
	// QueueAhead is how many jobs wait ahead of this one while it is
	// queued, in every account.
	QueueAhead int
	Result     any   // set when Done
	Err        error // set when Failed, or Cancelled while running
}

func (j *Job) snapshot(ahead int) Snapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.snapshotLocked(ahead)
}

func (j *Job) snapshotLocked(ahead int) Snapshot {
	return Snapshot{ID: j.ID, Owner: j.Owner, Query: j.Query, Request: j.Request, TTL: j.TTL, State: j.state, Created: j.created,
		Started: j.started, Finished: j.finished, Expires: j.expires, QueueAhead: ahead, Result: j.result, Err: j.err}
}

// Done is closed when the job finishes.
func (j *Job) Done() <-chan struct{} { return j.done }

// Config sets up a Manager.
type Config struct {
	// Limiter is the one the synchronous searches use, so jobs and
	// requests share the caps.
	Limiter *limits.Limiter
	// Run runs the job's search and returns its result; ctx ends on
	// cancel or timeout, with Cancelled as the cause of a cancel.
	Run func(ctx context.Context, j *Job) (any, error)
	// Cancelled is the cause a cancelled job's context carries, so Run
	// can tell a cancel from a timeout (search.ErrCancelled).
	Cancelled error
	// Timeout bounds one job's search, as the server's does a request's.
	Timeout time.Duration
	// DefaultTTL is how long a finished job keeps its result when the
	// request says nothing; MaxTTL caps what it may ask for.
	DefaultTTL time.Duration
	MaxTTL     time.Duration
	// PerUser is how many jobs an account may hold at once in any state:
	// finished ones are dropped oldest first to make room, and when
	// every one is queued or running a submit is refused. Total is the
	// same for the host.
	PerUser int
	Total   int
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Finished, when set, is told of every job that ends (done, failed
	// or cancelled), in a goroutine of its own, so the server can keep
	// it (docs/JOBS.md, "Kept in ClickHouse").
	Finished func(Snapshot)
}

// Defaults for the retention knobs.
const (
	DefaultTTL = 10 * time.Minute
	MaxTTL     = time.Hour
	PerUser    = 50
	Total      = 1000
)

// Manager holds the jobs and moves them through the queue.
type Manager struct {
	cfg Config

	mu      sync.Mutex
	jobs    map[string]*Job
	order   []*Job // in submission order
	waiting bool   // a goroutine waits for a slot to free
}

// New returns a manager; cfg.Limiter and cfg.Run are required.
func New(cfg Config) *Manager {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultTTL
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = MaxTTL
	}
	if cfg.PerUser <= 0 {
		cfg.PerUser = PerUser
	}
	if cfg.Total <= 0 {
		cfg.Total = Total
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = limits.Defaults().EngineTimeout()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Cancelled == nil {
		cfg.Cancelled = errors.New("job cancelled")
	}
	return &Manager{cfg: cfg, jobs: map[string]*Job{}}
}

// FullError is a submit refused because the account, or the host, holds
// as many jobs as it may.
type FullError struct {
	Scope string // "user" or "global"
	User  string
	Held  int
	Cap   int
}

func (e *FullError) Error() string {
	if e.Scope == "user" {
		return fmt.Sprintf("too many search jobs for %s: %d of %d queued or running; wait for one to finish, or cancel or delete one", e.User, e.Held, e.Cap)
	}
	return fmt.Sprintf("too many search jobs on this server: %d of %d; try again shortly", e.Held, e.Cap)
}

// ErrNotFound is a job that does not exist, or has expired.
var ErrNotFound = errors.New("no such job")

func newID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// TTL is how long a job submitted with ttl keeps its result: 0 is the
// default, more than the maximum is the maximum.
func (m *Manager) TTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		ttl = m.cfg.DefaultTTL
	}
	return min(ttl, m.cfg.MaxTTL)
}

// Submit queues a job for owner. ttl is how long its result is kept once
// it finishes; 0 means the default, more than the maximum is the maximum.
func (m *Manager) Submit(owner Owner, query string, req any, ttl time.Duration) (*Job, error) {
	ttl = m.TTL(ttl)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reapLocked()
	if err := m.makeRoomLocked(owner.User, owner.JobsCap); err != nil {
		return nil, err
	}
	j := &Job{ID: newID(), Owner: owner, Query: query, Request: req, TTL: ttl, state: Queued, created: m.cfg.Now(), done: make(chan struct{})}
	for m.jobs[j.ID] != nil {
		j.ID = newID()
	}
	m.jobs[j.ID] = j
	m.order = append(m.order, j)
	m.dispatchLocked()
	return j, nil
}

// Reuse finds the newest job of user that finished its search
// successfully no longer than maxAge ago (counted from when it was
// submitted), still holds its result, and whose request match accepts
// (D132-8): a result fresh enough to answer instead of a new search. Jobs
// of another account, the platform's own and a token's narrower index
// list never match a request they were not made for: the owner's User and
// Indexes must be the same.
func (m *Manager) Reuse(owner Owner, maxAge time.Duration, match func(req any) bool) (Snapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reapLocked()
	now := m.cfg.Now()
	for i := len(m.order) - 1; i >= 0; i-- {
		j := m.order[i]
		if j.Owner.User != owner.User || j.Owner.System || !slices.Equal(j.Owner.Indexes, owner.Indexes) {
			continue
		}
		snap := j.snapshot(0)
		if snap.State != Done || now.Sub(snap.Created) > maxAge || !now.Before(snap.Expires) {
			continue
		}
		if match(snap.Request) {
			return snap, true
		}
	}
	return Snapshot{}, false
}

// makeRoomLocked drops the oldest finished jobs of user, then of anyone,
// until the caps have room for one more, or refuses. cap is the user's
// own cap on held jobs; 0 takes PerUser.
func (m *Manager) makeRoomLocked(user string, cap int) error {
	if cap <= 0 {
		cap = m.cfg.PerUser
	}
	held := func(u string) (n int) {
		for _, j := range m.order {
			if u == "" || j.Owner.User == u {
				n++
			}
		}
		return n
	}
	for held(user) >= cap {
		if !m.dropOldestFinishedLocked(user) {
			return &FullError{Scope: "user", User: user, Held: held(user), Cap: cap}
		}
	}
	for held("") >= m.cfg.Total {
		if !m.dropOldestFinishedLocked("") {
			return &FullError{Scope: "global", Held: held(""), Cap: m.cfg.Total}
		}
	}
	return nil
}

func (m *Manager) dropOldestFinishedLocked(user string) bool {
	for _, j := range m.order {
		if user != "" && j.Owner.User != user {
			continue
		}
		j.mu.Lock()
		fin := j.state.Finished()
		j.mu.Unlock()
		if fin {
			m.removeLocked(j.ID)
			return true
		}
	}
	return false
}

func (m *Manager) removeLocked(id string) {
	delete(m.jobs, id)
	for i, j := range m.order {
		if j.ID == id {
			m.order = append(m.order[:i], m.order[i+1:]...)
			return
		}
	}
}

// reapLocked drops the finished jobs whose results have expired.
func (m *Manager) reapLocked() {
	now := m.cfg.Now()
	for _, j := range append([]*Job(nil), m.order...) {
		j.mu.Lock()
		gone := j.state.Finished() && !j.expires.After(now)
		j.mu.Unlock()
		if gone {
			m.removeLocked(j.ID)
		}
	}
}

// dispatchLocked starts every queued job that can take a slot. Each free
// slot goes to the account running the fewest searches now (its own and
// its jobs alike), its oldest queued job first, so one account's backlog
// does not keep another's one job waiting (D135-6). A job whose
// account's cap is full is passed over and tried again when a slot frees.
func (m *Manager) dispatchLocked() {
	// Fetched before trying, so a slot freed during the scan still wakes
	// the waiter.
	released := m.cfg.Limiter.Released()
	queued := false
	var q []*Job // queued, in submission order
	for _, j := range m.order {
		j.mu.Lock()
		if j.state == Queued {
			q = append(q, j)
		}
		j.mu.Unlock()
	}
	running := m.cfg.Limiter.Status().ByUser
	full := map[string]bool{} // accounts whose own cap is full
	for len(q) > 0 {
		pick := -1
		for i, j := range q {
			if full[j.Owner.User] {
				continue
			}
			if pick < 0 || running[j.Owner.User] < running[q[pick].Owner.User] {
				pick = i
			}
		}
		if pick < 0 {
			queued = true
			break
		}
		j := q[pick]
		q = append(q[:pick], q[pick+1:]...)
		j.mu.Lock()
		if j.state != Queued {
			j.mu.Unlock()
			continue
		}
		base, cancel := context.WithCancelCause(context.Background())
		slot, err := m.cfg.Limiter.TryAcquire(limits.Search{ID: j.ID, User: j.Owner.User, Admin: j.Owner.Admin, Via: j.Owner.Via, Query: j.Query, Cap: j.Owner.SearchCap}, cancel)
		if err != nil {
			cancel(nil)
			j.mu.Unlock()
			queued = true
			var busy *limits.BusyError
			if errors.As(err, &busy) && busy.Scope == "user" {
				full[j.Owner.User] = true
				continue
			}
			break // the host's cap is full: the rest wait too
		}
		j.state, j.started, j.cancel = Running, m.cfg.Now(), cancel
		j.mu.Unlock()
		running[j.Owner.User]++
		go m.run(j, base, slot)
	}
	if queued && !m.waiting {
		m.waiting = true
		go func() {
			<-released
			m.mu.Lock()
			m.waiting = false
			m.dispatchLocked()
			m.mu.Unlock()
		}()
	}
}

// run runs one job's search and records how it ended.
func (m *Manager) run(j *Job, base context.Context, slot *limits.Slot) {
	ctx, cancelTimeout := context.WithTimeout(base, m.cfg.Timeout)
	res, err := m.cfg.Run(ctx, j)
	cancelTimeout()
	slot.Release()
	j.mu.Lock()
	now := m.cfg.Now()
	j.finished, j.expires = now, now.Add(j.TTL)
	switch {
	case err == nil:
		j.state, j.result = Done, res
	case j.cancelled || errors.Is(context.Cause(base), m.cfg.Cancelled):
		// Cancelled here, or through the limiter (the running-searches
		// endpoint cancels a job's search like any other).
		j.state, j.err = Cancelled, err
	default:
		j.state, j.err = Failed, err
	}
	j.cancel(nil)
	close(j.done)
	snap := j.snapshotLocked(0)
	j.mu.Unlock()
	m.mu.Lock()
	m.dispatchLocked()
	m.mu.Unlock()
	if m.cfg.Finished != nil {
		go m.cfg.Finished(snap)
	}
}

// Replace swaps a finished job's result for another (the server's kept
// copy, without its rows), so a large result need not stay in memory.
func (m *Manager) Replace(id string, result any) bool {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.state != Done {
		return false
	}
	j.result = result
	return true
}

// Get returns a job's snapshot.
func (m *Manager) Get(id string) (Snapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reapLocked()
	j, ok := m.jobs[id]
	if !ok {
		return Snapshot{}, false
	}
	return j.snapshot(m.aheadLocked(j)), true
}

// aheadLocked counts the queued jobs submitted before j.
func (m *Manager) aheadLocked(j *Job) int {
	n := 0
	for _, o := range m.order {
		if o == j {
			break
		}
		o.mu.Lock()
		if o.state == Queued {
			n++
		}
		o.mu.Unlock()
	}
	return n
}

// List returns the jobs, newest first: every account's when user is "",
// else that account's.
func (m *Manager) List(user string) []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reapLocked()
	out := []Snapshot{}
	for i := len(m.order) - 1; i >= 0; i-- {
		if j := m.order[i]; user == "" || j.Owner.User == user {
			out = append(out, j.snapshot(m.aheadLocked(j)))
		}
	}
	return out
}

// Cancel stops a job: a queued one ends at once, a running one's search is
// cancelled and the job ends when the search returns. A finished job is
// left as it is. It reports whether the job exists.
func (m *Manager) Cancel(id string) (Snapshot, bool) {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return Snapshot{}, false
	}
	j.mu.Lock()
	switch j.state {
	case Queued:
		now := m.cfg.Now()
		j.state, j.cancelled, j.finished, j.expires, j.err = Cancelled, true, now, now.Add(j.TTL), m.cfg.Cancelled
		close(j.done)
	case Running:
		j.cancelled = true
		j.cancel(m.cfg.Cancelled)
	}
	j.mu.Unlock()
	return j.snapshot(0), true
}

// Delete cancels a job if it is still going and forgets it.
func (m *Manager) Delete(id string) (Snapshot, bool) {
	snap, ok := m.Cancel(id)
	if !ok {
		return Snapshot{}, false
	}
	m.mu.Lock()
	m.removeLocked(id)
	m.mu.Unlock()
	return snap, true
}

// Wait blocks until the job finishes or ctx ends, and returns the job as
// it then is.
func (m *Manager) Wait(ctx context.Context, id string) (Snapshot, bool) {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return Snapshot{}, false
	}
	select {
	case <-j.done:
	case <-ctx.Done():
	}
	return m.Get(id)
}

// Close cancels every queued and running job and waits, up to wait, for
// the running ones' searches to return: what the engine does on shutdown
// so no query is left running in ClickHouse.
func (m *Manager) Close(wait time.Duration) {
	m.mu.Lock()
	running := []*Job{}
	for _, j := range m.order {
		j.mu.Lock()
		if j.state == Running {
			running = append(running, j)
		}
		j.mu.Unlock()
	}
	ids := make([]string, len(m.order))
	for i, j := range m.order {
		ids[i] = j.ID
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.Cancel(id)
	}
	deadline := time.After(wait)
	for _, j := range running {
		select {
		case <-j.done:
		case <-deadline:
			return
		}
	}
}

// Status counts the jobs by state, for the Health page.
type Status struct {
	Queued  int `json:"queued"`
	Running int `json:"running"`
	Kept    int `json:"kept"` // finished, results still held
}

// Status returns the counts.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reapLocked()
	var st Status
	for _, j := range m.order {
		j.mu.Lock()
		switch j.state {
		case Queued:
			st.Queued++
		case Running:
			st.Running++
		default:
			st.Kept++
		}
		j.mu.Unlock()
	}
	return st
}
