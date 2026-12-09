// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/Wimanaconda/logline/internal/hostmem"
)

// The front reads each request into memory before it forwards it: the
// body as sent, unpacked when gzipped, and the events rewritten. Each is
// capped at maxRawBody, but nothing bounded how many requests are held
// at once (#413), so the front keeps a budget of bytes across all its
// inputs. A request takes from it as it reads and builds, in steps of
// leaseStep, and gives it all back when it is answered. A request that
// finds the budget spent is answered 503 "Server is busy" with
// Retry-After, which senders retry: nothing is dropped that a sender
// would not send again. One that alone needs more than the whole budget
// could never fit and is answered 413 instead, as a body over the cap is.
const (
	leaseStep = 1 << 20
	// busyRetry is the Retry-After of the 503, in seconds.
	busyRetry = "2"
	// The default budget: an eighth of the host's memory, between 128
	// and 256 MiB (256 MiB where the size is unknown). A request at the
	// caps takes about 100 MiB (the body, unpacked, rewritten).
	minMemBudget = 128 << 20
	maxMemBudget = 256 << 20
)

// errNoRoom is a read or a buffer the budget had no room for.
var errNoRoom = errors.New("the front holds as many request bytes as its budget allows")

// DefaultMemBudget is the front's budget for the host it runs on.
func DefaultMemBudget() int64 { return memBudgetFor(hostmem.Total()) }

func memBudgetFor(mem int64) int64 {
	if mem <= 0 {
		return maxMemBudget
	}
	return min(max(mem/8, minMemBudget), maxMemBudget)
}

// memBudget is the bytes of request buffers the front may hold at once.
type memBudget struct {
	mu   sync.Mutex
	used int64
	max  int64
}

func newMemBudget(max int64) *memBudget { return &memBudget{max: max} }

// inUse is how many bytes are held now, for the tests.
func (b *memBudget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// lease is one request's share of the budget.
func (b *memBudget) lease() *memLease { return &memLease{b: b} }

type memLease struct {
	b    *memBudget
	held int64 // taken from the budget
	used int64 // what the request holds
}

// grow counts n more bytes held by the request, taking from the budget
// when what it holds passes what it took. False when the budget has no
// room: the request is to be answered and released.
func (l *memLease) grow(n int) bool {
	l.used += int64(n)
	if l.used <= l.held {
		return true
	}
	need := (l.used - l.held + leaseStep - 1) / leaseStep * leaseStep
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	if l.b.used+need > l.b.max {
		return false
	}
	l.b.used += need
	l.held += need
	return true
}

// release gives everything back.
func (l *memLease) release() {
	if l.held == 0 {
		return
	}
	l.b.mu.Lock()
	l.b.used -= l.held
	l.b.mu.Unlock()
	l.held = 0
}

// tooBig reports whether the request alone needs more than the whole
// budget, so waiting would never help.
func (l *memLease) tooBig() bool { return l.used > l.b.max }

// reader counts what is read from r against the lease.
func (l *memLease) reader(r io.Reader) io.Reader { return &leaseReader{r: r, l: l} }

type leaseReader struct {
	r io.Reader
	l *memLease
}

func (lr *leaseReader) Read(p []byte) (int, error) {
	n, err := lr.r.Read(p)
	if n > 0 && !lr.l.grow(n) {
		return n, errNoRoom
	}
	return n, err
}

// noRoom answers a request the budget had no room for: 503 with
// Retry-After when others hold the room, 413 when it alone is too big.
func noRoom(w http.ResponseWriter, l *memLease) {
	if l.tooBig() {
		reply(w, http.StatusRequestEntityTooLarge, "Invalid data format", 6)
		return
	}
	w.Header().Set("Retry-After", busyRetry)
	reply(w, http.StatusServiceUnavailable, "Server is busy", 9)
}
