// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// LeaseDocument is the leader lease's name in the state store.
const LeaseDocument = "cluster/leader.json"

// Lease defaults: a leader renews every Renew and is believed for TTL
// after its last renewal, so a dead leader is replaced within TTL.
const (
	LeaseTTL   = 30 * time.Second
	LeaseRenew = 10 * time.Second
)

// leaseDoc is the document: who leads and until when.
type leaseDoc struct {
	Node  string    `json:"node"`
	Until time.Time `json:"until"`
}

// Lease is the leader election the engines on a cluster run: whichever
// engine holds the lease runs the things one engine must run (the
// retention ALTERs, the scheduler, lookup pushes, the nightly backup).
// It is a document written with the store's version check: a holder
// renews its own, another engine takes an expired one, and two engines
// trying at once see each other's write as ErrConflict and one gives up.
type Lease struct {
	Store state.Store
	Node  string        // this engine's node name
	TTL   time.Duration // 0 is LeaseTTL
	Now   func() time.Time

	mu      sync.Mutex
	held    bool
	version string // the version this engine last wrote
}

// Holder is what the lease says, from the store: who leads and whether
// that is still believed at now.
func (l *Lease) Holder() (node string, valid bool, err error) {
	data, _, err := l.Store.Read(LeaseDocument)
	if errors.Is(err, state.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var d leaseDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return "", false, fmt.Errorf("%s: %w", LeaseDocument, err)
	}
	return d.Node, l.now().Before(d.Until), nil
}

// Try takes or renews the lease: true when this engine leads now. A
// lease another engine holds and still has time on is left alone; an
// expired one is taken. A conflict (two engines writing at once) is not
// an error: this engine simply does not lead this round.
func (l *Lease) Try() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	data, version, err := l.Store.Read(LeaseDocument)
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		l.held = false
		return false, err
	}
	expect := state.Absent
	if err == nil {
		var d leaseDoc
		if jerr := json.Unmarshal(data, &d); jerr == nil && d.Node != l.Node && now.Before(d.Until) {
			l.held = false
			return false, nil
		}
		expect = version
	}
	next, err := json.Marshal(leaseDoc{Node: l.Node, Until: now.Add(l.ttl())})
	if err != nil {
		return false, err
	}
	v, err := l.Store.Write(LeaseDocument, next, expect)
	if errors.Is(err, state.ErrConflict) {
		l.held = false
		return false, nil
	}
	if err != nil {
		l.held = false
		return false, err
	}
	l.held, l.version = true, v
	return true, nil
}

// Release gives the lease up when this engine holds it, so the next Try
// on another engine takes it at once (an engine shutting down calls it).
func (l *Lease) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.held {
		return nil
	}
	l.held = false
	_, version, err := l.Store.Read(LeaseDocument)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil
		}
		return err
	}
	if version != l.version {
		return nil // someone else wrote since: not ours to remove
	}
	return l.Store.Remove(LeaseDocument)
}

// Held says whether the last Try left this engine leading. It is what
// the callers between tries read; it does not touch the store.
func (l *Lease) Held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held
}

func (l *Lease) ttl() time.Duration {
	if l.TTL > 0 {
		return l.TTL
	}
	return LeaseTTL
}

func (l *Lease) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}
