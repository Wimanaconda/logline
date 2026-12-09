// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"errors"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// The bounds on sign-ins waiting at an identity provider (#413). The
// start endpoints answer anyone, so the OIDC and the SAML tables each
// hold at most MaxFlows flows, and at most MaxFlowsPerClient from one
// client (an address, an IPv6 /64, or an account linking an identity);
// past either the start is refused with ErrTooManyFlows, which the
// server answers 429. Expired flows are swept once a minute, not on
// every start.
const (
	MaxFlows          = 10_000
	MaxFlowsPerClient = 20
	sweepEvery        = time.Minute
	// sweepFull is how soon a full table is swept again, so a start
	// refused for a table full of expired flows is not refused for long,
	// and a flood against a full table does not sweep it every time.
	sweepFull = time.Second
)

// ErrTooManyFlows is a sign-in that could not start because too many
// are waiting at identity providers, from this client or from everyone.
var ErrTooManyFlows = errors.New("too many sign-ins are waiting at the identity provider; try again in a minute")

// FlowClient is the client a sign-in started from counts as, for
// MaxFlowsPerClient: its address, or its /64 for IPv6.
func FlowClient(ip string) string { return auth.SourceKey(ip) }

// LinkClient is the client a link started by an account counts as.
func LinkClient(user string) string { return "link:" + user }

// flowLimit counts one table's pending flows by client. The table's own
// lock covers it.
type flowLimit struct {
	per   map[string]int
	swept time.Time
}

// due reports whether the table should be swept now: once a minute, or
// once a second while it is full.
func (l *flowLimit) due(now time.Time, size int) bool {
	since := now.Sub(l.swept)
	return since >= sweepEvery || (size >= MaxFlows && since >= sweepFull)
}

// admit says whether one more flow from client fits.
func (l *flowLimit) admit(size int, client string) error {
	if size >= MaxFlows {
		return ErrTooManyFlows
	}
	if client != "" && l.per[client] >= MaxFlowsPerClient {
		return ErrTooManyFlows
	}
	return nil
}

func (l *flowLimit) add(client string) {
	if client == "" {
		return
	}
	if l.per == nil {
		l.per = map[string]int{}
	}
	l.per[client]++
}

func (l *flowLimit) remove(client string) {
	if client == "" {
		return
	}
	if l.per[client] <= 1 {
		delete(l.per, client)
		return
	}
	l.per[client]--
}

// sweepLocked drops the expired OIDC flows when a sweep is due. Lock
// held.
func (o *OIDC) sweepLocked(now time.Time) {
	if !o.limit.due(now, len(o.flows)) {
		return
	}
	o.limit.swept = now
	for k, f := range o.flows {
		if now.Sub(f.created) > FlowTTL {
			delete(o.flows, k)
			o.limit.remove(f.client)
		}
	}
}

// Pending is how many OIDC sign-ins are waiting, for the tests and the
// Health page.
func (o *OIDC) Pending() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.flows)
}

// sweepLocked drops the expired SAML flows and logout requests when a
// sweep is due. Lock held.
func (s *SAML) sweepLocked(now time.Time) {
	if !s.limit.due(now, len(s.flows)) {
		return
	}
	s.limit.swept = now
	for k, f := range s.flows {
		if now.Sub(f.created) > FlowTTL {
			delete(s.flows, k)
			s.limit.remove(f.client)
		}
	}
	for k, l := range s.logouts {
		if now.Sub(l.created) > FlowTTL {
			delete(s.logouts, k)
		}
	}
}

// Waiting is how many SAML sign-ins are waiting, for the tests.
func (s *SAML) Waiting() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.flows)
}
