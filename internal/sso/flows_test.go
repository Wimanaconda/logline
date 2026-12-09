// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

// TestSAMLFlowCaps: the 10,001st waiting sign-in is refused, one client
// holds at most 20, and the sweep frees what expired (F-DS-2).
func TestSAMLFlowCaps(t *testing.T) {
	idp := ssotest.NewSAML(t)
	p := idp.Provider()
	s := sso.NewSAML()
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	// One client: twenty, then refused; another client still starts.
	client := sso.FlowClient("2001:db8:5:6::1")
	for i := range sso.MaxFlowsPerClient {
		if _, _, err := s.BeginFrom(p, endpoints, false, client); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("2001:db8:5:6:ffff::2")); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Errorf("the same /64 past its cap: %v", err)
	}
	if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("192.0.2.1")); err != nil {
		t.Errorf("another client: %v", err)
	}
	// Finishing a flow, even badly, gives its slot back.
	_, state, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("192.0.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	for range sso.MaxFlowsPerClient - 1 {
		if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("192.0.2.2")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("192.0.2.2")); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Fatalf("past the cap: %v", err)
	}
	s.Complete(p, state, state, "not a response") // best effort: only the slot it frees matters
	if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("192.0.2.2")); err != nil {
		t.Errorf("after a flow finished: %v", err)
	}

	// Everyone together: the table fills at MaxFlows.
	for i := s.Waiting(); i < sso.MaxFlows; i++ {
		if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("198.51.100.1")); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Errorf("start %d: %v", sso.MaxFlows+1, err)
	}
	if n := s.Waiting(); n != sso.MaxFlows {
		t.Errorf("%d flows waiting", n)
	}
	// Once they expire, the sweep makes room.
	now = now.Add(sso.FlowTTL + 2*time.Minute)
	if _, _, err := s.BeginFrom(p, endpoints, false, sso.FlowClient("198.51.100.1")); err != nil {
		t.Errorf("after the flows expired: %v", err)
	}
	if n := s.Waiting(); n != 1 {
		t.Errorf("%d flows after the sweep", n)
	}
}

// TestOIDCFlowCaps: the OIDC table holds the same caps, and refuses
// before asking the issuer anything.
func TestOIDCFlowCaps(t *testing.T) {
	idp := ssotest.New(t)
	p := idp.Provider()
	o := sso.NewOIDC()
	ctx := context.Background()
	for i := range sso.MaxFlowsPerClient {
		if _, _, err := o.BeginFrom(ctx, p, redirect, false, sso.FlowClient("192.0.2.9")); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, _, err := o.BeginFrom(ctx, p, redirect, false, sso.FlowClient("192.0.2.9")); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Errorf("past the per-client cap: %v", err)
	}
	for i := o.Pending(); i < sso.MaxFlows; i++ {
		if _, _, err := o.Begin(ctx, p, redirect, false); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, _, err := o.Begin(ctx, p, redirect, false); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Errorf("start %d: %v", sso.MaxFlows+1, err)
	}
	// A refused start costs the issuer nothing: one that is down still
	// answers the cap.
	down := p
	down.Issuer = "http://127.0.0.1:1/never"
	if _, _, err := o.Begin(ctx, down, redirect, false); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Errorf("a full table asked the issuer: %v", err)
	}
	// A link counts against the account that asked for it.
	o2 := sso.NewOIDC()
	for range sso.MaxFlowsPerClient {
		if _, _, err := o2.BeginLink(ctx, p, redirect, "jdoe"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := o2.BeginLink(ctx, p, redirect, "jdoe"); !errors.Is(err, sso.ErrTooManyFlows) {
		t.Errorf("links past the cap: %v", err)
	}
	if _, _, err := o2.BeginLink(ctx, p, redirect, "other"); err != nil {
		t.Errorf("another account's link: %v", err)
	}
}
