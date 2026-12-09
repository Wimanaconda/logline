// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: the policy seeded by one engine
// is read by another, a change on one is the policy on the other, and
// the version the reconciler watches moves with it.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, err := OpenStore(st)
	if err != nil {
		t.Fatal(err)
	}
	two, err := OpenStore(st)
	if err != nil {
		t.Fatal(err)
	}
	p, err := two.Policy()
	if err != nil || p.Indexes["_metrics"] != MetricsDefaultDays {
		t.Fatalf("seeded policy on the other engine: %v %+v", err, p)
	}
	before := two.Version()
	want, err := one.Set(Default, 90)
	if err != nil {
		t.Fatal(err)
	}
	got, err := two.Policy()
	if err != nil || got.Hash() != want.Hash() {
		t.Fatalf("after a change on the other engine: %v %+v", err, got)
	}
	if two.Version() == before || two.Version() == "" {
		t.Errorf("the version did not move: %q then %q", before, two.Version())
	}
	if s, err := ReadState(st); err != nil || s.Hash != "" {
		t.Errorf("state before any apply: %v %+v", err, s)
	}
}
