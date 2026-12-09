// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: the built-in alerts seeded by
// the first engine are what the second lists, and the second does not
// seed again.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, err := OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := one.List()
	if err != nil || len(first) != len(Builtins()) {
		t.Fatalf("seeded: %v %d", err, len(first))
	}
	two, err := OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := two.List()
	if err != nil || len(second) != len(first) {
		t.Fatalf("on the other engine: %v %d", err, len(second))
	}
	if added, err := two.Seed(false); err != nil || len(added) != 0 {
		t.Errorf("a second engine seeded again: %v %v", err, added)
	}
	if states, err := ReadStates(st); err != nil || len(states) != 0 {
		t.Errorf("states before any run: %v %v", err, states)
	}
}
