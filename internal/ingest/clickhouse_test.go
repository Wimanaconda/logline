// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: a sourcetype saved through one
// engine is what another lists.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, two := NewStoreOn(st), NewStoreOn(st)
	if err := one.SaveSourcetype(Sourcetype{Name: "app:json", Decoder: "json"}); err != nil {
		t.Fatal(err)
	}
	all, err := two.Sourcetypes()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range all {
		if x.Name == "app:json" && x.Decoder == "json" {
			found = true
		}
	}
	if !found {
		t.Fatalf("on the other engine: %+v", all)
	}
	if inputs, err := two.Inputs(); err != nil || len(inputs) != 0 {
		t.Errorf("inputs: %v %v", err, inputs)
	}
}
