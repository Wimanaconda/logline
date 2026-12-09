// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: settings written by one engine
// are what another reads at open and after a reload.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, err := OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := one.SetPublicURL("https://logs.example.com"); err != nil {
		t.Fatal(err)
	}
	two, err := OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if u := two.PublicURL(); u != "https://logs.example.com" {
		t.Fatalf("on the other engine: %q", u)
	}
	if err := one.SetPublicURL("https://logs2.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := two.Reload(); err != nil {
		t.Fatal(err)
	}
	if u := two.PublicURL(); u != "https://logs2.example.com" {
		t.Fatalf("after a reload: %q", u)
	}
}
