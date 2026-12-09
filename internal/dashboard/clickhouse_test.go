// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package dashboard

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: a dashboard saved through one
// engine is read by another on the same state, favorites included.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, two := OpenStore(st), OpenStore(st)
	if _, err := one.Create(Dashboard{ID: "web-traffic", Title: "Web traffic", Owner: "admin"}); err != nil {
		t.Fatal(err)
	}
	d, err := two.Get("web-traffic")
	if err != nil || d.Title != "Web traffic" {
		t.Fatalf("on the other engine: %v %+v", err, d)
	}
	if err := one.SetFavorite("admin", "web-traffic", true); err != nil {
		t.Fatal(err)
	}
	if fav, _ := two.Favorites("admin"); len(fav) != 1 || fav[0] != "web-traffic" {
		t.Errorf("favorites on the other engine: %v", fav)
	}
	if err := two.Delete("web-traffic"); err != nil {
		t.Fatal(err)
	}
	if fav, _ := one.Favorites("admin"); len(fav) != 0 {
		t.Errorf("favorites after a delete on the other engine: %v", fav)
	}
}
