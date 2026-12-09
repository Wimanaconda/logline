// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: a table put through one engine
// is read, listed and downloaded on another, and a delete removes both
// documents.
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
	if _, err := one.Put(&Table{Name: "hosts", Fields: []string{"host", "site"}, Rows: [][]string{{"web1", "ams"}}}, "where each host is", "alice"); err != nil {
		t.Fatal(err)
	}
	tab, err := two.Read("hosts")
	if err != nil || len(tab.Rows) != 1 || tab.Rows[0][1] != "ams" {
		t.Fatalf("on the other engine: %v %+v", err, tab)
	}
	if b, err := two.Bytes("hosts"); err != nil || string(b) != "host,site\nweb1,ams\n" {
		t.Fatalf("download on the other engine: %v %q", err, b)
	}
	if err := two.Delete("hosts"); err != nil {
		t.Fatal(err)
	}
	if names, _ := st.List("lookups/"); len(names) != 0 {
		t.Errorf("documents after a delete: %v", names)
	}
	if all, _ := one.List(); len(all) != 0 {
		t.Errorf("list after a delete on the other engine: %v", all)
	}
}
