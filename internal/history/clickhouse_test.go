// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The store on the ClickHouse backend: a search recorded through one
// engine is in the account's history on another, and clearing it
// removes the document.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, two := OpenStore(st), OpenStore(st)
	if _, err := one.Record("alice", Entry{Query: "index=web status=500", Earliest: "-1h", Latest: "now"}); err != nil {
		t.Fatal(err)
	}
	list, err := two.List("alice")
	if err != nil || len(list) != 1 || list[0].Query != "index=web status=500" {
		t.Fatalf("on the other engine: %v %+v", err, list)
	}
	if err := two.Clear("alice"); err != nil {
		t.Fatal(err)
	}
	if names, _ := st.List("history/"); len(names) != 0 {
		t.Errorf("documents after clearing: %v", names)
	}
}
