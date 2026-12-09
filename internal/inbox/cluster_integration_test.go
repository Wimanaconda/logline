// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package inbox

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/state"
)

// clusterDB is the scratch database the test creates and drops.
const clusterDB = "logline_inbox_cas_test"

// enginesOnReplicas opens one inbox per replica of LOGLINE_CH_REPLICAS
// (comma-separated DSNs of the replicas of one cluster with a Keeper),
// each over its own state store on its own replica, as the engines of a
// Logline cluster are; or three over LOGLINE_CH_DSN when that is all
// there is.
func enginesOnReplicas(t *testing.T) []*Store {
	t.Helper()
	var dsns []string
	replicated := false
	if v := os.Getenv("LOGLINE_CH_REPLICAS"); v != "" {
		dsns, replicated = strings.Split(v, ","), true
	} else if v := os.Getenv("LOGLINE_CH_DSN"); v != "" {
		dsns = []string{v, v, v}
	} else {
		t.Skip("LOGLINE_CH_REPLICAS and LOGLINE_CH_DSN not set")
	}
	ctx := context.Background()
	var clients []*ch.Client
	for _, dsn := range dsns {
		c, err := ch.Open(strings.TrimSpace(dsn), "")
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	drop := func() {
		for _, c := range clients {
			_ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+clusterDB+"` SYNC") // best effort: the scratch database
		}
	}
	drop()
	t.Cleanup(drop)
	if replicated {
		for i, c := range clients {
			for _, stmt := range state.StatementsOn(clusterDB, true) {
				stmt = strings.Replace(stmt, "ReplicatedReplacingMergeTree(`version`)",
					fmt.Sprintf("ReplicatedReplacingMergeTree('/clickhouse/tables/logline-inbox-test/%s/documents', 'e%d', `version`)", clusterDB, i), 1)
				if err := c.Exec(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	var out []*Store
	for _, c := range clients {
		st, err := state.OpenClickHouse(ctx, c, clusterDB, 100*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		s, _, _ := openOn(st)
		out = append(out, s)
	}
	return out
}

// #338: changes to one item and to one case from every engine in the
// same instant all stay. Before the store's writes were a
// compare-and-swap, three changes from three nodes kept one.
func TestChangesFromEveryEngine(t *testing.T) {
	engines := enginesOnReplicas(t)
	first := engines[0]
	c := &clock{t: time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)}
	first.Now = c.now
	id := fire(t, first, c, sudo("alice", "web-1")).Created[0]
	cs, err := first.CreateCase(NewCase{Title: "Sudo on web-1", Items: []int64{id}}, "carol")
	if err != nil {
		t.Fatal(err)
	}
	// Every engine sees the item and the case before the changes start.
	deadline := time.Now().Add(10 * time.Second)
	for _, e := range engines {
		for {
			_, ierr := e.Item(id)
			_, cerr := e.Case(cs.ID)
			if ierr == nil && cerr == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("an engine never saw the item or the case: %v %v", ierr, cerr)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	const each = 4
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, e := range engines {
		for j := range each {
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				if _, _, err := e.Change(id, Change{AddTags: []string{fmt.Sprintf("e%d-%d", i, j)}}, "carol"); err != nil {
					t.Errorf("engine %d, item change %d: %v", i, j, err)
				}
			}()
			go func() {
				defer wg.Done()
				<-start
				if _, _, err := e.AddEntry(cs.ID, Entry{Kind: "note", Title: fmt.Sprintf("e%d-%d", i, j), Text: "from every node"}, "carol"); err != nil {
					t.Errorf("engine %d, case entry %d: %v", i, j, err)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	want := each * len(engines)
	deadline = time.Now().Add(10 * time.Second)
	for {
		it, err := first.Item(id)
		if err != nil {
			t.Fatal(err)
		}
		got, err := first.Case(cs.ID)
		if err != nil {
			t.Fatal(err)
		}
		notes := 0
		for _, e := range got.Entries {
			if e.Kind == "note" {
				notes++
			}
		}
		if len(it.Tags) == want && notes == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("kept %d of %d tags (%v) and %d of %d notes", len(it.Tags), want, it.Tags, notes, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
