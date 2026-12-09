// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// TestNodeVersions: a record is written once, not again while it is the
// same and fresh, again when it is old or different; every record reads
// back by node; the summary groups the nodes by version and names the
// nodes without one.
func TestNodeVersions(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	a := NodeVersions{Node: "a", Engine: "1.2.0", ClickHouse: "26.8.34.13", Vector: "0.61.0", Roles: FullNode, Seen: now, Via: "engine"}
	if written, err := WriteNodeVersions(st, a); err != nil || !written {
		t.Fatalf("first write: %v %v", written, err)
	}
	a.Seen = now.Add(time.Minute)
	if written, err := WriteNodeVersions(st, a); err != nil || written {
		t.Errorf("the same record a minute later was written: %v %v", written, err)
	}
	a.Seen = now.Add(NodeVersionsRewrite + time.Second)
	if written, err := WriteNodeVersions(st, a); err != nil || !written {
		t.Errorf("an old record was not rewritten: %v %v", written, err)
	}
	b := NodeVersions{Node: "b", Engine: "1.3.0", Roles: FullNode, Seen: now, Via: "engine"}
	if written, err := WriteNodeVersions(st, b); err != nil || !written {
		t.Fatalf("b: %v %v", written, err)
	}
	b.Engine = "1.3.1"
	if written, err := WriteNodeVersions(st, b); err != nil || !written {
		t.Errorf("a changed record was not written: %v %v", written, err)
	}
	if _, err := WriteNodeVersions(st, NodeVersions{}); err == nil {
		t.Error("a record without a node was written")
	}
	got, err := ReadNodeVersions(st)
	if err != nil || len(got) != 2 || got["a"].Engine != "1.2.0" || got["b"].Engine != "1.3.1" || !got["a"].Seen.Equal(a.Seen) {
		t.Fatalf("read: %v %+v", err, got)
	}
	if got["a"].Stale(now.Add(NodeVersionsRewrite+NodeVersionsStale+2*time.Second)) != true || got["a"].Stale(a.Seen.Add(time.Minute)) {
		t.Error("Stale is wrong")
	}

	m := Membership{ID: "x", Name: "t"}
	for _, n := range []Node{{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: 1}, {Name: "b", Addr: "10.0.0.2", Roles: FullNode, KeeperID: 2}, {Name: "w", Addr: "10.0.0.3", Roles: []Role{RoleWitness}, KeeperID: 3}} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	if s := EngineVersions(m, got, nil); s != "1.2.0: a; 1.3.1: b; no record: w" {
		t.Errorf("summary: %q", s)
	}
}

// TestUpgradeRound: none at first; written, updated by two writers in
// turn, read back, removed.
func TestUpgradeRound(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if r, v, err := ReadUpgradeRound(st); err != nil || r != nil || v != state.Absent {
		t.Fatalf("no round: %+v %q %v", r, v, err)
	}
	if err := UpdateUpgradeRound(st, func(*UpgradeRound) {}); err == nil {
		t.Error("an update without a round went through")
	}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	r := UpgradeRound{Target: "1.3.0", From: "1.2.0", StartedBy: "a", Started: now}
	if _, err := WriteUpgradeRound(st, r, state.Absent); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteUpgradeRound(st, r, state.Absent); err == nil {
		t.Error("a second first write went through")
	}
	if err := UpdateUpgradeRound(st, func(r *UpgradeRound) { r.SetBackup(1, RoundBackup{Node: "a", Name: "pre-upgrade-x", At: now}) }); err != nil {
		t.Fatal(err)
	}
	if err := UpdateUpgradeRound(st, func(r *UpgradeRound) {
		r.Nodes = append(r.Nodes, UpgradedNode{Node: "a", From: "1.2.0", At: now.Add(time.Minute)})
	}); err != nil {
		t.Fatal(err)
	}
	got, _, err := ReadUpgradeRound(st)
	if err != nil || got == nil || got.Target != "1.3.0" || !got.Done("a") || got.Done("b") {
		t.Fatalf("read: %+v %v", got, err)
	}
	if b, ok := got.Backup(1); !ok || b.Node != "a" || b.Name != "pre-upgrade-x" {
		t.Errorf("shard 1's backup: %+v %v", b, ok)
	}
	if _, ok := got.Backup(2); ok {
		t.Error("shard 2 has a backup")
	}
	if names := got.DoneNames(); len(names) != 1 || names[0] != "a" {
		t.Errorf("done: %v", names)
	}
	if err := RemoveUpgradeRound(st); err != nil {
		t.Fatal(err)
	}
	if r, _, err := ReadUpgradeRound(st); err != nil || r != nil {
		t.Errorf("after the remove: %+v %v", r, err)
	}
}
