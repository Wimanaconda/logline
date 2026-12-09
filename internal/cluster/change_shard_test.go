// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"strings"
	"testing"
	"time"
)

func threeShards(t *testing.T) Membership {
	t.Helper()
	m := Membership{ID: "c327", Name: "logline"}
	for _, n := range []Node{
		{Name: "a", Addr: "10.0.0.11", Roles: FullNode, KeeperID: 1, Shard: 1},
		{Name: "b", Addr: "10.0.0.12", Roles: FullNode, KeeperID: 2, Shard: 2},
		{Name: "c", Addr: "10.0.0.13", Roles: FullNode, KeeperID: 3, Shard: 3},
		{Name: "w", Addr: "10.0.0.14", Roles: []Role{RoleWitness}, KeeperID: 4},
	} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// TestShardRouting: a shard being removed is listed with no slots, an
// emptied one not at all, and the places _shard_num gives map to the
// membership's numbers across the gap a removed shard leaves.
func TestShardRouting(t *testing.T) {
	m := threeShards(t)
	m.Retiring = []RetiringShard{{Shard: 1, By: "b"}}
	if got := m.ListedShards(); len(got) != 3 {
		t.Fatalf("listed %v", got)
	}
	if got := m.InsertShards(); len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("insert %v", got)
	}
	m.Retiring[0].Emptied = true
	if got := m.ListedShards(); len(got) != 2 || m.ShardAt(1) != 2 || m.PlaceOf(3) != 2 || m.PlaceOf(1) != 0 {
		t.Fatalf("listed %v, at 1 %d, place of 3 %d", got, m.ShardAt(1), m.PlaceOf(3))
	}
	// ClickHouse's slots: hash % 2 over shards 2 and 3.
	for h, want := range map[uint64]int{0: 2, 1: 3, 6: 2, 7: 3} {
		if got := TargetShard(h, m.InsertShards()); got != want {
			t.Fatalf("hash %d -> %d, want %d", h, got, want)
		}
	}
	if err := m.Remove("a"); err != nil || len(m.Retiring) != 0 {
		t.Fatalf("the last node of shard 1 leaves its record: %v %+v", err, m.Retiring)
	}
	if m.NextShard() != 4 {
		t.Fatalf("next shard %d", m.NextShard())
	}
}

// TestPlanRemoveShard: shard 1 of three, its hosts split between 2 and
// 3 by their hashes, the room checked on both; a node short of room
// refuses, as does a run on the shard's own node.
func TestPlanRemoveShard(t *testing.T) {
	m := threeShards(t)
	fit := ReplicaFact{Answering: true}
	f := ChangeFacts{Membership: m, This: "b", Now: time.Now(),
		Keepers:  map[int]KeeperFact{1: {Answering: true}, 2: {Answering: true}, 3: {Answering: true}, 4: {Answering: true}},
		Replicas: map[string]ReplicaFact{"a": fit, "b": fit, "c": fit},
		Shard: &ShardFacts{Shard: 1, Read: "a", Rows: 400, Bytes: 4000, Hosts: []HostFact{{Host: "h0", Hash: 10, Rows: 100}, {Host: "h1", Hash: 11, Rows: 300}},
			Disks: map[string]DiskFact{"b": {Free: 900 << 20, Total: 1 << 30}, "c": {Free: 900 << 20, Total: 1 << 30}}}}
	p, err := PlanChange(f, ActionRemoveShard, "1", "")
	if err != nil || p.Refused() {
		t.Fatalf("%v %+v", err, p.Refusals)
	}
	if p.Move == nil || len(p.Move.Targets) != 2 || p.Move.Targets[0].Rows != 100 || p.Move.Targets[1].Rows != 300 || p.Move.Targets[1].Bytes != 3000 {
		t.Fatalf("move %+v", p.Move)
	}
	if p.Title() != "Remove shard 1 (a)" || p.KeepersBefore != 4 || p.KeepersAfter != 3 {
		t.Fatalf("%s, keepers %d -> %d", p.Title(), p.KeepersBefore, p.KeepersAfter)
	}
	f.Shard.Disks["c"] = DiskFact{Free: 1000, Total: 1 << 30}
	p, _ = PlanChange(f, ActionRemoveShard, "shard-1", "")
	if !p.Refused() || !strings.Contains(p.Refusals[0].Why, "shard 3 cannot hold its share") {
		t.Fatalf("room: %+v", p.Refusals)
	}
	f.This = "a"
	f.Shard.Disks["c"] = DiskFact{Free: 900 << 20, Total: 1 << 30}
	p, _ = PlanChange(f, ActionRemoveShard, "1", "")
	if !p.Refused() || !strings.Contains(p.Refusals[0].Why, "the node this runs on") {
		t.Fatalf("own shard: %+v", p.Refusals)
	}
	if _, err := PlanChange(f, ActionRemoveShard, "x", ""); err == nil {
		t.Fatal("x is not a shard")
	}
}

// TestPlanCancelBundle: the join's reservation, the file on the node
// that made it, and a cancel of an address with none.
func TestPlanCancelBundle(t *testing.T) {
	m := threeShards(t)
	now := time.Now()
	m.Joins = []Join{{Hash: "h", Addr: "10.0.0.20", KeeperID: 5, Shard: 4, Node: "a", Made: now, Expires: now.Add(JoinTTL), File: "/root/join-10-0-0-20.json"}}
	p, err := PlanChange(ChangeFacts{Membership: m, This: "a", Now: now}, ActionCancelBundle, "10.0.0.20", "")
	if err != nil || p.Refused() || p.Bundle.Kind != "new-shard" || !strings.Contains(p.Text(), "Delete /root/join-10-0-0-20.json on a, this node") {
		t.Fatalf("%v %s", err, p.Text())
	}
	if _, err := PlanChange(ChangeFacts{Membership: m, Now: now}, ActionCancelBundle, "10.0.0.21", ""); err == nil || !strings.Contains(err.Error(), "10.0.0.20") {
		t.Fatalf("no bundle: %v", err)
	}
	if _, err := m.CancelJoin("10.0.0.20"); err != nil || len(m.Joins) != 0 {
		t.Fatalf("cancel: %v", err)
	}
}
