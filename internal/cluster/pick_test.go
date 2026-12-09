// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestPicker(t *testing.T) {
	state := map[string]ReplicaHealth{"a": {OK: true}, "b": {OK: true}, "c": {OK: true}}
	opened := []string{}
	p := &Picker{Local: Replica{Node: "a", Local: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open: func(n Node) (Replica, error) {
			if n.Name == "bad" {
				return Replica{}, errors.New("no CA")
			}
			opened = append(opened, n.Name)
			return Replica{}, nil
		},
		Probe: func(ctx context.Context, r Replica) ReplicaHealth { return state[r.Node] }}
	m := Membership{ID: NewID(), Name: "logline"}
	for i, name := range []string{"a", "b", "c", "bad"} {
		if err := m.Add(Node{Name: name, Addr: "10.0.0." + string(rune('1'+i)), Roles: FullNode, KeeperID: i + 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Add(Node{Name: "w", Addr: "10.0.0.9", Roles: []Role{RoleWitness}, KeeperID: 5}); err != nil {
		t.Fatal(err)
	}
	p.SetMembership(m)
	if got := strings.Join(opened, ","); got != "b,c" {
		t.Fatalf("opened %s: the local node and the witness are not remotes, a node that fails to open is left out", got)
	}
	if p.Sharded() {
		t.Error("one shard reads as sharded")
	}
	// Before any probe the local replica is picked.
	if r := p.Pick(); r.Node != "a" {
		t.Errorf("unprobed pick %s", r.Node)
	}
	ctx := context.Background()
	p.ProbeAll(ctx)
	if r := p.Pick(); r.Node != "a" || !r.Local {
		t.Errorf("healthy local pick %s", r.Node)
	}
	// The local replica falls behind: the others take turns.
	state["a"] = ReplicaHealth{OK: true, Delay: LagMax + 1}
	p.ProbeAll(ctx)
	got := []string{p.Pick().Node, p.Pick().Node, p.Pick().Node}
	if strings.Join(got, ",") != "b,c,b" {
		t.Errorf("round robin %v", got)
	}
	// One remote is behind too: the other alone.
	state["c"] = ReplicaHealth{OK: true, Delay: 10}
	state["b"] = ReplicaHealth{OK: true, Delay: 2}
	p.ProbeAll(ctx)
	if r := p.Pick(); r.Node != "b" {
		t.Errorf("the fittest remote: %s", r.Node)
	}
	// Read-only and unreachable remotes are out; with none fit the
	// local one is picked, so the error is ClickHouse's own.
	state["b"] = ReplicaHealth{OK: true, ReadOnly: true}
	state["c"] = ReplicaHealth{Error: "connection refused"}
	p.ProbeAll(ctx)
	if r := p.Pick(); r.Node != "a" {
		t.Errorf("none fit: %s", r.Node)
	}
	h := p.Health()
	if len(h) != 3 || h[0].Node != "a" || !h[0].Local || h[1].Node != "b" || !h[1].ReadOnly || h[2].Error != "connection refused" || h[2].Checked.IsZero() {
		t.Errorf("health %+v", h)
	}
	if r, ok := p.Find("c"); !ok || r.Node != "c" || r.Local {
		t.Errorf("find c: %v %+v", ok, r)
	}
	if _, ok := p.Find("nope"); ok {
		t.Error("found a node that is not there")
	}
	// A node leaves: its replica and health go.
	m.Nodes = m.Nodes[:2]
	p.SetMembership(m)
	if h := p.Health(); len(h) != 2 || h[1].Node != "b" {
		t.Errorf("after the leave %+v", h)
	}
	if _, ok := p.Find("c"); ok {
		t.Error("a node that left is still found")
	}
	// Without Open, searches stay local whatever the membership.
	q := &Picker{Local: Replica{Node: "a", Local: true}}
	q.SetMembership(m)
	if h := q.Health(); len(h) != 1 {
		t.Errorf("no Open: %+v", h)
	}
}

func TestAsInt(t *testing.T) {
	for v, want := range map[any]int64{float64(3): 3, int64(4): 4, "5": 5, uint64(6): 6, "x": 0, true: 0} {
		if got := asInt(v); got != want {
			t.Errorf("asInt(%v) = %d", v, got)
		}
	}
}

func TestShardPicks(t *testing.T) {
	state := map[string]ReplicaHealth{}
	p := &Picker{Local: Replica{Node: "a", Local: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open:  func(n Node) (Replica, error) { return Replica{}, nil },
		Probe: func(ctx context.Context, r Replica) ReplicaHealth { return state[r.Node] }}
	m := Membership{ID: NewID(), Name: "logline"}
	for i, n := range []struct {
		name  string
		shard int
	}{{"a", 1}, {"b", 1}, {"c", 2}, {"d", 2}} {
		if err := m.Add(Node{Name: n.name, Addr: "10.0.0." + string(rune('1'+i)), Roles: FullNode, KeeperID: i + 1, Shard: n.shard}); err != nil {
			t.Fatal(err)
		}
	}
	p.SetMembership(m)
	if !p.Sharded() {
		t.Fatal("two shards read as one")
	}
	picks := func() string {
		var s []string
		for _, pk := range p.ShardPicks() {
			if pk.OK {
				s = append(s, string(rune('0'+pk.Shard))+":"+pk.Replica.Node)
			} else {
				s = append(s, string(rune('0'+pk.Shard))+":-")
			}
		}
		return strings.Join(s, " ")
	}
	// Before any probe: this node for its shard, nothing known of the other.
	if got := picks(); got != "1:a 2:-" {
		t.Errorf("unprobed: %s", got)
	}
	ctx := context.Background()
	state["a"], state["b"] = ReplicaHealth{OK: true}, ReplicaHealth{OK: true}
	state["c"], state["d"] = ReplicaHealth{OK: true, Delay: 5}, ReplicaHealth{OK: true, Delay: 1}
	p.ProbeAll(ctx)
	if got := picks(); got != "1:a 2:d" {
		t.Errorf("all fit: %s", got)
	}
	// This node behind: its shard's other replica; shard 2 with none fit.
	state["a"] = ReplicaHealth{OK: true, Delay: LagMax + 1}
	state["c"], state["d"] = ReplicaHealth{Error: "refused"}, ReplicaHealth{OK: true, ReadOnly: true}
	p.ProbeAll(ctx)
	if got := picks(); got != "1:b 2:-" {
		t.Errorf("a behind, shard 2 down: %s", got)
	}
	for _, h := range p.Health() {
		if want := map[string]int{"a": 1, "b": 1, "c": 2, "d": 2}[h.Node]; h.Shard != want {
			t.Errorf("health of %s says shard %d", h.Node, h.Shard)
		}
	}
}

// TestDataReplicas: every shard's replicas, this node's first when it
// holds events, none of an ingest node's own.
func TestDataReplicas(t *testing.T) {
	names := func(rs []Replica) string {
		var s []string
		for _, r := range rs {
			s = append(s, r.Node)
		}
		return strings.Join(s, " ")
	}
	build := func(local string, nodes ...Node) *Picker {
		p := &Picker{Local: Replica{Node: local, Local: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Open: func(n Node) (Replica, error) { return Replica{}, nil }}
		m := Membership{ID: NewID(), Name: "logline"}
		for i, n := range nodes {
			n.Addr, n.KeeperID = "10.0.0."+string(rune('1'+i)), i+1
			if err := m.Add(n); err != nil {
				t.Fatal(err)
			}
		}
		p.SetMembership(m)
		return p
	}
	p := build("a", Node{Name: "a", Roles: FullNode, Shard: 1}, Node{Name: "d", Roles: FullNode, Shard: 2}, Node{Name: "c", Roles: FullNode, Shard: 2})
	if got := names(p.DataReplicas()); got != "a c d" {
		t.Errorf("data node: %s", got)
	}
	single := &Picker{Local: Replica{Node: "solo", Local: true}}
	if got := names(single.DataReplicas()); got != "solo" {
		t.Errorf("one host: %s", got)
	}
}
