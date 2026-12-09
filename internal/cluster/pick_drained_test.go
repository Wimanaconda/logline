// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// TestPickerDrained: a drained node is probed and shown but never
// picked, the local one included, and takes no shard work; a node whose
// address changed gets new clients.
func TestPickerDrained(t *testing.T) {
	health := map[string]ReplicaHealth{"a": {OK: true}, "b": {OK: true}}
	opened := map[string]int{}
	p := &Picker{Local: Replica{Node: "a", Local: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open: func(n Node) (Replica, error) {
			opened[n.Name+"@"+n.Addr]++
			return Replica{}, nil
		},
		Probe: func(ctx context.Context, r Replica) ReplicaHealth { return health[r.Node] }}
	m := Membership{ID: NewID(), Name: "logline"}
	for i, name := range []string{"a", "b"} {
		if err := m.Add(Node{Name: name, Addr: "10.0.0." + string(rune('1'+i)), Roles: FullNode, KeeperID: i + 1, Shard: 1}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	m.Node("a").Drained = now
	p.SetMembership(m)
	p.ProbeAll(context.Background())
	if r := p.Pick(); r.Node != "b" {
		t.Fatalf("a drained local replica was picked: %s", r.Node)
	}
	if sp := p.ShardPicks(); len(sp) != 1 || sp[0].Replica.Node != "b" {
		t.Fatalf("shard picks: %+v", sp)
	}
	if h := p.Health(); !h[0].Drained {
		t.Fatalf("health does not say drained: %+v", h)
	}
	m.Node("a").Drained = time.Time{}
	m.Node("b").Drained = now
	m.Node("b").Addr = "10.0.0.22"
	p.SetMembership(m)
	if r := p.Pick(); r.Node != "a" {
		t.Fatalf("back in service: %s", r.Node)
	}
	if opened["b@10.0.0.2"] != 1 || opened["b@10.0.0.22"] != 1 {
		t.Fatalf("opened: %v", opened)
	}
}
