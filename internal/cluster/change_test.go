// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"strings"
	"testing"
	"time"
)

// changeCluster is the lab's shape: a and b on shard 1, c alone on shard
// 2, a witness w, an ingest node i; four Keepers, every one answering,
// every replica in step, every engine heard from a minute ago.
func changeCluster() ChangeFacts {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	m := Membership{ID: "c1", Name: "logline", Nodes: []Node{
		{Name: "a", Addr: "10.0.0.11", Roles: FullNode, KeeperID: 1, Shard: 1},
		{Name: "b", Addr: "10.0.0.12", Roles: FullNode, KeeperID: 2, Shard: 1},
		{Name: "w", Addr: "10.0.0.13", Roles: []Role{RoleWitness}, KeeperID: 3},
		{Name: "c", Addr: "10.0.0.14", Roles: FullNode, KeeperID: 4, Shard: 2},
		{Name: "i", Addr: "10.0.0.15", Roles: []Role{RoleEngine, RoleIngest}},
	}}
	f := ChangeFacts{Membership: m, This: "a", Keepers: map[int]KeeperFact{}, Replicas: map[string]ReplicaFact{}, Seen: map[string]time.Time{}, Now: now, Leader: "a"}
	for _, k := range m.Keepers() {
		f.Keepers[k.KeeperID] = KeeperFact{Answering: true, State: "follower"}
	}
	for _, n := range m.With(RoleEngine) {
		f.Replicas[n.Name] = ReplicaFact{Answering: true}
		f.Seen[n.Name] = now.Add(-time.Minute)
	}
	return f
}

func plan(t *testing.T, f ChangeFacts, a Action, node, addr string) Plan {
	t.Helper()
	p, err := PlanChange(f, a, node, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", a, node, err)
	}
	return p
}

func refusedWith(t *testing.T, p Plan, want string) {
	t.Helper()
	for _, r := range p.Refusals {
		if strings.Contains(r.Why, want) {
			if r.First == "" {
				t.Fatalf("refusal %q says nothing to do first", r.Why)
			}
			return
		}
	}
	t.Fatalf("%s: want a refusal with %q, got %+v", p.Title(), want, p.Refusals)
}

func TestPlanRemove(t *testing.T) {
	f := changeCluster()

	// An ingest node goes at once: no drain, no Keeper, the load
	// balancer first.
	p := plan(t, f, ActionRemove, "i", "")
	if p.Refused() || p.Kind != "ingest" || len(p.Steps) != 3 || len(p.First) != 1 || !strings.Contains(p.First[0], "load balancer") {
		t.Fatalf("ingest: %+v", p)
	}

	// A data replica is drained first and its Keeper leaves the quorum.
	p = plan(t, f, ActionRemove, "b", "")
	if p.Refused() || p.Kind != "data" || len(p.Steps) != 7 || !strings.HasPrefix(p.Steps[0], "Drain b") || p.KeepersBefore != 4 || p.KeepersAfter != 3 {
		t.Fatalf("data replica: %+v", p)
	}
	if !strings.Contains(p.Text(), "What happens, in order:") || !strings.Contains(p.Text(), "Remove node b (data, shard 1, Keeper 2)") {
		t.Fatalf("text:\n%s", p.Text())
	}

	// The last replica of a shard is refused.
	refusedWith(t, plan(t, f, ActionRemove, "c", ""), "shard 2 alone")

	// The node the command runs on is refused, naming the others.
	p = plan(t, f, ActionRemove, "a", "")
	refusedWith(t, p, "the node this runs on")
	if !strings.Contains(p.Refusals[0].First, "b, c, i") || !strings.Contains(p.Text(), "What it would do, in order:") {
		t.Fatalf("self: %+v", p.Refusals)
	}

	// A shard whose other replica is behind or drained has nobody to take
	// over.
	g := changeCluster()
	g.Replicas["a"] = ReplicaFact{Answering: true, Delay: 90}
	g.This = "i"
	refusedWith(t, plan(t, g, ActionRemove, "b", ""), "a: 90 s behind")
	g = changeCluster()
	g.Membership.Node("a").Drained = g.Now
	g.This = "i"
	refusedWith(t, plan(t, g, ActionRemove, "b", ""), "a: drained")

	// A witness is a Keeper member: four Keepers, one down, so removing
	// the witness leaves 2 of 3 answering, which holds; two down does not.
	g = changeCluster()
	g.Keepers[4] = KeeperFact{Error: "connection refused"}
	if p := plan(t, g, ActionRemove, "w", ""); p.Refused() || p.KeepersAfter != 3 || len(p.Steps) != 3 {
		t.Fatalf("witness with a Keeper down: %+v", p)
	}
	g.Keepers[2] = KeeperFact{Error: "connection refused"}
	p = plan(t, g, ActionRemove, "w", "")
	refusedWith(t, p, "1 of 3 answering")
	refusedWith(t, p, "2 answer")

	// Three Keepers, one down: removing another breaks the quorum.
	g = changeCluster()
	_ = g.Membership.Remove("c")
	delete(g.Keepers, 4)
	g.Keepers[3] = KeeperFact{Error: "connection refused"}
	g.This = "i"
	refusedWith(t, plan(t, g, ActionRemove, "b", ""), "1 of 2 answering, short of the 2")

	// The only Keeper is refused.
	one := ChangeFacts{Membership: Membership{ID: "c2", Nodes: []Node{{Name: "x", Addr: "10.0.0.1", Roles: []Role{RoleWitness}, KeeperID: 1}, {Name: "y", Addr: "10.0.0.2", Roles: []Role{RoleEngine, RoleIngest}}}}, This: "y", Keepers: map[int]KeeperFact{1: {Answering: true}}}
	refusedWith(t, plan(t, one, ActionRemove, "x", ""), "only Keeper")

	// An upgrade round refuses unless forced; a rebalance part-way
	// refuses a data node.
	g = changeCluster()
	g.Round = &UpgradeRound{Target: "1.4.0", StartedBy: "b", Started: g.Now}
	refusedWith(t, plan(t, g, ActionRemove, "i", ""), "an upgrade to 1.4.0")
	g.Force = true
	if p := plan(t, g, ActionRemove, "i", ""); p.Refused() || len(p.Warnings) == 0 {
		t.Fatalf("forced: %+v", p)
	}
	g = changeCluster()
	g.Rebalancing = []string{"web-01"}
	refusedWith(t, plan(t, g, ActionRemove, "b", ""), "web-01")

	if _, err := PlanChange(f, ActionRemove, "nope", ""); err == nil || !strings.Contains(err.Error(), "a, b, w, c, i") {
		t.Fatalf("unknown node: %v", err)
	}
}

func TestPlanDrain(t *testing.T) {
	f := changeCluster()
	p := plan(t, f, ActionDrain, "b", "")
	if p.Refused() || len(p.Steps) != 5 {
		t.Fatalf("drain: %+v", p)
	}
	refusedWith(t, plan(t, f, ActionDrain, "c", ""), "shard 2 alone")
	refusedWith(t, plan(t, f, ActionDrain, "i", ""), "nothing to drain")
	// The leader may be drained; it gives the lease up.
	if p := plan(t, f, ActionDrain, "a", ""); p.Refused() || len(p.Warnings) != 1 {
		t.Fatalf("leader: %+v", p)
	}
	f.Membership.Node("b").Drained = f.Now
	refusedWith(t, plan(t, f, ActionDrain, "b", ""), "drained already")
	if p := plan(t, f, ActionUndrain, "b", ""); p.Refused() || len(p.Steps) != 2 {
		t.Fatalf("undrain: %+v", p)
	}
	if _, err := PlanChange(f, ActionUndrain, "a", ""); err == nil {
		t.Fatal("undrain of a node in service")
	}
	// Removing a drained node skips the drain.
	f.This = "i"
	if p := plan(t, f, ActionRemove, "b", ""); p.Refused() || len(p.Steps) != 6 || !strings.Contains(p.Steps[0], "drained already") {
		t.Fatalf("remove drained: %+v", p)
	}
	// With b drained, a is shard 1's only replica in service.
	refusedWith(t, plan(t, f, ActionDrain, "a", ""), "b: drained")
}

func TestPlanSetAddress(t *testing.T) {
	f := changeCluster()
	p := plan(t, f, ActionSetAddress, "b", "10.0.0.22")
	if p.Refused() || p.NewAddr != "10.0.0.22" || len(p.Steps) != 7 || !strings.Contains(p.Steps[2], "reconfig remove 2, then reconfig add server.2=10.0.0.22:9234") {
		t.Fatalf("data node: %+v", p)
	}
	if p := plan(t, f, ActionSetAddress, "i", "10.0.0.25"); p.Refused() || len(p.Steps) != 6 {
		t.Fatalf("ingest node: %+v", p)
	}
	refusedWith(t, plan(t, f, ActionSetAddress, "w", "10.0.0.23"), "is a witness")
	for _, bad := range []string{"10.0.0.11", "127.0.0.1", "nope", "10.0.0.12"} {
		if _, err := PlanChange(f, ActionSetAddress, "b", bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	// A node whose engine has not been heard from does not take its side
	// of the change; on the node itself it does not matter.
	g := changeCluster()
	g.Seen["b"] = g.Now.Add(-time.Hour)
	refusedWith(t, plan(t, g, ActionSetAddress, "b", "10.0.0.22"), "has not recorded itself")
	g.This = "b"
	if p := plan(t, g, ActionSetAddress, "b", "10.0.0.22"); p.Refused() {
		t.Fatalf("on the node itself: %+v", p.Refusals)
	}
	// A move half done refuses other changes and goes on for its own.
	g = changeCluster()
	g.Membership.Node("b").Moving = "10.0.0.22"
	refusedWith(t, plan(t, g, ActionRemove, "i", ""), "moving to 10.0.0.22")
	if p := plan(t, g, ActionSetAddress, "b", "10.0.0.22"); p.Refused() || !strings.Contains(p.Steps[0], "already") {
		t.Fatalf("resume: %+v", p)
	}
}

func TestMembershipChanges(t *testing.T) {
	f := changeCluster()
	m := f.Membership
	m.Node("a").Drained = f.Now
	if got := m.ServingNodes(1); len(got) != 1 || got[0].Name != "b" {
		t.Fatalf("serving: %+v", got)
	}
	m.Node("b").Drained = f.Now
	if got := m.ServingNodes(1); len(got) != 2 {
		t.Fatalf("every node drained keeps them all: %+v", got)
	}
	m.Node("i").Moving = "10.0.0.25"
	if got := m.MovingAddrs(); len(got) != 1 || got[0] != "10.0.0.25" {
		t.Fatalf("moving: %v", got)
	}
	if err := m.Remove("w"); err != nil || m.Node("w") != nil || len(m.Keepers()) != 3 {
		t.Fatalf("remove: %v", err)
	}
	if err := m.Remove("w"); err == nil {
		t.Fatal("removed twice")
	}
	data, _ := m.Marshal()
	back, err := Parse(data)
	if err != nil || !back.Node("a").IsDrained() || back.Node("i").Moving != "10.0.0.25" || back.Node("c").IsDrained() {
		t.Fatalf("round trip: %v %+v", err, back.Nodes)
	}
	if strings.Contains(string(data), `"drained": "0001`) {
		t.Fatal("a node in service writes no drained time")
	}
}
