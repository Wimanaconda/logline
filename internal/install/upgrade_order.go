// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"

	"github.com/Wimanaconda/logline/internal/cluster"
)

// UpgradeStep is one node in the order a cluster is upgraded in
// (docs/CLUSTER.md, "Upgrading a cluster"; D234-2): the witness, then
// the data nodes one replica of every shard at a time with the leader
// last, then the ingest nodes. The Cluster page lists them with what
// each runs, so the operator sees which comes next.
type UpgradeStep struct {
	Step   int    `json:"step"`
	Node   string `json:"node"`
	Addr   string `json:"addr"`
	Role   string `json:"role"` // witness, data, ingest
	Shard  int    `json:"shard,omitempty"`
	Leader bool   `json:"leader,omitempty"`
	Engine string `json:"engine,omitempty"` // what its record says it runs; "" without one
	// Done says the node runs the newest version any node records; with
	// every node on one version, every step is done.
	Done bool   `json:"done"`
	Why  string `json:"why"` // why it stands where it does
}

// UpgradeOrder is the membership's upgrade order with each node's
// version from versions (by node name) and leader, the engine that
// holds the lease ("" when none is known).
func UpgradeOrder(m cluster.Membership, leader string, versions map[string]cluster.NodeVersions) []UpgradeStep {
	newest := ""
	for _, n := range m.Nodes {
		v := versions[n.Name].Engine
		if v == "" {
			continue
		}
		if newest == "" {
			newest = v
			continue
		}
		if c, ok := CompareVersions(v, newest); ok && c > 0 {
			newest = v
		}
	}
	var out []UpgradeStep
	add := func(n cluster.Node, role, why string) {
		v := versions[n.Name].Engine
		done := false
		if v != "" && newest != "" {
			c, ok := CompareVersions(v, newest)
			done = ok && c >= 0
		}
		s := UpgradeStep{Step: len(out) + 1, Node: n.Name, Addr: n.Addr, Role: role, Engine: v, Done: done, Why: why}
		if role == "data" {
			s.Shard = n.Shard
			if s.Shard == 0 {
				s.Shard = 1
			}
			s.Leader = n.Name == leader
		}
		out = append(out, s)
	}
	for _, n := range m.With(cluster.RoleWitness) {
		add(n, "witness", "the witness first: a Keeper alone, and the data nodes refuse to go while it is behind")
	}
	// The data nodes: the first replica of every shard, then the second,
	// and so on; the leader waits for the end.
	var leaderNode *cluster.Node
	rounds := 0
	for _, sh := range m.Shards() {
		rounds = max(rounds, len(m.ShardNodes(sh)))
	}
	for round := 0; round < rounds; round++ {
		for _, sh := range m.Shards() {
			nodes := m.ShardNodes(sh)
			if round >= len(nodes) {
				continue
			}
			n := nodes[round]
			if n.Name == leader {
				leaderNode = &n
				continue
			}
			why := fmt.Sprintf("a replica of shard %d; its shard's other replica serves meanwhile", sh)
			if len(nodes) == 1 {
				why = fmt.Sprintf("shard %d's only replica: its searches fail and its events wait while it restarts", sh)
			}
			add(n, "data", why)
		}
	}
	if leaderNode != nil {
		add(*leaderNode, "data", "the leader last among the data nodes: it refuses while another data node is behind")
	}
	for _, n := range m.With(cluster.RoleIngest) {
		if n.Has(cluster.RoleData) {
			continue
		}
		add(n, "ingest", "the ingest nodes after the data nodes, each out of the load balancer while it restarts")
	}
	return out
}
