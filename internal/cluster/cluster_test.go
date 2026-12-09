// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func TestMembership(t *testing.T) {
	m := Membership{ID: NewID(), Name: "prod", Created: time.Now().UTC()}
	if len(m.ID) != 12 {
		t.Fatalf("id %q", m.ID)
	}
	if err := m.Add(Node{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: m.NextKeeperID()}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(Node{Name: "b", Addr: "10.0.0.2", Roles: FullNode, KeeperID: m.NextKeeperID()}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(Node{Name: "w", Addr: "10.0.0.3", Roles: []Role{RoleWitness}, KeeperID: m.NextKeeperID()}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Node{
		{Name: "a", Addr: "10.0.0.9", Roles: FullNode},
		{Name: "c", Addr: "10.0.0.1", Roles: FullNode},
		{Name: "Bad Name", Addr: "10.0.0.9", Roles: FullNode},
		{Name: "c", Addr: "not-an-ip", Roles: FullNode},
		{Name: "c", Addr: "10.0.0.9"},
		{Name: "c", Addr: "10.0.0.9", Roles: FullNode, KeeperID: 2},
	} {
		if err := m.Add(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if k := m.Keepers(); len(k) != 3 || k[0].KeeperID != 1 || k[2].Name != "w" {
		t.Errorf("keepers %+v", k)
	}
	if d := m.With(RoleData); len(d) != 2 || d[1].Name != "b" {
		t.Errorf("data nodes %+v", d)
	}
	if !m.Quorum() || m.NextKeeperID() != 4 || m.Node("w") == nil || m.Node("x") != nil {
		t.Errorf("quorum %v next %d", m.Quorum(), m.NextKeeperID())
	}
	if got := m.Addrs(); strings.Join(got, ",") != "10.0.0.1,10.0.0.2,10.0.0.3" {
		t.Errorf("addrs %v", got)
	}
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(data)
	if err != nil || back.ID != m.ID || len(back.Nodes) != 3 || !back.Nodes[2].Has(RoleWitness) {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	if _, err := Parse([]byte(`{"name":"x"}`)); err == nil {
		t.Error("an empty membership parsed")
	}
	if !strings.Contains(m.Summary(), "w                10.0.0.3        witness (keeper 3)") || !strings.Contains(m.Summary(), "data, engine, ingest, shard 1 (keeper 1)") {
		t.Errorf("summary:\n%s", m.Summary())
	}
}

// TestShards: a data node is on shard 1 unless told otherwise, a
// witness on none; a document from before shards reads as one shard;
// the next shard is past every node's and every pending join's.
func TestShards(t *testing.T) {
	m := Membership{ID: NewID(), Name: "prod", Created: time.Now().UTC()}
	for _, n := range []Node{
		{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: 1},
		{Name: "b", Addr: "10.0.0.2", Roles: FullNode, KeeperID: 2},
		{Name: "w", Addr: "10.0.0.3", Roles: []Role{RoleWitness}, KeeperID: 3, Shard: 7},
		{Name: "c", Addr: "10.0.0.4", Roles: FullNode, KeeperID: 4, Shard: 2},
	} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Add(Node{Name: "x", Addr: "10.0.0.9", Roles: FullNode, Shard: -1}); err == nil {
		t.Error("a negative shard was accepted")
	}
	if m.Nodes[0].Shard != 1 || m.Nodes[2].Shard != 0 || m.Nodes[3].Shard != 2 {
		t.Errorf("shards on the nodes: %d %d %d", m.Nodes[0].Shard, m.Nodes[2].Shard, m.Nodes[3].Shard)
	}
	if got := m.Shards(); len(got) != 2 || got[0] != 1 || got[1] != 2 || !m.Sharded() {
		t.Errorf("shards %v", got)
	}
	if n := m.ShardNodes(1); len(n) != 2 || n[1].Name != "b" {
		t.Errorf("shard 1: %+v", n)
	}
	if n := m.ShardNodes(2); len(n) != 1 || n[0].Name != "c" {
		t.Errorf("shard 2: %+v", n)
	}
	if m.NextShard() != 3 {
		t.Errorf("next shard %d", m.NextShard())
	}
	now := time.Now()
	if _, j := m.NewJoin("a", "10.0.0.5", m.NextShard(), now); j.Shard != 3 || m.NextShard() != 4 {
		t.Errorf("a join for a new shard: %+v, next %d", j, m.NextShard())
	}
	if _, j := m.NewJoin("a", "10.0.0.6", 0, now); j.Shard != 1 {
		t.Errorf("a join with no shard named is for shard 1: %+v", j)
	}
	if !strings.Contains(m.Summary(), "c                10.0.0.4        data, engine, ingest, shard 2 (keeper 4)") {
		t.Errorf("summary:\n%s", m.Summary())
	}
	// A step-one document: no shard anywhere.
	old, err := Parse([]byte(`{"id":"abc123abc123","name":"p","nodes":[{"name":"a","addr":"10.0.0.1","roles":["data","engine","ingest"],"keeper_id":1},{"name":"w","addr":"10.0.0.3","roles":["witness"],"keeper_id":2}],"joins":[{"hash":"h","addr":"10.0.0.2","keeper_id":3,"node":"a"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if old.Nodes[0].Shard != 1 || old.Nodes[1].Shard != 0 || old.Joins[0].Shard != 1 || old.Sharded() || old.NextShard() != 2 {
		t.Errorf("an old document: %+v joins %+v", old.Nodes, old.Joins)
	}
	l, err := ParseLocal([]byte(`{"id":"abc123abc123","name":"p","nodes":[{"name":"a","addr":"10.0.0.1","roles":["data"]}],"this":"a"}`))
	if err != nil || l.Self().Shard != 1 {
		t.Errorf("an old local copy: %v %+v", err, l.Self())
	}
}

func TestLocal(t *testing.T) {
	m := Membership{ID: "abc123abc123", Name: "prod", Created: time.Now().UTC()}
	if err := m.Add(Node{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: 1}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cluster.json")
	if _, ok, err := ReadLocal(path); ok || err != nil {
		t.Fatalf("missing file: ok %v err %v", ok, err)
	}
	data, err := Local{Membership: m, This: "a"}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	l, ok, err := ReadLocal(path)
	if err != nil || !ok || l.This != "a" || l.Self() == nil || l.Self().Addr != "10.0.0.1" {
		t.Fatalf("read: %+v %v %v", l, ok, err)
	}
	if _, err := ParseLocal([]byte(`{"id":"x","nodes":[{"name":"a","addr":"10.0.0.1","roles":["data"]}],"this":"b"}`)); err == nil {
		t.Error("a copy naming a node not in the membership parsed")
	}
	if err := ValidName("ok-name-1"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "-a", "a-", "A", "a b", strings.Repeat("a", 33)} {
		if ValidName(bad) == nil {
			t.Errorf("%q accepted as a name", bad)
		}
	}
}

func TestLease(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	a := &Lease{Store: st, Node: "a", Now: clock}
	b := &Lease{Store: st, Node: "b", Now: clock}
	if node, valid, err := a.Holder(); err != nil || node != "" || valid {
		t.Fatalf("empty: %q %v %v", node, valid, err)
	}
	if got, err := a.Try(); err != nil || !got {
		t.Fatalf("a takes: %v %v", got, err)
	}
	if got, err := b.Try(); err != nil || got {
		t.Fatalf("b while a holds: %v %v", got, err)
	}
	if node, valid, _ := b.Holder(); node != "a" || !valid {
		t.Errorf("holder %q valid %v", node, valid)
	}
	// a renews within the TTL and keeps it; b still waits.
	now = now.Add(LeaseRenew)
	if got, _ := a.Try(); !got || !a.Held() {
		t.Error("a did not renew")
	}
	if got, _ := b.Try(); got {
		t.Error("b took a renewed lease")
	}
	// a goes quiet: after the TTL b takes over, and a's next try sees it.
	now = now.Add(LeaseTTL + time.Second)
	if node, valid, _ := a.Holder(); node != "a" || valid {
		t.Errorf("expired lease: %q valid %v", node, valid)
	}
	if got, _ := b.Try(); !got {
		t.Fatal("b did not take the expired lease")
	}
	if got, _ := a.Try(); got || a.Held() {
		t.Error("a took the lease back while b holds it")
	}
	// b releases; a takes it at once. A release by a non-holder is a no-op.
	if err := a.Release(); err != nil {
		t.Error(err)
	}
	if node, _, _ := a.Holder(); node != "b" {
		t.Error("a's release removed b's lease")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
	if node, _, _ := a.Holder(); node != "" {
		t.Errorf("after release: holder %q", node)
	}
	if got, _ := a.Try(); !got {
		t.Error("a did not take the released lease")
	}
	if a.ttl() != LeaseTTL {
		t.Error("default ttl")
	}
}
