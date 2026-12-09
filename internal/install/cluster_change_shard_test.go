// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/state"
)

var (
	reHostCount = regexp.MustCompile("SELECT count\\(\\), toString\\(max\\(_indextime\\)\\) FROM `logline`.`events` WHERE host = '([^']+)'")
	reOnNew     = regexp.MustCompile("FROM `logline`.`events_all` WHERE _shard_num = (\\d+) AND host = '([^']+)'")
	reCopy      = regexp.MustCompile("(?s)INSERT INTO `logline`.`events_all` .* FROM `logline`.`events` WHERE host = '([^']+)'")
	reDelete    = regexp.MustCompile("ALTER TABLE `logline`.`events` DELETE WHERE host = '([^']+)'")
	reUsers     = regexp.MustCompile(`FROM system.users WHERE arrayExists\(x -> x IN \('([^']+)'`)
)

// fakeHash is the fake cluster's cityHash64: the number after the last
// dash of the host's name, so a test says where each host goes.
func fakeHash(host string) uint64 {
	i := strings.LastIndexByte(host, '-')
	n, _ := strconv.ParseUint(host[i+1:], 10, 64)
	return n
}

// serveShard answers the queries a shard's removal and a bundle's cancel
// make; false for a query it does not know.
func (f *fakeCluster) serveShard(w http.ResponseWriter, n *fakeCHNode, q string, row func(names, types string, vals ...string), num func(int64) string) bool {
	m := f.membership()
	sum := func(nd *fakeCHNode) {
		nd.events = 0
		for _, v := range nd.hosts {
			nd.events += v
		}
	}
	switch {
	case strings.Contains(q, "toString(cityHash64(host))"):
		var vals []string
		for _, h := range sortedKeys64(n.hosts) {
			vals = append(vals, fmt.Sprintf(`[%q,%q,%s,%s]`, h, strconv.FormatUint(fakeHash(h), 10), num(n.hosts[h]), num(n.hosts[h]*200)))
		}
		row(`["h","x","c","r"]`, `["String","String","UInt64","UInt64"]`, vals...)
	case strings.Contains(q, "FROM system.parts WHERE database = 'logline' AND table = 'events' AND active"):
		row(`["r","b","p"]`, `["UInt64","UInt64","UInt64"]`, fmt.Sprintf("[%s,%s,%s]", num(n.events), num(n.events*50), num(1)))
	case strings.Contains(q, "FROM system.disks"):
		row(`["f","t"]`, `["UInt64","UInt64"]`, fmt.Sprintf("[%s,%s]", num(n.free), num(n.total)))
	case strings.Contains(q, "max(shard_weight)"):
		weight := int64(1)
		for _, r := range m.Retiring {
			for _, sn := range m.ShardNodes(r.Shard) {
				if strings.Contains(q, "'"+sn.Addr+"'") {
					weight = 0
				}
			}
		}
		row(`["w","q"]`, `["UInt8","UInt64"]`, fmt.Sprintf("[%s,%s]", num(weight), num(0)))
	case reHostCount.MatchString(q):
		h := reHostCount.FindStringSubmatch(q)[1]
		row(`["c","t"]`, `["UInt64","String"]`, fmt.Sprintf(`[%s,"2026-11-17 00:00:00.000"]`, num(n.hosts[h])))
	case reOnNew.MatchString(q):
		sm := reOnNew.FindStringSubmatch(q)
		place, _ := strconv.Atoi(sm[1])
		var have int64
		if s := m.ShardAt(place); s != 0 {
			if ns := m.ServingNodes(s); len(ns) > 0 {
				have = f.nodes[ns[0].Name].hosts[sm[2]]
			}
		}
		row(`["c"]`, `["UInt64"]`, "["+num(have)+"]")
	case reCopy.MatchString(q):
		h := reCopy.FindStringSubmatch(q)[1]
		to := cluster.TargetShard(fakeHash(h), m.InsertShards())
		for _, sn := range m.ShardNodes(to) {
			nd := f.nodes[sn.Name]
			if nd.hosts == nil {
				nd.hosts = map[string]int64{}
			}
			nd.hosts[h] += n.hosts[h]
			sum(nd)
		}
	case reDelete.MatchString(q):
		h := reDelete.FindStringSubmatch(q)[1]
		for _, o := range f.nodes {
			if o.shard == n.shard && o.hosts != nil {
				delete(o.hosts, h)
				sum(o)
			}
		}
	case reUsers.MatchString(q):
		addr := reUsers.FindStringSubmatch(q)[1]
		admitted := int64(0)
		for _, a := range m.Expected() {
			if a == addr {
				admitted = 1
			}
		}
		row(`["c"]`, `["UInt64"]`, "["+num(admitted)+"]")
	default:
		return false
	}
	return true
}

func sortedKeys64(m map[string]int64) []string {
	keys := make(map[string]string, len(m))
	for k := range m {
		keys[k] = ""
	}
	return sortedKeys(keys)
}

// shardHarness is the change harness with hosts on the shards and room
// on their disks: shard 1 (a, b) holds db-1, shard 2 (c) web-3 and
// web-4.
func shardHarness(t *testing.T) *changeHarness {
	h := newChangeHarness(t)
	for _, name := range []string{"a", "b"} {
		n := h.f.nodes[name]
		n.hosts, n.free, n.total = map[string]int64{"db-1": 1000}, 80<<30, 100<<30
		n.events = 1000
	}
	c := h.f.nodes["c"]
	c.hosts, c.free, c.total = map[string]int64{"web-3": 300, "web-4": 200}, 50<<30, 100<<30
	c.events = 500
	return h
}

// TestClusterRemoveShard: shard 2 (node c alone) goes as a whole: out
// of the routing, its two hosts moved to shard 1 and deleted on c,
// counted empty, out of cluster.xml, then c removed like a node, its
// Keeper out of the quorum; the preview says where each host goes.
func TestClusterRemoveShard(t *testing.T) {
	h := shardHarness(t)
	res, err := h.run(t, cluster.ActionRemoveShard, "2", "", true)
	if err != nil || res.Plan.Refused() {
		t.Fatalf("preview: %v %+v\n%s", err, res.Plan.Refusals, h.out)
	}
	mv := res.Plan.Move
	if mv == nil || mv.Rows != 500 || len(mv.Hosts) != 2 || mv.Hosts[0].Host != "web-3" || mv.Hosts[0].To != 1 || len(mv.Targets) != 1 || mv.Targets[0].Rows != 500 {
		t.Fatalf("move: %+v", mv)
	}
	if res.Plan.KeepersBefore != 4 || res.Plan.KeepersAfter != 3 {
		t.Fatalf("keepers: %d -> %d", res.Plan.KeepersBefore, res.Plan.KeepersAfter)
	}
	text := res.Plan.Text()
	for _, want := range []string{"Remove shard 2 (c)", "weight 0", "shard 1 takes 2 hosts of 500 events", "Remove c:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("plan lacks %q:\n%s", want, text)
		}
	}

	h.out.Reset()
	res, err = h.run(t, cluster.ActionRemoveShard, "2", "", false)
	if err != nil || !res.Done {
		t.Fatalf("remove shard 2: %v\n%s", err, h.out)
	}
	if got := h.f.nodes["a"].hosts; got["web-3"] != 300 || got["web-4"] != 200 || got["db-1"] != 1000 {
		t.Fatalf("shard 1 holds %v", got)
	}
	if len(h.f.nodes["c"].hosts) != 0 {
		t.Fatalf("c still holds %v", h.f.nodes["c"].hosts)
	}
	m := h.membership(t)
	if m.Node("c") != nil || len(m.Retiring) != 0 || len(m.Shards()) != 1 || len(m.Keepers()) != 3 {
		t.Fatalf("membership: %+v retiring %+v", m.Nodes, m.Retiring)
	}
	if _, ok := h.f.raft[4]; ok {
		t.Fatalf("raft still has Keeper 4: %v", h.f.raft)
	}
	if hasKey(h.f.zk["/clickhouse/tables/2/logline/events"], "c") {
		t.Fatal("c's events replica is still in Keeper")
	}
	if j, _, _ := readJournal(h.st); len(j) != 0 {
		t.Fatalf("journal left: %v", j)
	}
	xml, _ := os.ReadFile(h.p.ClickHouseClusterConfig())
	if strings.Contains(string(xml), "10.0.0.14") || strings.Count(string(xml), "<internal_replication>") != 1 {
		t.Fatalf("cluster.xml:\n%s", xml)
	}
	for _, step := range []string{"[1/7]", "[7/7]", "web-3: 300 events copied to shard 1"} {
		if !strings.Contains(h.out.String(), step) {
			t.Fatalf("no %q in:\n%s", step, h.out)
		}
	}
}

// TestClusterRemoveShardResumes: a removal that stopped after the
// routing changed goes on from there, and cluster.xml carries the
// shard with weight 0 meanwhile.
func TestClusterRemoveShardResumes(t *testing.T) {
	h := shardHarness(t)
	m := h.membership(t)
	m.Retiring = []cluster.RetiringShard{{Shard: 2, Started: time.Now().UTC(), By: "a"}}
	data, _ := m.Marshal()
	if _, err := h.st.Write(cluster.Document, data, state.Any); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyMembership(h.p, h.sys, m); err != nil {
		t.Fatal(err)
	}
	xml, _ := os.ReadFile(h.p.ClickHouseClusterConfig())
	if !strings.Contains(string(xml), "<weight>0</weight>") {
		t.Fatalf("no weight 0 for the shard on its way out:\n%s", xml)
	}
	res, err := h.run(t, cluster.ActionRemoveShard, "shard-2", "", false)
	if err != nil || !res.Done || len(res.Plan.Steps) != 7 || !strings.Contains(res.Plan.Steps[0], "out of the routing already") {
		t.Fatalf("resume: %v %q\n%s", err, res.Plan.Steps, h.out)
	}
	if m := h.membership(t); m.Node("c") != nil {
		t.Fatal("c is still a node")
	}
}

// TestClusterRemoveShardRefusals: the only shard, this node's own, a
// bundle for the shard, and a shard 1 without the room.
func TestClusterRemoveShardRefusals(t *testing.T) {
	h := shardHarness(t)
	refused := func(which, want string) {
		t.Helper()
		res, err := h.run(t, cluster.ActionRemoveShard, which, "", true)
		if err != nil {
			t.Fatalf("%s: %v", which, err)
		}
		for _, r := range res.Plan.Refusals {
			if strings.Contains(r.Why, want) {
				return
			}
		}
		t.Fatalf("%s: no refusal with %q in %+v", which, want, res.Plan.Refusals)
	}
	refused("1", "the node this runs on, is on shard 1")
	h.f.nodes["a"].free, h.f.nodes["b"].free = 1<<20, 1<<20
	refused("2", "shard 1 cannot hold its share")
	h.f.nodes["a"].free, h.f.nodes["b"].free = 80<<30, 80<<30
	m := h.membership(t)
	m.Joins = append(m.Joins, cluster.Join{Hash: "x", Addr: "10.0.0.30", KeeperID: 5, Shard: 2, Node: "a", Made: time.Now(), Expires: time.Now().Add(time.Hour)})
	data, _ := m.Marshal()
	if _, err := h.st.Write(cluster.Document, data, state.Any); err != nil {
		t.Fatal(err)
	}
	refused("2", "reserves a place on shard 2")
	if _, err := h.run(t, cluster.ActionRemoveShard, "9", "", true); err == nil {
		t.Fatal("shard 9 is not one")
	}
	// The change itself refuses what its preview refuses.
	if _, err := h.run(t, cluster.ActionRemoveShard, "2", "", false); !errors.Is(err, ErrChangeRefused) {
		t.Fatalf("remove refused shard: %v", err)
	}
}

// TestClusterCancelBundle: a bundle made here is cancelled: its join out
// of the membership, its address no longer admitted, its file deleted
// while it still is that bundle; a file that holds another is left.
func TestClusterCancelBundle(t *testing.T) {
	h := newChangeHarness(t)
	out := h.p.Root + "/root/join-10-0-0-20.json"
	if err := os.MkdirAll(h.p.Root+"/root", 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := ClusterBundle(context.Background(), h.p, h.sys, ClusterBundleOptions{Out: out, Addr: "10.0.0.20", Client: h.clients["a"], Actor: "tester"})
	if err != nil {
		t.Fatalf("bundle: %v\n%s", err, h.out)
	}
	m := h.membership(t)
	if j := m.FindJoinAt("10.0.0.20"); j == nil || j.File != absPath(out) || b.KeeperID != 5 {
		t.Fatalf("join: %+v", m.Joins)
	}
	users, _ := os.ReadFile(h.p.ClickHouseUsers())
	if !strings.Contains(string(users), "10.0.0.20") {
		t.Fatal("users.xml does not admit the bundle's address")
	}
	res, err := h.run(t, cluster.ActionCancelBundle, "10.0.0.20", "", true)
	if err != nil || res.Plan.Refused() || res.Plan.Bundle == nil || res.Plan.Bundle.Kind != "replica" || len(res.Plan.Steps) != 4 {
		t.Fatalf("preview: %v %+v", err, res.Plan)
	}
	h.out.Reset()
	res, err = h.run(t, cluster.ActionCancelBundle, "10.0.0.20", "", false)
	if err != nil || !res.Done {
		t.Fatalf("cancel: %v\n%s", err, h.out)
	}
	m = h.membership(t)
	if len(m.Joins) != 0 || m.NextKeeperID() != 5 {
		t.Fatalf("joins left: %+v", m.Joins)
	}
	if exists(out) {
		t.Fatalf("the bundle is still there:\n%s", h.out)
	}
	users, _ = os.ReadFile(h.p.ClickHouseUsers())
	if strings.Contains(string(users), "10.0.0.20") {
		t.Fatal("users.xml still admits the address")
	}
	if recs, _ := readBundleRecords(h.p); len(recs) != 0 {
		t.Fatalf("records left: %+v", recs)
	}
	if !strings.Contains(h.out.String(), "deleted (cancelled, for 10.0.0.20)") {
		t.Fatalf("no deletion said:\n%s", h.out)
	}
	if _, err := h.run(t, cluster.ActionCancelBundle, "10.0.0.20", "", true); err == nil {
		t.Fatal("a second cancel finds a bundle")
	}

	// A file that holds another bundle by now is left alone.
	other := h.p.Root + "/root/join-10-0-0-21.json"
	if _, err := ClusterBundle(context.Background(), h.p, h.sys, ClusterBundleOptions{Out: other, Addr: "10.0.0.21", Client: h.clients["a"], Actor: "tester"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte(`{"token":"someone-elses"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.run(t, cluster.ActionCancelBundle, "10.0.0.21", "", false); err != nil {
		t.Fatal(err)
	}
	if !exists(other) {
		t.Fatal("a file holding another bundle was deleted")
	}
	_ = io.Discard
}
