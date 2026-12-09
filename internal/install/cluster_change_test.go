// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/state"
)

// fakeCluster is the cluster a change sees, kept in one place: each
// node's ClickHouse (answering or not, its events, its replicated
// tables), the replicas Keeper holds by path, which addresses each
// node's system.clusters lists, and the Keepers' Raft configuration.
// Every node's ClickHouse is an HTTP server reading and writing it.
type fakeCluster struct {
	t  *testing.T
	mu sync.Mutex
	// nodes by name
	nodes map[string]*fakeCHNode
	// zk is the replicas registered under each table's path: name ->
	// active (its table attached on a ClickHouse that runs).
	zk map[string]map[string]bool
	// hosts is what each replica registered as its interserver host.
	hosts map[string]string
	// raft is the Keepers' configuration: id -> endpoint.
	raft    map[int]string
	keepers map[int]bool // answering
	queries []string
	// Membership reads the store for the clusters' lists.
	membership func() cluster.Membership
}

type fakeCHNode struct {
	name     string
	addr     string // the address it answers at besides its own
	down     bool
	events   int64
	tables   map[string]string // "db.table" -> zookeeper path, attached
	detached []string
	shard    int
	// hosts are its events by host, for a shard's removal (events is
	// then their sum); free and total are its hot volume.
	hosts       map[string]int64
	free, total int64
}

func (f *fakeCluster) client(t *testing.T, name string) *ch.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.serve(w, name, string(body))
	}))
	t.Cleanup(srv.Close)
	c, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var (
	reClusterCount  = regexp.MustCompile(`system.clusters WHERE cluster = 'logline' AND host_name = '([^']+)'`)
	reSharedFake    = regexp.MustCompile(`has\(mapKeys\(replica_is_active\), '([^']+)'\)`)
	reDetachFake    = regexp.MustCompile("DETACH TABLE `([^`]+)`.`([^`]+)` PERMANENTLY")
	reZKCountFake   = regexp.MustCompile(`system.zookeeper WHERE path = '(.+)/replicas' AND name = '([^']+)'`)
	reDropFake      = regexp.MustCompile(`SYSTEM DROP REPLICA '([^']+)' FROM ZKPATH '([^']+)'`)
	reZKHostFake    = regexp.MustCompile(`system.zookeeper WHERE path = '(.+)/replicas/([^']+)' AND name = 'host'`)
	reSyncTableFake = regexp.MustCompile("SYSTEM SYNC REPLICA `([^`]+)`.`([^`]+)`")
)

func (f *fakeCluster) serve(w http.ResponseWriter, name, q string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, name+": "+q)
	n := f.nodes[name]
	if n.down {
		http.Error(w, "connection refused", http.StatusBadGateway)
		return
	}
	row := func(names, types string, vals ...string) {
		io.WriteString(w, names+"\n"+types+"\n")
		for _, v := range vals {
			io.WriteString(w, v+"\n")
		}
	}
	num := func(v int64) string { return `"` + strconv.FormatInt(v, 10) + `"` }
	switch {
	case q == "SELECT version()":
		row(`["v"]`, `["String"]`, `["26.8.34.13"]`)
	case strings.Contains(q, "FROM system.replicas WHERE database = 'logline' AND table = 'events'"):
		if _, ok := n.tables["logline.events"]; !ok {
			row(`["r","d","q","a","t","z"]`, `["UInt8","UInt64","UInt32","UInt8","UInt8","String"]`)
			return
		}
		row(`["r","d","q","a","t","z"]`, `["UInt8","UInt64","UInt32","UInt8","UInt8","String"]`, `[0,"0",0,2,2,""]`)
	case strings.Contains(q, "FROM system.zookeeper WHERE path = '/logline' AND name = 'nodes'"):
		row(`["c"]`, `["UInt64"]`, `["0"]`)
	case reClusterCount.MatchString(q):
		addr := reClusterCount.FindStringSubmatch(q)[1]
		listed := int64(0)
		m := f.membership()
		for _, s := range m.ListedShards() {
			for _, sn := range m.ServingNodes(s) {
				if sn.Addr == addr {
					listed = 1
				}
			}
		}
		row(`["c"]`, `["UInt64"]`, `[`+num(listed)+`]`)
	case reSharedFake.MatchString(q):
		other := reSharedFake.FindStringSubmatch(q)[1]
		var vals []string
		for _, key := range sortedKeys(n.tables) {
			if f.zk[n.tables[key]][other] || hasKey(f.zk[n.tables[key]], other) {
				db, t, _ := strings.Cut(key, ".")
				vals = append(vals, fmt.Sprintf(`[%q,%q]`, db, t))
			}
		}
		row(`["d","t"]`, `["String","String"]`, vals...)
	case reSyncTableFake.MatchString(q):
		// The twin takes what the drained node holds.
		for _, o := range f.nodes {
			if o.name != name && o.shard == n.shard && o.events > n.events {
				n.events = o.events
			}
		}
	case q == "SELECT count() FROM `logline`.`events`":
		row(`["c"]`, `["UInt64"]`, `[`+num(n.events)+`]`)
	case q == "SELECT DISTINCT zookeeper_path FROM system.replicas ORDER BY zookeeper_path":
		var vals []string
		seen := map[string]bool{}
		for _, key := range sortedKeys(n.tables) {
			if p := n.tables[key]; !seen[p] {
				seen[p] = true
				vals = append(vals, fmt.Sprintf(`[%q]`, p))
			}
		}
		row(`["p"]`, `["String"]`, vals...)
	case q == "SELECT database, table, zookeeper_path FROM system.replicas ORDER BY database, table":
		var vals []string
		for _, key := range sortedKeys(n.tables) {
			db, t, _ := strings.Cut(key, ".")
			vals = append(vals, fmt.Sprintf(`[%q,%q,%q]`, db, t, n.tables[key]))
		}
		row(`["d","t","p"]`, `["String","String","String"]`, vals...)
	case reDetachFake.MatchString(q):
		m := reDetachFake.FindStringSubmatch(q)
		key := m[1] + "." + m[2]
		f.zk[n.tables[key]][name] = false
		delete(n.tables, key)
		n.detached = append(n.detached, key)
	case reZKCountFake.MatchString(q):
		m := reZKCountFake.FindStringSubmatch(q)
		have := int64(0)
		if hasKey(f.zk[m[1]], m[2]) {
			have = 1
		}
		row(`["c"]`, `["UInt64"]`, `[`+num(have)+`]`)
	case reDropFake.MatchString(q):
		m := reDropFake.FindStringSubmatch(q)
		if f.zk[m[2]][m[1]] {
			http.Error(w, "Code: 305. DB::Exception: Can't drop replica: "+m[1]+", because it's active", http.StatusInternalServerError)
			return
		}
		delete(f.zk[m[2]], m[1])
	case q == "SELECT getMacro('replica')":
		row(`["r"]`, `["String"]`, fmt.Sprintf(`[%q]`, name))
	case reZKHostFake.MatchString(q):
		m := reZKHostFake.FindStringSubmatch(q)
		if !hasKey(f.zk[m[1]], m[2]) {
			row(`["v"]`, `["String"]`)
			return
		}
		row(`["v"]`, `["String"]`, fmt.Sprintf(`[%q]`, "host: "+f.hosts[m[2]]+"\nport: 9010\n"))
	default:
		if !f.serveShard(w, n, q, row, num) {
			http.Error(w, "unexpected: "+q, http.StatusBadRequest)
		}
	}
}

func hasKey(m map[string]bool, k string) bool {
	_, ok := m[k]
	return ok
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// keeper is the fake keeper-client: the Raft configuration through any
// answering Keeper.
func (f *fakeCluster) keeper(_ context.Context, host, query string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, "keeper "+host+": "+query)
	switch {
	case query == "get /keeper/config":
		var lines []string
		for _, id := range sortedInts(f.raft) {
			lines = append(lines, fmt.Sprintf("server.%d=%s;participant;1", id, f.raft[id]))
		}
		return strings.Join(lines, "\n") + "\n", nil
	case strings.HasPrefix(query, `reconfig remove "`):
		id, _ := strconv.Atoi(strings.Trim(strings.TrimPrefix(query, "reconfig remove "), `"`))
		delete(f.raft, id)
		return "", nil
	case strings.HasPrefix(query, `reconfig add "server.`):
		spec := strings.Trim(strings.TrimPrefix(query, "reconfig add "), `"`)
		k, v, _ := strings.Cut(strings.TrimPrefix(spec, "server."), "=")
		id, _ := strconv.Atoi(k)
		if _, ok := f.raft[id]; ok {
			return "", errors.New("Coordination error: Bad arguments")
		}
		f.raft[id] = v
		return "", nil
	case strings.HasPrefix(query, "rm "):
		return "", nil
	}
	return "", fmt.Errorf("unexpected keeper query %q", query)
}

func sortedInts(m map[int]string) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func (f *fakeCluster) probe(_ context.Context, addr string) (cluster.KeeperInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.membership()
	for _, k := range m.Keepers() {
		if cluster.KeeperAddr(k) == addr {
			if !f.keepers[k.KeeperID] {
				return cluster.KeeperInfo{}, errors.New("connection refused")
			}
			state := "follower"
			if k.KeeperID == 1 {
				state = "leader"
			}
			return cluster.KeeperInfo{State: state, Followers: len(f.raft) - 1, SyncedFollowers: len(f.raft) - 1}, nil
		}
	}
	return cluster.KeeperInfo{}, errors.New("no such Keeper")
}

// changeHarness is a rehearsal install as node a of the lab's shape: a
// and b on shard 1, c alone on shard 2, a witness w and an ingest node
// i, with the membership in the store and a fake cluster behind it.
type changeHarness struct {
	p       Paths
	st      state.Store
	f       *fakeCluster
	clients map[string]*ch.Client
	opt     ClusterChangeOptions
	sys     *Sys
	out     *strings.Builder
}

func newChangeHarness(t *testing.T) *changeHarness {
	t.Helper()
	_, p := rehearsalInstall(t)
	sealed, err := MasterKey(p).Seal(cluster.Interserver, "interserver-secret")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := cluster.Membership{ID: "c318", Name: "logline", Created: now, Interserver: sealed}
	for _, n := range []cluster.Node{
		{Name: "a", Addr: "10.0.0.11", Roles: cluster.FullNode, KeeperID: 1, Shard: 1},
		{Name: "b", Addr: "10.0.0.12", Roles: cluster.FullNode, KeeperID: 2, Shard: 1},
		{Name: "w", Addr: "10.0.0.13", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3},
		{Name: "c", Addr: "10.0.0.14", Roles: cluster.FullNode, KeeperID: 4, Shard: 2},
		{Name: "i", Addr: "10.0.0.15", Roles: []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}},
	} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := cluster.Local{Membership: m, This: "a"}.Marshal()
	if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
		t.Fatal(err)
	}
	h := &changeHarness{p: p, clients: map[string]*ch.Client{}, out: &strings.Builder{}}
	h.sys = &Sys{Log: &Log{Out: h.out}, Rehearsal: true}
	if err := writeClusterConfig(p, h.sys, cluster.Local{Membership: m, This: "a"}, "interserver-secret"); err != nil {
		t.Fatal(err)
	}
	st, _, err := OpenState(context.Background(), p, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h.st = st
	mdata, _ := m.Marshal()
	if _, err := st.Write(cluster.Document, mdata, state.Any); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "c", "i"} {
		if _, err := cluster.WriteNodeVersions(st, cluster.NodeVersions{Node: name, Engine: "1.4.0-dev", Seen: now}); err != nil {
			t.Fatal(err)
		}
	}
	docs, ev1, ev2 := "/clickhouse/tables/1/logline_meta/documents", "/clickhouse/tables/1/logline/events", "/clickhouse/tables/2/logline/events"
	f := &fakeCluster{t: t, nodes: map[string]*fakeCHNode{
		"a": {name: "a", shard: 1, events: 1000, tables: map[string]string{"logline.events": ev1, "logline_meta.documents": docs}},
		"b": {name: "b", shard: 1, events: 1003, tables: map[string]string{"logline.events": ev1, "logline_meta.documents": docs}},
		"c": {name: "c", shard: 2, events: 500, tables: map[string]string{"logline.events": ev2, "logline_meta.documents": docs}},
		"i": {name: "i", tables: map[string]string{"logline_meta.documents": docs}},
	},
		zk:      map[string]map[string]bool{docs: {"a": true, "b": true, "c": true, "i": true}, ev1: {"a": true, "b": true}, ev2: {"c": true}},
		hosts:   map[string]string{"a": "10.0.0.11", "b": "10.0.0.12", "c": "10.0.0.14", "i": "10.0.0.15"},
		raft:    map[int]string{1: "10.0.0.11:9234", 2: "10.0.0.12:9234", 3: "10.0.0.13:9234", 4: "10.0.0.14:9234"},
		keepers: map[int]bool{1: true, 2: true, 3: true, 4: true},
	}
	f.membership = func() cluster.Membership {
		data, _, err := st.Read(cluster.Document)
		if err != nil {
			t.Fatal(err)
		}
		m, err := cluster.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	h.f = f
	for name := range f.nodes {
		h.clients[name] = f.client(t, name)
	}
	h.opt = ClusterChangeOptions{Client: h.clients["a"], Actor: "tester", Keeper: f.keeper, Probe: f.probe, Poll: time.Millisecond, Wait: 200 * time.Millisecond,
		Open: func(n cluster.Node, addr string) (*ch.Client, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			fn := f.nodes[n.Name]
			if addr != n.Addr && addr != fn.addr {
				return nil, fmt.Errorf("dial tcp %s:8443: connection refused", addr)
			}
			return h.clients[n.Name], nil
		},
		Dial: func(ctx context.Context, addr string) error { return nil },
	}
	return h
}

func (h *changeHarness) run(t *testing.T, a cluster.Action, node, addr string, dry bool) (ClusterChangeResult, error) {
	t.Helper()
	o := h.opt
	o.Action, o.Node, o.Addr, o.DryRun = a, node, addr, dry
	return ClusterChange(context.Background(), h.p, h.sys, o)
}

func (h *changeHarness) membership(t *testing.T) cluster.Membership {
	t.Helper()
	return h.f.membership()
}

// TestClusterRemoveIngest: an ingest node goes at once, its state
// table's replica detached on it and dropped from Keeper, then the
// membership, this node's files and the version record follow.
func TestClusterRemoveIngest(t *testing.T) {
	h := newChangeHarness(t)
	res, err := h.run(t, cluster.ActionRemove, "i", "", false)
	if err != nil || !res.Done {
		t.Fatalf("remove i: %v\n%s", err, h.out)
	}
	m := h.membership(t)
	if m.Node("i") != nil || len(m.Nodes) != 4 {
		t.Fatalf("membership: %+v", m.Nodes)
	}
	if len(h.f.nodes["i"].detached) != 1 || hasKey(h.f.zk["/clickhouse/tables/1/logline_meta/documents"], "i") {
		t.Fatalf("i's replica: detached %v, zk %v", h.f.nodes["i"].detached, h.f.zk)
	}
	if _, _, err := h.st.Read(cluster.NodeDocument("i")); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("version record: %v", err)
	}
	loc, _, _ := LoadCluster(h.p)
	if loc.Node("i") != nil {
		t.Fatal("this node's cluster.json still has i")
	}
	users, _ := os.ReadFile(h.p.ClickHouseUsers())
	if strings.Contains(string(users), "10.0.0.15") {
		t.Fatal("users.xml still admits i")
	}
	for _, step := range []string{"[1/3]", "[2/3]", "[3/3]"} {
		if !strings.Contains(h.out.String(), step) {
			t.Fatalf("no step %s in:\n%s", step, h.out)
		}
	}
}

// TestClusterDrainAndRemoveReplica: a data replica is drained (out of
// cluster.xml everywhere, its twin synced and counted), then removed: its
// tables detached, its replicas dropped from Keeper, its Keeper out of
// the Raft configuration, the membership without it.
func TestClusterDrainAndRemoveReplica(t *testing.T) {
	h := newChangeHarness(t)
	res, err := h.run(t, cluster.ActionDrain, "b", "", false)
	if err != nil || !res.Done {
		t.Fatalf("drain b: %v\n%s", err, h.out)
	}
	m := h.membership(t)
	if !m.Node("b").IsDrained() || h.f.nodes["a"].events != 1003 {
		t.Fatalf("drained: %+v, a holds %d", m.Node("b"), h.f.nodes["a"].events)
	}
	xml, _ := os.ReadFile(h.p.ClickHouseClusterConfig())
	keepersXML, servers, _ := strings.Cut(string(xml), "<remote_servers>")
	if strings.Contains(servers, "<host>10.0.0.12</host>") || !strings.Contains(servers, "<host>10.0.0.11</host>") {
		t.Fatalf("cluster.xml still lists b:\n%s", xml)
	}
	if !strings.Contains(keepersXML, "<host>10.0.0.12</host>") {
		t.Fatal("b's Keeper left cluster.xml with the drain")
	}
	if !strings.Contains(h.out.String(), "a holds 1003 events, b 1003") {
		t.Fatalf("no count:\n%s", h.out)
	}

	// Removing it now skips the drain.
	h.out.Reset()
	res, err = h.run(t, cluster.ActionRemove, "b", "", false)
	if err != nil || !res.Done || len(res.Plan.Steps) != 6 {
		t.Fatalf("remove b: %v %+v\n%s", err, res.Plan, h.out)
	}
	m = h.membership(t)
	if m.Node("b") != nil || len(m.Keepers()) != 3 {
		t.Fatalf("membership: %+v", m.Nodes)
	}
	if _, ok := h.f.raft[2]; ok || len(h.f.raft) != 3 {
		t.Fatalf("raft: %v", h.f.raft)
	}
	for path, reps := range h.f.zk {
		if hasKey(reps, "b") {
			t.Fatalf("%s still has b", path)
		}
	}
	if len(h.f.nodes["b"].detached) != 2 {
		t.Fatalf("b's tables: %v", h.f.nodes["b"].detached)
	}
	xml, _ = os.ReadFile(h.p.ClickHouseClusterConfig())
	if strings.Contains(string(xml), "10.0.0.12") {
		t.Fatalf("cluster.xml still names b:\n%s", xml)
	}
}

// TestClusterRemoveRefusals: the last replica of a shard, the node the
// command runs on, a quorum that would not hold. Nothing changes.
func TestClusterRemoveRefusals(t *testing.T) {
	h := newChangeHarness(t)
	before, _, _ := h.st.Read(cluster.Document)
	check := func(node, want string) {
		t.Helper()
		_, err := h.run(t, cluster.ActionRemove, node, "", false)
		if !errors.Is(err, ErrChangeRefused) || !strings.Contains(err.Error(), want) {
			t.Fatalf("remove %s: %v", node, err)
		}
		after, _, _ := h.st.Read(cluster.Document)
		if string(after) != string(before) {
			t.Fatalf("remove %s changed the membership", node)
		}
	}
	check("c", "shard 2 alone")
	check("a", "the node this runs on")
	h.f.keepers[2], h.f.keepers[4] = false, false
	check("w", "3 of the 4 Keepers must agree")
	// The dry run says so and changes nothing either; it is not an error.
	res, err := h.run(t, cluster.ActionRemove, "w", "", true)
	if err != nil || !res.Plan.Refused() || res.Done {
		t.Fatalf("dry run: %v %+v", err, res)
	}
	// A replica whose ClickHouse still runs but did not answer us keeps
	// its replica active: the drop says what to do.
	h.f.keepers[2], h.f.keepers[4] = true, true
	h.f.nodes["b"].down = true
	_, err = h.run(t, cluster.ActionRemove, "b", "", false)
	if err == nil || !strings.Contains(err.Error(), "still active") {
		t.Fatalf("active replica: %v", err)
	}
}

// TestClusterRemoveWitness: a Keeper member is taken out of the Raft
// configuration on every Keeper, then the membership.
func TestClusterRemoveWitness(t *testing.T) {
	h := newChangeHarness(t)
	res, err := h.run(t, cluster.ActionRemove, "w", "", false)
	if err != nil || !res.Done {
		t.Fatalf("remove w: %v\n%s", err, h.out)
	}
	if _, ok := h.f.raft[3]; ok {
		t.Fatalf("raft: %v", h.f.raft)
	}
	m := h.membership(t)
	if m.Node("w") != nil || len(m.Keepers()) != 3 {
		t.Fatalf("membership: %+v", m.Nodes)
	}
	xml, _ := os.ReadFile(h.p.ClickHouseClusterConfig())
	if strings.Contains(string(xml), "10.0.0.13") {
		t.Fatal("cluster.xml still lists the witness's Keeper")
	}
	if !strings.Contains(h.out.String(), "Keepers 1=10.0.0.11, 2=10.0.0.12, 4=10.0.0.14 agree") {
		t.Fatalf("no check of the Keepers:\n%s", h.out)
	}
}

// TestClusterSetAddress: a data node with a Keeper moves; the mark first,
// the check at the new address, the Keeper moved with the same id, the
// address written, the replicas found registered there. A node that does
// not answer at the new address has the mark taken back.
func TestClusterSetAddress(t *testing.T) {
	h := newChangeHarness(t)
	// b does not answer at .22: the mark is taken back.
	_, err := h.run(t, cluster.ActionSetAddress, "b", "10.0.0.22", false)
	if err == nil || !strings.Contains(err.Error(), "the mark is taken back") {
		t.Fatalf("unreachable: %v", err)
	}
	if m := h.membership(t); m.Node("b").Moving != "" || m.Node("b").Addr != "10.0.0.12" || h.f.raft[2] != "10.0.0.12:9234" {
		t.Fatalf("after the failed check: %+v %v", m.Node("b"), h.f.raft)
	}
	// It answers there now, and its engine re-registers its replicas.
	h.f.nodes["b"].addr = "10.0.0.22"
	h.f.hosts["b"] = "10.0.0.22"
	h.out.Reset()
	res, err := h.run(t, cluster.ActionSetAddress, "b", "10.0.0.22", false)
	if err != nil || !res.Done {
		t.Fatalf("set-address: %v\n%s", err, h.out)
	}
	m := h.membership(t)
	if m.Node("b").Addr != "10.0.0.22" || m.Node("b").Moving != "" || h.f.raft[2] != "10.0.0.22:9234" || len(h.f.raft) != 4 {
		t.Fatalf("moved: %+v %v", m.Node("b"), h.f.raft)
	}
	xml, _ := os.ReadFile(h.p.ClickHouseClusterConfig())
	users, _ := os.ReadFile(h.p.ClickHouseUsers())
	if !strings.Contains(string(xml), "<host>10.0.0.22</host>") || strings.Contains(string(xml), "10.0.0.12") || strings.Contains(string(users), "10.0.0.12") || !strings.Contains(string(users), "10.0.0.22") {
		t.Fatalf("files:\n%s\n%s", xml, users)
	}
	if len(res.Notes) != 0 {
		t.Fatalf("notes: %v", res.Notes)
	}
	// An ingest node moves without a Keeper step.
	h.f.nodes["i"].addr = "10.0.0.25"
	h.f.hosts["i"] = "10.0.0.25"
	res, err = h.run(t, cluster.ActionSetAddress, "i", "10.0.0.25", false)
	if mi := h.membership(t); err != nil || len(res.Plan.Steps) != 6 || mi.Node("i").Addr != "10.0.0.25" {
		t.Fatalf("ingest: %v %+v", err, res.Plan)
	}
}

// TestApplyMembershipOwnAddress: the node itself, while it moves, listens
// on both addresses (the ones the host has) and its certificate covers
// both; once the new one is its address, the old one goes.
func TestApplyMembershipOwnAddress(t *testing.T) {
	h := newChangeHarness(t)
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	m := h.membership(t)
	m.Node("a").Moving = "10.0.0.21"
	changed, err := ApplyMembership(h.p, sys, m)
	if err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(h.p.ClickHouseConfig())
	if !strings.Contains(string(conf), "<listen_host>10.0.0.11</listen_host>\n    <listen_host>10.0.0.21</listen_host>") || strings.Count(string(conf), "<listen_host>") != 3 {
		t.Fatalf("listen while moving (%v):\n%s", changed, conf)
	}
	names, ips, _, err := CertInfo(h.p.ClickHouseCert())
	if err != nil || !coversIPs(ips, []net.IP{net.ParseIP("10.0.0.11"), net.ParseIP("10.0.0.21")}) || len(names) == 0 {
		t.Fatalf("certificate: %v %v", ips, err)
	}
	m.Node("a").Addr, m.Node("a").Moving = "10.0.0.21", ""
	if _, err := ApplyMembership(h.p, sys, m); err != nil {
		t.Fatal(err)
	}
	conf, _ = os.ReadFile(h.p.ClickHouseConfig())
	xml, _ := os.ReadFile(h.p.ClickHouseClusterConfig())
	if strings.Contains(string(conf), "10.0.0.11") || !strings.Contains(string(xml), "<interserver_https_host>10.0.0.21</interserver_https_host>") {
		t.Fatalf("after the move:\n%s\n%s", conf, xml)
	}
	if got := rewriteListen("a\n    <listen_host>x</listen_host>\nb\n    <listen_host>y</listen_host>\nc\n", []string{"1", "2"}); got != "a\n    <listen_host>1</listen_host>\n    <listen_host>2</listen_host>\nb\nc\n" {
		t.Fatalf("rewriteListen: %q", got)
	}
}
