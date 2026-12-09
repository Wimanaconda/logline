// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestClusterReport: a single host says it is not in a cluster and
// /api/health carries no cluster; a node reports its membership, its
// Keepers (one that does not answer), its tables and the leader.
func TestClusterReport(t *testing.T) {
	var root string
	cst, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"c\"]\n[\"UInt8\"]\n") // every query: a header and no rows
	}, func(c *Config) {
		root = c.Root
		c.LeaseHolder = func() (string, bool, error) { return "b", true, nil }
		c.ClusterState = cst
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/cluster", "")
	if code != 200 || body["in_cluster"] != false {
		t.Fatalf("single host: %d %v", code, body)
	}
	if _, body := call(t, env.admin, env.srv, "GET", "/api/health", ""); body["cluster"] != nil {
		t.Fatalf("/api/health on a single host carries a cluster: %v", body["cluster"])
	}

	p := install.Paths{Root: root}
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline", Created: time.Now().UTC()}
	for i, n := range []string{"a", "b"} {
		// 127.0.0.1 and an address nothing answers on: the Keeper probes fail fast.
		if err := m.Add(cluster.Node{Name: n, Addr: []string{"127.0.0.1", "192.0.2.1"}[i], Roles: cluster.FullNode, KeeperID: i + 1}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := (cluster.Local{Membership: m, This: "a"}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p.ClusterState()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/cluster", "")
	if code != 200 || body["in_cluster"] != true || body["this"] != "a" || body["quorum"] != false {
		t.Fatalf("node: %d %v", code, body)
	}
	// The one shard, its nodes, and why it was not read: this fake
	// ClickHouse has no replicated table, and b is not reached.
	if shards, _ := body["shards"].([]any); len(shards) != 1 || shards[0].(map[string]any)["shard"] != float64(1) ||
		len(shards[0].(map[string]any)["nodes"].([]any)) != 2 || shards[0].(map[string]any)["error"] == nil {
		t.Errorf("shards: %v", body["shards"])
	}
	nodes := body["nodes"].([]any)
	if len(nodes) != 2 || nodes[0].(map[string]any)["this"] != true || nodes[1].(map[string]any)["addr"] != "192.0.2.1" || nodes[0].(map[string]any)["shard"] != float64(1) {
		t.Errorf("nodes: %v", nodes)
	}
	keepers := body["keepers"].([]any)
	if len(keepers) != 2 || keepers[0].(map[string]any)["error"] == nil || keepers[0].(map[string]any)["error"] == "" {
		t.Errorf("keepers: %v", keepers)
	}
	tables := body["tables"].([]any)
	if len(tables) != 2 || tables[0].(map[string]any)["table"] != "events" || tables[0].(map[string]any)["replicated"] != false {
		t.Errorf("tables: %v", tables)
	}
	leader := body["leader"].(map[string]any)
	if leader["node"] != "b" || leader["valid"] != true || leader["this"] != nil {
		t.Errorf("leader: %v", leader)
	}
	backup := body["backup"].(map[string]any)
	if backup["nightly"] != false || backup["name"] != nil {
		t.Errorf("backup: %v", backup)
	}
	// No node has recorded its versions yet; then a records, and a
	// round is under way (D234-5).
	if nodes[0].(map[string]any)["engine"] != nil || body["versions"] != "no record: a, b" || body["upgrade"] != nil {
		t.Errorf("versions before any record: %v %v %v", nodes[0].(map[string]any)["engine"], body["versions"], body["upgrade"])
	}
	seen := time.Now().UTC().Add(-time.Hour)
	if _, err := cluster.WriteNodeVersions(cst, cluster.NodeVersions{Node: "a", Engine: "1.3.0", ClickHouse: "26.8.34.13", Vector: "0.61.0", Roles: cluster.FullNode, Seen: seen, Via: "engine"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.WriteUpgradeRound(cst, cluster.UpgradeRound{Target: "1.3.0", From: "1.2.0", StartedBy: "a", Started: seen, Nodes: []cluster.UpgradedNode{{Node: "a", From: "1.2.0", At: seen}}}, state.Absent); err != nil {
		t.Fatal(err)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/cluster", "")
	nodes = body["nodes"].([]any)
	a := nodes[0].(map[string]any)
	if a["engine"] != "1.3.0" || a["clickhouse"] != "26.8.34.13" || a["vector"] != "0.61.0" || a["stale"] != true || nodes[1].(map[string]any)["engine"] != nil {
		t.Errorf("node versions: %v", nodes)
	}
	if body["versions"] != "1.3.0: a; no record: b" {
		t.Errorf("versions: %v", body["versions"])
	}
	if up, ok := body["upgrade"].(map[string]any); !ok || up["target"] != "1.3.0" || up["started_by"] != "a" || len(up["nodes"].([]any)) != 1 {
		t.Errorf("upgrade: %v", body["upgrade"])
	}
	if _, body := call(t, env.admin, env.srv, "GET", "/api/health", ""); body["cluster"] == nil || body["cluster"].(map[string]any)["node"] != "a" {
		t.Fatalf("/api/health on a node: %v", body["cluster"])
	}
}
