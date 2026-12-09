// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
)

// writeClusterJSON makes the rehearsal install node this of a cluster of
// the named data nodes.
func writeClusterJSON(t *testing.T, p Paths, this string, nodes ...string) cluster.Local {
	t.Helper()
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline", Created: time.Now().UTC()}
	for i, n := range nodes {
		if err := m.Add(cluster.Node{Name: n, Addr: fmt.Sprintf("10.0.0.%d", i+1), Roles: cluster.FullNode, KeeperID: i + 1}); err != nil {
			t.Fatal(err)
		}
	}
	loc := cluster.Local{Membership: m, This: this}
	data, err := loc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
		t.Fatal(err)
	}
	return loc
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func logHas(f *fakeClickHouse, want string) bool {
	for _, s := range f.log {
		if strings.Contains(s, want) {
			return true
		}
	}
	return false
}

// TestBackupOnAClusterNode: the manifest records the node, the cluster
// and that the table was a replica, and the nightly backup is the
// leader's.
func TestBackupOnAClusterNode(t *testing.T) {
	_, p := rehearsalInstall(t)
	writeClusterJSON(t, p, "a", "a", "b")
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "p1", "p2")
	fake.replicated = true
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	m, err := verifyArchive(res.Archive)
	if err != nil {
		t.Fatal(err)
	}
	if m.Node != "a" || m.Cluster != "logline" || m.ClickHouse == nil || !m.ClickHouse.Replicated {
		t.Fatalf("manifest: node %q cluster %q clickhouse %+v", m.Node, m.Cluster, m.ClickHouse)
	}
	// No lease yet: this node takes the nightly backup.
	node, mine, err := NightlyBackupNode(ctx, p, client)
	if err != nil || !mine || node != "a" {
		t.Fatalf("no lease: %q %v %v", node, mine, err)
	}
	st, _, err := OpenState(ctx, p, client)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if ok, err := (&cluster.Lease{Store: st, Node: "b"}).Try(); err != nil || !ok {
		t.Fatalf("lease for b: %v %v", ok, err)
	}
	if node, mine, err := NightlyBackupNode(ctx, p, client); err != nil || mine || node != "b" {
		t.Fatalf("b leads: %q %v %v", node, mine, err)
	}
	// Doctor on the node that does not lead points at the leader.
	c := &checker{p: p, sys: sys, self: "a", leader: "b"}
	c.backup(time.Now())
	if len(c.r) != 1 || c.r[0].Status != health.OK || !strings.Contains(c.r[0].Message, "node b leads") {
		t.Fatalf("backup check on a follower: %+v", c.r)
	}
	// A single host, or a one-node cluster, backs up itself.
	writeClusterJSON(t, p, "a", "a")
	if _, mine, err := NightlyBackupNode(ctx, p, client); err != nil || !mine {
		t.Fatalf("one node: %v %v", mine, err)
	}
}

// TestRestoreOnAReplica: on a cluster node the events table takes the
// backup's partitions instead of being exchanged, what it replaced is
// kept in a plain table, and the host's cluster files survive the restore
// whatever the backup held.
func TestRestoreOnAReplica(t *testing.T) {
	_, p := rehearsalInstall(t)
	writeClusterJSON(t, p, "a", "a", "b")
	writeFile(t, p.ClickHouseClusterConfig(), "<cluster>old</cluster>\n")
	writeFile(t, p.ClusterJoining(), "joining\n")
	writeFile(t, p.ClickHouseCert(), "cert\n")
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "p1", "p2", "p3")
	fake.replicated = true
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	// Since the backup: the membership grew, the join finished, the
	// certificate was reissued, events came and went.
	loc := writeClusterJSON(t, p, "a", "a", "b", "c")
	membership := readFile(t, p.ClusterState())
	writeFile(t, p.ClickHouseClusterConfig(), "<cluster>new</cluster>\n")
	os.Remove(p.ClusterJoining())
	writeFile(t, p.ClickHouseCert(), "cert two\n")
	fake.tables["logline.events"] = []string{"p2", "p9"}

	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Actor: "tester", Version: "test"}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := strings.Join(sortedRows(fake.tables["logline.events"]), ","); got != "p1,p2,p3" {
		t.Errorf("events after the restore: %s", got)
	}
	if got := strings.Join(sortedRows(fake.tables["logline."+PreRestoreTable]), ","); got != "p2,p9" {
		t.Errorf("the replaced events: %s", got)
	}
	if _, ok := fake.tables["logline.events_restore"]; ok {
		t.Error("the scratch table was left behind")
	}
	for _, want := range []string{"CREATE TABLE `logline`.`events_restore` AS `logline`.`events`", "allow_different_table_def = 1", "REPLACE PARTITION ID 'p1' FROM `logline`.`events_restore`", "ATTACH PARTITION ID 'p9' FROM `logline`.`events`", "DROP PARTITION ID 'p9'"} {
		if !logHas(fake, want) {
			t.Errorf("ClickHouse never saw %q:\n%s", want, strings.Join(fake.log, "\n"))
		}
	}
	if logHas(fake, "EXCHANGE TABLES") {
		t.Error("the tables were exchanged on a replica")
	}
	// The host's cluster files, not the backup's.
	if got := readFile(t, p.ClusterState()); got != membership {
		t.Errorf("cluster.json is the backup's:\n%s", got)
	}
	if got := readFile(t, p.ClickHouseClusterConfig()); got != "<cluster>new</cluster>\n" {
		t.Errorf("cluster.xml is the backup's: %q", got)
	}
	if got := readFile(t, p.ClickHouseCert()); got != "cert two\n" {
		t.Errorf("the certificate is the backup's: %q", got)
	}
	if exists(p.ClusterJoining()) {
		t.Error("the backup's join marker came back")
	}
	// config.xml listens on this node's address again.
	if cfg := readFile(t, p.ClickHouseConfig()); !strings.Contains(cfg, loc.Self().Addr) {
		t.Errorf("config.xml does not listen on %s", loc.Self().Addr)
	}
	for _, leftover := range []string{p.Etc() + ".restore", p.Etc() + ".pre-restore"} {
		if exists(leftover) {
			t.Errorf("left behind: %s", leftover)
		}
	}
}

// TestRestoreClusterBackupOntoOneHost: a backup taken on a cluster node
// restores onto a single host as a plain table, and brings none of the
// cluster's files along.
func TestRestoreClusterBackupOntoOneHost(t *testing.T) {
	_, p := rehearsalInstall(t)
	writeClusterJSON(t, p, "a", "a", "b")
	writeFile(t, p.ClickHouseClusterConfig(), "<cluster/>\n")
	writeFile(t, p.ClickHouseCert(), "cert\n")
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "p1", "p2", "p3")
	fake.replicated = true
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	// The same install as a host that is not in a cluster.
	for _, path := range []string{p.ClusterState(), p.ClickHouseClusterConfig(), p.ClickHouseTLS()} {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	fake.replicated = false
	fake.tables["logline.events"] = []string{"x"}

	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Actor: "tester", Version: "test"}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := strings.Join(sortedRows(fake.tables["logline.events"]), ","); got != "p1,p2,p3" {
		t.Errorf("events after the restore: %s", got)
	}
	if got := strings.Join(fake.tables["logline."+PreRestoreTable], ","); got != "x" {
		t.Errorf("the replaced events: %s", got)
	}
	for _, want := range []string{"CREATE TABLE `logline`.`events_restore` AS `logline`.`events`", "allow_different_table_def = 1", "EXCHANGE TABLES"} {
		if !logHas(fake, want) {
			t.Errorf("ClickHouse never saw %q:\n%s", want, strings.Join(fake.log, "\n"))
		}
	}
	if logHas(fake, "REPLACE PARTITION") {
		t.Error("partitions were replaced on a single host")
	}
	for _, path := range []string{p.ClusterState(), p.ClickHouseClusterConfig(), p.ClickHouseCert()} {
		if exists(path) {
			t.Errorf("the backup's %s came along", p.Host(path))
		}
	}
	if cfg := readFile(t, p.ClickHouseConfig()); strings.Contains(cfg, "10.0.0.1") || !strings.Contains(cfg, "127.0.0.1") {
		t.Error("config.xml still listens on the cluster node's address")
	}
}

// writeShardedJSON is writeClusterJSON with a shard per node, "c/2".
func writeShardedJSON(t *testing.T, p Paths, this string, nodes ...string) cluster.Local {
	t.Helper()
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline", Created: time.Now().UTC()}
	for i, n := range nodes {
		name, shard, _ := strings.Cut(n, "/")
		s, err := strconv.Atoi(shard)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Add(cluster.Node{Name: name, Addr: fmt.Sprintf("10.0.0.%d", i+1), Roles: cluster.FullNode, KeeperID: i + 1, Shard: s}); err != nil {
			t.Fatal(err)
		}
	}
	loc := cluster.Local{Membership: m, This: this}
	data, err := loc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
		t.Fatal(err)
	}
	return loc
}

// TestBackupOnAShard: on a cluster of shards the manifest records the
// shard, the nightly backup of a shard is the node the leader recorded
// for it (the shard's first node without a record), and the backup is
// refused for the events table on a node of another shard.
func TestBackupOnAShard(t *testing.T) {
	_, p := rehearsalInstall(t)
	writeShardedJSON(t, p, "c", "a/1", "b/1", "d/2", "c/2")
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "p1", "p2")
	fake.replicated = true
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	m, err := verifyArchive(res.Archive)
	if err != nil {
		t.Fatal(err)
	}
	if m.Node != "c" || m.Shard != 2 {
		t.Fatalf("manifest: node %q shard %d", m.Node, m.Shard)
	}
	st, _, err := OpenState(ctx, p, client)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if ok, err := (&cluster.Lease{Store: st, Node: "b"}).Try(); err != nil || !ok {
		t.Fatalf("lease for b: %v %v", ok, err)
	}
	// b leads shard 1; shard 2 has no record: its first node by name, c.
	if node, mine, err := NightlyBackupNode(ctx, p, client); err != nil || !mine || node != "c" {
		t.Fatalf("no record: %q %v %v", node, mine, err)
	}
	// The leader records d for shard 2.
	if err := cluster.WriteBackupNodes(st, "b", map[int]string{1: "b", 2: "d"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if node, mine, err := NightlyBackupNode(ctx, p, client); err != nil || mine || node != "d" {
		t.Fatalf("recorded d: %q %v %v", node, mine, err)
	}
	c := &checker{p: p, sys: sys, self: "c", leader: "d", shard: 2}
	c.backup(time.Now())
	if len(c.r) != 1 || c.r[0].Status != health.OK || !strings.Contains(c.r[0].Message, "node d takes the nightly backup of shard 2") {
		t.Fatalf("backup check: %+v", c.r)
	}
	// The leader's check of every shard's last backup: shard 1 has none.
	if err := cluster.WriteShardBackup(st, cluster.ShardBackup{Shard: 2, Node: "d", Name: "n2", Time: time.Now(), OK: true, ClickHouse: true}); err != nil {
		t.Fatal(err)
	}
	loc, _, _ := LoadCluster(p)
	c = &checker{p: p, sys: sys}
	c.shardBackups(st, loc, time.Now())
	if len(c.r) != 1 || c.r[0].Status != health.Warn || !strings.Contains(c.r[0].Message, "shard 1: none recorded yet") || strings.Contains(c.r[0].Message, "shard 2") {
		t.Fatalf("shard backups: %+v", c.r)
	}
	if err := cluster.WriteShardBackup(st, cluster.ShardBackup{Shard: 1, Node: "b", Name: "n1", Time: time.Now(), OK: true, ClickHouse: true}); err != nil {
		t.Fatal(err)
	}
	c = &checker{p: p, sys: sys}
	c.shardBackups(st, loc, time.Now())
	if len(c.r) != 1 || c.r[0].Status != health.OK || !strings.Contains(c.r[0].Message, "shard 1: n1 on b") {
		t.Fatalf("shard backups: %+v", c.r)
	}
	// Restoring shard 2's events on a node of shard 1 is refused.
	writeShardedJSON(t, p, "a", "a/1", "b/1", "d/2", "c/2")
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Actor: "tester", Version: "test"}); err == nil || !strings.Contains(err.Error(), "holds the events of shard 2 and this node is on shard 1") {
		t.Fatalf("restore on another shard: %v", err)
	}
}
