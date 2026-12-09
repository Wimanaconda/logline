// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

const clusterDB = "logline_cluster_test"

// keeperConf is the test's stand-in for cluster.xml on the development
// container: an embedded Keeper and the replica macros, the way
// install.ClusterXML sets them, without the TLS ports (the container has
// no certificates).
const keeperConf = "/etc/clickhouse-server/config.d/logline-cluster-test.xml"

const keeperXML = `<clickhouse>
    <keeper_server>
        <tcp_port>9181</tcp_port>
        <server_id>1</server_id>
        <log_storage_path>/var/lib/clickhouse/coordination/log</log_storage_path>
        <snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots</snapshot_storage_path>
        <raft_configuration>
            <server><id>1</id><hostname>127.0.0.1</hostname><port>9234</port></server>
        </raft_configuration>
    </keeper_server>
    <zookeeper>
        <node><host>127.0.0.1</host><port>9181</port></node>
    </zookeeper>
    <macros>
        <cluster>logline</cluster>
        <shard>1</shard>
        <replica>a</replica>
    </macros>
    <default_replica_path>/clickhouse/tables/{shard}/{database}/{table}</default_replica_path>
    <default_replica_name>{replica}</default_replica_name>
</clickhouse>
`

// The conversion `cluster init` does, on a real ClickHouse with an
// embedded Keeper: the events table and the state's documents table,
// filled, are converted in place to their replicated engines and keep
// their rows, their TTL and their index, take inserts afterwards, and
// a second conversion is a no-op (the table is already replicated). The
// schema's replicated form creates a table with the same replica path
// shape, so a joining node's table is a replica of a converted one.
func TestClusterConvertReplicated(t *testing.T) {
	dsn, container := os.Getenv("LOGLINE_CH_DSN"), os.Getenv("LOGLINE_CH_CONTAINER")
	if dsn == "" || container == "" {
		t.Skip("LOGLINE_CH_DSN and LOGLINE_CH_CONTAINER not set")
	}
	ctx := context.Background()
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	sh, restart := containerShell(t, container), containerRestart(client, container)
	t.Cleanup(func() {
		_ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+clusterDB+"` SYNC")
		_ = exec.Command("docker", "exec", container, "rm", "-rf", keeperConf, "/var/lib/clickhouse/coordination").Run()
		_ = restart(context.Background())
	})
	sh("cat > "+keeperConf, keeperXML)
	if err := restart(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Query(ctx, "SELECT count() FROM system.zookeeper WHERE path = '/'"); err != nil {
		t.Fatalf("keeper: %v", err)
	}
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+clusterDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(clusterDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range state.Statements(clusterDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MODIFY TTL toDateTime(`_time`) + INTERVAL 30 DAY", clusterDB)); err != nil {
		t.Fatal(err)
	}
	if err := client.Exec(ctx, fmt.Sprintf("INSERT INTO `%s`.`events` (_time, _indextime, index, host, source, sourcetype, _raw) SELECT now() - number, now(), 'web', 'h', 's', 'nginx:access', concat('needle-', toString(number)) FROM numbers(5000)", clusterDB)); err != nil {
		t.Fatal(err)
	}
	if err := client.Exec(ctx, fmt.Sprintf("INSERT INTO `%s`.`documents` (name, version, deleted, data) VALUES ('a', 1, 0, 'x'), ('b', 2, 0, 'y')", clusterDB)); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"events", "documents"} {
		if err := install.ConvertReplicated(ctx, client, clusterDB, table); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
	}
	engines := map[string]string{}
	res, err := client.Query(ctx, fmt.Sprintf("SELECT name, engine, engine_full FROM system.tables WHERE database = '%s'", clusterDB))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Rows {
		engines[fmt.Sprint(r[0])] = fmt.Sprint(r[1]) + " " + fmt.Sprint(r[2])
	}
	if !strings.HasPrefix(engines["events"], "ReplicatedMergeTree ") || !strings.Contains(engines["events"], "TTL") {
		t.Errorf("events engine: %s", engines["events"])
	}
	if !strings.HasPrefix(engines["documents"], "ReplicatedReplacingMergeTree ") || !strings.Contains(engines["documents"], "version") {
		t.Errorf("documents engine: %s", engines["documents"])
	}
	count := func(table string) int64 {
		r, err := client.Query(ctx, fmt.Sprintf("SELECT count() FROM `%s`.`%s`", clusterDB, table))
		if err != nil {
			t.Fatal(err)
		}
		return toI(r.Rows[0][0])
	}
	if count("events") != 5000 || count("documents") != 2 {
		t.Fatalf("rows after the conversion: events %d documents %d", count("events"), count("documents"))
	}
	res, err = client.Query(ctx, fmt.Sprintf("SELECT name FROM system.data_skipping_indices WHERE database = '%s' AND table = 'events'", clusterDB))
	if err != nil || len(res.Rows) == 0 {
		t.Errorf("the events table's skip index did not survive: %v %v", res, err)
	}
	// Writable: an insert lands, and the replica reports so.
	if err := client.Exec(ctx, fmt.Sprintf("INSERT INTO `%s`.`events` (_time, _indextime, index, host, source, sourcetype, _raw) VALUES (now(), now(), 'web', 'h', 's', 'nginx:access', 'after')", clusterDB)); err != nil {
		t.Fatalf("insert after the conversion: %v", err)
	}
	if count("events") != 5001 {
		t.Errorf("rows after the insert: %d", count("events"))
	}
	rs, ok, err := install.ReadReplica(ctx, client, clusterDB, "events")
	if err != nil || !ok || rs.ReadOnly || rs.TotalReplicas != 1 || rs.ActiveReplicas != 1 {
		t.Errorf("replica status: %+v %v %v", rs, ok, err)
	}
	// The replicated form of the schema places a table under the same
	// path shape: creating the events table of another database with
	// it and reading its replica path shows the default macros at work.
	other := clusterDB + "_b"
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+other+"` SYNC") })
	for _, stmt := range append(schema.StatementsOn(other, true), state.StatementsOn(other, true)...) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatalf("replicated schema: %v", err)
		}
	}
	res, err = client.Query(ctx, fmt.Sprintf("SELECT table, zookeeper_path, replica_name FROM system.replicas WHERE database IN ('%s', '%s') ORDER BY database, table", clusterDB, other))
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{}
	for _, r := range res.Rows {
		paths[fmt.Sprint(r[0])+"@"+fmt.Sprint(r[1])] = fmt.Sprint(r[2])
	}
	for _, want := range []string{
		"events@/clickhouse/tables/1/" + clusterDB + "/events",
		"documents@/clickhouse/tables/1/" + clusterDB + "/documents",
		"events@/clickhouse/tables/1/" + other + "/events",
		"documents@/clickhouse/tables/1/" + other + "/documents",
	} {
		if paths[want] != "a" {
			t.Errorf("replica %s missing or not replica a: %v", want, paths)
		}
	}
}

func toI(v any) int64 {
	var n int64
	fmt.Sscan(fmt.Sprint(v), &n)
	return n
}
