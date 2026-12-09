// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/schema"
)

const storageDB = "logline_storage_test"

// The storage steps on a real ClickHouse in a container
// (LOGLINE_CH_CONTAINER names it; LOGLINE_CH_DSN reaches it): the
// rendered configuration with an added disk is accepted on a restart, the
// events table moves to the logline policy, parts move to the new disk,
// retiring it on a reload stops new parts and draining moves them back,
// and the status reads the disks and forecasts from complete days. The
// container's configuration is put back afterwards.
func TestStorageDisks(t *testing.T) {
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
	p := install.Paths{Root: "/"}
	st := install.Storage{Disks: []install.StorageDisk{{Name: "data2", Path: "/mnt/lldisk2"}}}
	t.Cleanup(func() {
		_ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+storageDB+"`")
		_ = exec.Command("docker", "exec", container, "rm", "-f", conf).Run()
		_ = restart(context.Background())
	})
	sh("mkdir -p /mnt/lldisk2/clickhouse && chown -R clickhouse:clickhouse /mnt/lldisk2 && cat > "+conf, install.StorageXML(p, st))
	if err := restart(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+storageDB+"`"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(storageDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	// Four days of events: three complete days and today.
	if err := client.Exec(ctx, fmt.Sprintf("INSERT INTO `%s`.`events` (`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`, `fields`) "+
		"SELECT toDateTime64(today() - number %% 4, 3) + toIntervalSecond(number), now64(3), 'main', 'h', 's', 'st', repeat('x', 200), '{}' FROM numbers(4000)", storageDB)); err != nil {
		t.Fatal(err)
	}
	client.Database = storageDB
	ops := &install.StorageOps{P: p, Client: client, DB: storageDB, Log: t.Logf}
	if err := ops.UsePolicy(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := install.ReadStorage(ctx, client, storageDB)
	if err != nil || s.Policy != install.StoragePolicy || len(s.Disks) != 2 {
		t.Fatalf("after the switch: %+v %v", s, err)
	}
	// Move two parts to the new disk by hand, as a rebalance would.
	res, err := client.Query(ctx, fmt.Sprintf("SELECT name FROM system.parts WHERE active AND database = '%s' AND table = 'events' ORDER BY name LIMIT 2", storageDB))
	if err != nil || len(res.Rows) != 2 {
		t.Fatalf("parts: %v %v", err, res)
	}
	for _, r := range res.Rows {
		if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MOVE PART '%s' TO DISK 'data2'", storageDB, r[0])); err != nil {
			t.Fatal(err)
		}
	}
	if s, _ := install.ReadStorage(ctx, client, storageDB); diskOf(s, "data2").Parts != 2 {
		t.Fatalf("data2: %+v", s.Disks)
	}
	// Retire on a reload: nothing new lands there, and draining empties it.
	st.Disks[0].Retired = true
	sh("cat > "+conf, install.StorageXML(p, st))
	if err := client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
		t.Fatal(err)
	}
	res, err = client.Query(ctx, fmt.Sprintf("SELECT name FROM system.parts WHERE active AND database = '%s' AND table = 'events' AND disk_name = 'default' LIMIT 1", storageDB))
	if err != nil || len(res.Rows) != 1 {
		t.Fatalf("a part on default: %v", err)
	}
	if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MOVE PART '%s' TO DISK 'data2'", storageDB, res.Rows[0][0])); err == nil || !strings.Contains(err.Error(), "Not enough space") {
		t.Errorf("a move to the retired disk: %v", err)
	}
	moves, err := ops.Move(ctx, install.MoveOptions{Drain: "data2"}, nil)
	if err != nil || len(moves) != 2 {
		t.Fatalf("drain: %v %+v", err, moves)
	}
	s, err = install.ReadStorage(ctx, client, storageDB)
	if err != nil {
		t.Fatal(err)
	}
	if d := diskOf(s, "data2"); !d.Retired || d.Parts != 0 {
		t.Errorf("retired data2: %+v", d)
	}
	for i := 0; i < 3; i++ {
		if err := client.Exec(ctx, fmt.Sprintf("INSERT INTO `%s`.`events` (`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`, `fields`) VALUES (now64(3), now64(3), 'main', 'h', 's', 'st', 'new', '{}')", storageDB)); err != nil {
			t.Fatal(err)
		}
	}
	if s, _ := install.ReadStorage(ctx, client, storageDB); diskOf(s, "data2").Parts != 0 {
		t.Errorf("a retired disk took new parts: %+v", s.Disks)
	}
	// The forecast: three complete days of events, so a daily size and
	// days left.
	if s.Daily <= 0 || s.DaysLeft <= 0 || s.Free <= 0 {
		t.Errorf("forecast: %+v", s)
	}
}

// The cold tier on a real ClickHouse: add-tier writes the configuration
// and restarts ClickHouse with the tier's volume; the retention
// reconciler, told the volume, gives the table a move clause from the
// hot window; ClickHouse's mover takes the parts whose every row is past
// its window to the tier, leaves a part an index that never moves pins,
// and searches count the same rows afterwards. Retiring the tier stops
// new parts, draining moves them back, and the next apply drops the
// move clause. The container's configuration is put back afterwards.
func TestStorageTier(t *testing.T) {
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
	root := t.TempDir()
	p := install.Paths{Root: root}
	t.Cleanup(func() {
		_ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+storageDB+"`")
		_ = exec.Command("docker", "exec", container, "rm", "-rf", conf, "/mnt/llcold").Run()
		_ = restart(context.Background())
	})
	sh("mkdir -p /mnt/llcold/clickhouse && chown -R clickhouse:clickhouse /mnt/llcold", "")
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+storageDB+"`"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(storageDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	// Four days of main events and some audit events three days back, in
	// the same part as that day's main events.
	for _, ins := range []string{
		"SELECT toDateTime64(today() - number %% 4, 3) + toIntervalSecond(number %% 3000), now64(3), 'main', 'h', 's', 'st', repeat('x', 200), '{}' FROM numbers(4000)",
		"SELECT toDateTime64(today() - 3, 3) + toIntervalSecond(number), now64(3), 'audit', 'h', 's', 'st', repeat('y', 200), '{}' FROM numbers(500)",
	} {
		if err := client.Exec(ctx, fmt.Sprintf("INSERT INTO `%s`.`events` (`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`, `fields`) "+ins, storageDB)); err != nil {
			t.Fatal(err)
		}
	}
	// One part a day, as a day's events settle into on a host.
	if err := client.Exec(ctx, "OPTIMIZE TABLE `"+storageDB+"`.`events` FINAL"); err != nil {
		t.Fatal(err)
	}
	client.Database = storageDB
	// The files land under the rehearsal root; the restart hook carries
	// the rendered storage.xml into the container, as the installed files
	// would be on a host.
	push := func() {
		t.Helper()
		b, err := os.ReadFile(p.ClickHouseStorageConfig())
		if err != nil {
			t.Fatal(err)
		}
		sh("cat > "+conf, string(b))
	}
	ops := &install.StorageOps{P: p, Sys: &install.Sys{Log: &install.Log{Out: io.Discard}, Rehearsal: true}, Client: client, DB: storageDB, Log: t.Logf,
		Restart: func(ctx context.Context) error { push(); return restart(ctx) }}
	if err := os.MkdirAll(p.On("/mnt/llcold"), 0o755); err != nil {
		t.Fatal(err)
	}
	tier, err := ops.AddTier(ctx, install.TierSpec{Kind: install.TierPath, Path: "/mnt/llcold"})
	if err != nil || tier.Name != "cold" {
		t.Fatalf("add-tier: %+v %v", tier, err)
	}
	s, err := install.ReadStorage(ctx, client, storageDB)
	if err != nil || s.Policy != install.StoragePolicy || diskOf(s, "cold").Volume != "cold" || diskOf(s, "default").Volume != "default" {
		t.Fatalf("after add-tier: %+v %v", s, err)
	}
	st, err := install.LoadStorage(p)
	if err != nil || st.ColdVolume() != "cold" {
		t.Fatalf("state: %+v %v", st, err)
	}
	if ts := install.TierStatuses(st, s); len(ts) != 1 || !ts[0].Known || ts[0].Parts != 0 || ts[0].Total <= 0 {
		t.Fatalf("tier status: %+v", ts)
	}
	// Thirty days of retention, a one-day hot window, and audit events
	// that never leave the host's disks.
	store, err := retention.Open(filepath.Join(root, "retention"))
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []struct {
		hot   bool
		index string
		days  int
	}{{false, retention.Default, 30}, {true, retention.Default, 1}, {true, "audit", 0}} {
		if set.hot {
			_, err = store.SetHot(set.index, set.days)
		} else {
			_, err = store.Set(set.index, set.days)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	rec := retention.New(store, client, storageDB, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rec.ColdVolume = func() string { return install.ColdVolume(p) }
	if _, err := rec.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	ttl := func() string {
		t.Helper()
		res, err := client.Query(ctx, fmt.Sprintf("SELECT engine_full FROM system.tables WHERE database = '%s' AND name = 'events'", storageDB))
		if err != nil || len(res.Rows) != 1 {
			t.Fatalf("engine_full: %v", err)
		}
		return fmt.Sprint(res.Rows[0][0])
	}
	if x := ttl(); !strings.Contains(x, "TO VOLUME 'cold'") || !strings.Contains(x, "multiIf(") || !strings.Contains(x, "toIntervalDay(30)") {
		t.Fatalf("TTL after apply: %s", x)
	}
	if rs := retention.ReadStatus(ctx, filepath.Join(root, "retention"), client, storageDB, "cold"); !rs.InSync || rs.ColdVolume != "cold" {
		t.Errorf("retention status: %+v", rs)
	}
	count := func(where string) int64 {
		t.Helper()
		res, err := client.Query(ctx, fmt.Sprintf("SELECT count() FROM `%s`.`events` WHERE %s", storageDB, where))
		if err != nil || len(res.Rows) != 1 {
			t.Fatalf("count %s: %v", where, err)
		}
		var n int64
		fmt.Sscan(fmt.Sprint(res.Rows[0][0]), &n)
		return n
	}
	dayTwo := count("index = 'main' AND toDate(_time) = today() - 2")
	// The mover takes the part two days back (every row past the window)
	// once the TTL is materialized; the part three days back holds audit
	// events and stays, as does today's.
	partsOn := func(disk string, day int) int64 {
		t.Helper()
		res, err := client.Query(ctx, fmt.Sprintf("SELECT count() FROM system.parts WHERE active AND database = '%s' AND table = 'events' AND disk_name = '%s' AND toDate(min_time) = today() - %d", storageDB, disk, day))
		if err != nil || len(res.Rows) != 1 {
			t.Fatalf("parts: %v", err)
		}
		var n int64
		fmt.Sscan(fmt.Sprint(res.Rows[0][0]), &n)
		return n
	}
	deadline := time.Now().Add(4 * time.Minute)
	for partsOn("cold", 2) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the part two days back did not move to the cold tier")
		}
		time.Sleep(2 * time.Second)
	}
	if partsOn("default", 2) != 0 || partsOn("cold", 3) != 0 || partsOn("default", 3) == 0 || partsOn("cold", 0) != 0 {
		t.Errorf("parts: day 2 default %d cold %d, day 3 default %d cold %d, today cold %d", partsOn("default", 2), partsOn("cold", 2), partsOn("default", 3), partsOn("cold", 3), partsOn("cold", 0))
	}
	if n := count("index = 'main'"); n != 4000 {
		t.Errorf("main events after the move: %d", n)
	}
	if n := count("index = 'audit'"); n != 500 {
		t.Errorf("audit events after the move: %d", n)
	}
	if n := count("index = 'main' AND toDate(_time) = today() - 2"); n != dayTwo {
		t.Errorf("events two days back: %d, were %d", n, dayTwo)
	}
	s, err = install.ReadStorage(ctx, client, storageDB)
	if err != nil || diskOf(s, "cold").Parts == 0 {
		t.Fatalf("status with parts on the tier: %+v %v", s, err)
	}
	if ts := install.TierStatuses(st, s); len(ts) != 1 || ts[0].Parts == 0 || ts[0].Bytes <= 0 {
		t.Errorf("tier status with parts: %+v", ts)
	}
	// Retire on a reload: nothing new lands there, draining empties it,
	// and the policy no longer names the volume.
	if _, err := ops.RetireTier(ctx, "cold"); err != nil {
		t.Fatal(err)
	}
	push()
	if err := client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
		t.Fatal(err)
	}
	res, err := client.Query(ctx, fmt.Sprintf("SELECT name FROM system.parts WHERE active AND database = '%s' AND table = 'events' AND disk_name = 'default' LIMIT 1", storageDB))
	if err != nil || len(res.Rows) != 1 {
		t.Fatalf("a part on default: %v", err)
	}
	if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MOVE PART '%s' TO VOLUME 'cold'", storageDB, res.Rows[0][0])); err == nil || !strings.Contains(err.Error(), "Not enough space") {
		t.Errorf("a move to the retired tier: %v", err)
	}
	moves, err := ops.MoveOffTier(ctx, "cold", nil)
	if err != nil || len(moves) == 0 {
		t.Fatalf("drain: %v %+v", err, moves)
	}
	if _, err := rec.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if x := ttl(); strings.Contains(x, "TO VOLUME") || !strings.Contains(x, "toIntervalDay(30)") {
		t.Errorf("TTL after the tier retired: %s", x)
	}
	st, _ = install.LoadStorage(p)
	s, err = install.ReadStorage(ctx, client, storageDB)
	if err != nil {
		t.Fatal(err)
	}
	if ts := install.TierStatuses(st, s); st.ColdVolume() != "" || len(ts) != 1 || !ts[0].Retired || ts[0].Parts != 0 {
		t.Errorf("after the drain: volume %q, tiers %+v", st.ColdVolume(), ts)
	}
	if n := count("index = 'main'"); n != 4000 {
		t.Errorf("main events after the drain: %d", n)
	}
}

const conf = "/etc/clickhouse-server/config.d/logline-storage-test.xml"

// containerShell runs a shell script in the ClickHouse container with
// stdin, failing the test on an error.
func containerShell(t *testing.T, container string) func(script, stdin string) {
	return func(script string, stdin string) {
		t.Helper()
		cmd := exec.Command("docker", "exec", "-i", container, "sh", "-c", script)
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
	}
}

// containerRestart restarts the container and waits for ClickHouse.
func containerRestart(client *ch.Client, container string) func(context.Context) error {
	return func(ctx context.Context) error {
		if out, err := exec.Command("docker", "restart", container).CombinedOutput(); err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		for i := 0; i < 60; i++ {
			if _, err := client.Ping(ctx); err == nil {
				return nil
			}
			time.Sleep(time.Second)
		}
		return fmt.Errorf("ClickHouse did not come back")
	}
}

func diskOf(s *install.StorageStatus, name string) install.DiskStatus {
	for _, d := range s.Disks {
		if d.Name == name {
			return d
		}
	}
	return install.DiskStatus{}
}
