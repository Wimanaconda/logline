// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
)

// upgradeLab is a made-up cluster for the refusals: a and b on shard 1,
// c alone on shard 2, a witness w and an ingest node i; b leads.
func upgradeLab(t *testing.T, this string) clusterFacts {
	t.Helper()
	m := cluster.Membership{ID: "abc123abc123", Name: "lab", Created: time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)}
	for _, n := range []cluster.Node{
		{Name: "a", Addr: "10.0.0.1", Roles: cluster.FullNode, KeeperID: 1, Shard: 1},
		{Name: "b", Addr: "10.0.0.2", Roles: cluster.FullNode, KeeperID: 2, Shard: 1},
		{Name: "w", Addr: "10.0.0.3", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3},
		{Name: "c", Addr: "10.0.0.4", Roles: cluster.FullNode, KeeperID: 4, Shard: 2},
		{Name: "i", Addr: "10.0.0.5", Roles: []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}},
	} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := clusterFacts{Loc: cluster.Local{Membership: m, This: this}, Versions: map[string]cluster.NodeVersions{}, Keepers: map[string]string{}, Replicas: map[string]string{}, Leader: "b", Now: now}
	for _, n := range m.Nodes {
		f.Versions[n.Name] = cluster.NodeVersions{Node: n.Name, Engine: "1.2.0", Roles: n.Roles, Seen: now}
		if n.KeeperID != 0 {
			f.Keepers[n.Name] = ""
		}
		if n.Has(cluster.RoleData) {
			f.Replicas[n.Name] = ""
		}
	}
	return f
}

func failed(r health.Report) []string {
	var out []string
	for _, c := range r {
		if c.Status == health.Fail {
			out = append(out, c.Name)
		}
	}
	return out
}

func warned(r health.Report, name string) bool {
	for _, c := range r {
		if c.Name == name && c.Status == health.Warn {
			return true
		}
	}
	return false
}

func message(r health.Report, name string) string {
	for _, c := range r {
		if c.Name == name {
			return c.Message
		}
	}
	return ""
}

// TestClusterRefusals walks the six refusals of D234-6 and what passes.
func TestClusterRefusals(t *testing.T) {
	setEngine := func(f *clusterFacts, node, v string) {
		r := f.Versions[node]
		r.Engine = v
		f.Versions[node] = r
	}
	// A whole cluster, the witness done, a data node that does not lead: nothing refused.
	f := upgradeLab(t, "a")
	setEngine(&f, "w", "1.3.0")
	r := clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 0 {
		t.Fatalf("a whole cluster refused: %v\n%+v", fails, r)
	}
	if msg := message(r, "cluster order"); !strings.Contains(msg, "b leads and goes last") {
		t.Errorf("order: %q", msg)
	}
	if msg := message(r, "cluster versions"); !strings.Contains(msg, "1.2.0: a, b, c, i; 1.3.0: w") {
		t.Errorf("versions: %q", msg)
	}
	if msg := message(r, "cluster round"); !strings.Contains(msg, "this node starts the round") {
		t.Errorf("round: %q", msg)
	}

	// The witness still on the old version, or without a record: a data
	// node is out of order; --force passes it with a warning.
	f = upgradeLab(t, "a")
	if fails := failed(clusterRefusals(f, "1.2.0", "1.3.0", false)); len(fails) != 1 || fails[0] != "cluster order" {
		t.Errorf("witness behind: %v", fails)
	}
	delete(f.Versions, "w")
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 1 || !strings.Contains(message(r, "cluster order"), "no version record") {
		t.Errorf("witness without a record: %v %q", fails, message(r, "cluster order"))
	}
	r = clusterRefusals(f, "1.2.0", "1.3.0", true)
	if fails := failed(r); len(fails) != 0 || !warned(r, "cluster order") {
		t.Errorf("--force on the order: %v", fails)
	}

	// The leader goes last among the data nodes.
	f = upgradeLab(t, "b")
	setEngine(&f, "w", "1.3.0")
	if fails := failed(clusterRefusals(f, "1.2.0", "1.3.0", false)); len(fails) != 1 || fails[0] != "cluster order" {
		t.Errorf("the leader first: %v", fails)
	}
	setEngine(&f, "a", "1.3.0")
	setEngine(&f, "c", "1.3.0")
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 0 || !strings.Contains(message(r, "cluster order"), "the leader, last among the data nodes") {
		t.Errorf("the leader last: %v %q", fails, message(r, "cluster order"))
	}

	// An ingest node after the data nodes.
	f = upgradeLab(t, "i")
	setEngine(&f, "w", "1.3.0")
	if fails := failed(clusterRefusals(f, "1.2.0", "1.3.0", false)); len(fails) != 1 || fails[0] != "cluster order" {
		t.Errorf("an ingest node before the data nodes: %v", fails)
	}
	for _, n := range []string{"a", "b", "c"} {
		setEngine(&f, n, "1.3.0")
	}
	if fails := failed(clusterRefusals(f, "1.2.0", "1.3.0", false)); len(fails) != 0 {
		t.Errorf("an ingest node last: %v", fails)
	}

	// A Keeper vote missing, a replica unfit.
	f = upgradeLab(t, "a")
	setEngine(&f, "w", "1.3.0")
	f.Keepers["w"] = "not answering: connection refused"
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 1 || fails[0] != "cluster nodes" || !strings.Contains(message(r, "cluster nodes"), "keeper 3 (w): not answering") {
		t.Errorf("a Keeper missing: %v %q", fails, message(r, "cluster nodes"))
	}
	f.Keepers["w"] = ""
	f.Replicas["b"] = "replica read-only"
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 2 || fails[0] != "cluster nodes" || fails[1] != "cluster shard" {
		t.Errorf("the twin unfit: %v", fails)
	}
	if fails := failed(clusterRefusals(f, "1.2.0", "1.3.0", true)); len(fails) != 2 {
		t.Errorf("--force passed an unfit twin: %v", fails)
	}

	// A shard with one replica: refused, passed by --force.
	f = upgradeLab(t, "c")
	setEngine(&f, "w", "1.3.0")
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 1 || fails[0] != "cluster shard" || !strings.Contains(message(r, "cluster shard"), "shard 2 has no other replica") {
		t.Errorf("one replica: %v %q", fails, message(r, "cluster shard"))
	}
	r = clusterRefusals(f, "1.2.0", "1.3.0", true)
	if fails := failed(r); len(fails) != 0 || !warned(r, "cluster shard") {
		t.Errorf("--force on one replica: %v", fails)
	}

	// A third version, and a skipped minor.
	f = upgradeLab(t, "a")
	setEngine(&f, "w", "1.3.0")
	setEngine(&f, "c", "1.2.1")
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 1 || fails[0] != "cluster versions" || !strings.Contains(message(r, "cluster versions"), "three versions") {
		t.Errorf("a third version: %v %q", fails, message(r, "cluster versions"))
	}
	f = upgradeLab(t, "a")
	setEngine(&f, "w", "1.4.0")
	r = clusterRefusals(f, "1.2.0", "1.4.0", false)
	if fails := failed(r); len(fails) != 1 || fails[0] != "cluster versions" || !strings.Contains(message(r, "cluster versions"), "skips a minor release") {
		t.Errorf("a skipped minor: %v %q", fails, message(r, "cluster versions"))
	}
	if fails := failed(clusterRefusals(f, "1.2.0", "1.4.0", true)); len(fails) != 1 {
		t.Errorf("--force passed a skipped minor: %v", fails)
	}

	// A join reserved, a rebalance running.
	f = upgradeLab(t, "a")
	setEngine(&f, "w", "1.3.0")
	f.Loc.Joins = []cluster.Join{{Addr: "10.0.0.9", Shard: 3, KeeperID: 5}}
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 1 || fails[0] != "cluster changes" || !strings.Contains(message(r, "cluster changes"), "a bundle for 10.0.0.9 (shard 3)") {
		t.Errorf("a join reserved: %v %q", fails, message(r, "cluster changes"))
	}
	f.Loc.Joins = nil
	f.Rebalance = []string{"web-01"}
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 1 || !strings.Contains(message(r, "cluster changes"), "a rebalance moving 1 host") {
		t.Errorf("a rebalance: %v %q", fails, message(r, "cluster changes"))
	}

	// A round to another version is unfinished while a node is on it;
	// one to this version is joined.
	f = upgradeLab(t, "a")
	setEngine(&f, "w", "1.3.0")
	setEngine(&f, "c", "1.2.5")
	f.Round = &cluster.UpgradeRound{Target: "1.2.5", StartedBy: "c", Started: f.Now.Add(-time.Hour), Nodes: []cluster.UpgradedNode{{Node: "c"}}}
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); !contains(fails, "cluster round") {
		t.Errorf("a round to another version: %v", fails)
	}
	// The same round once its only node is rolled back (#368): over, not
	// unfinished, and this node starts the round to its own target.
	setEngine(&f, "c", "1.2.0")
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 0 || !strings.Contains(message(r, "cluster round"), "rolled back on every node that took it") {
		t.Errorf("a round rolled back everywhere: %v %q", fails, message(r, "cluster round"))
	}
	f.Round = &cluster.UpgradeRound{Target: "1.3.0", StartedBy: "w", Started: f.Now.Add(-time.Hour), Nodes: []cluster.UpgradedNode{{Node: "w"}}}
	r = clusterRefusals(f, "1.2.0", "1.3.0", false)
	if fails := failed(r); len(fails) != 0 || !strings.Contains(message(r, "cluster round"), "done: w") {
		t.Errorf("the round under way: %v %q", fails, message(r, "cluster round"))
	}

	// cluster.json without this node.
	f = upgradeLab(t, "")
	if fails := failed(clusterRefusals(f, "1.2.0", "1.3.0", false)); len(fails) != 1 || fails[0] != "cluster" {
		t.Errorf("no self: %v", fails)
	}
}

func TestMinorGap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.0", "1.2.1", 0}, {"1.2.0", "1.3.0-dev", 1}, {"1.2.3", "1.4.0", 2}, {"1.2.0", "2.0.0", 99}, {"1.3.0", "1.2.0", -1}, {"dev", "1.2.0", 0},
	} {
		if got := minorGap(c.a, c.b); got != c.want {
			t.Errorf("minorGap(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestWitnessUpgradeRehearsal: a host with cluster.json naming it the
// witness, a keeper.xml and no install.json is a witness to `upgrade`:
// the check reads its versions and passes, the upgrade keeps the old
// binary, copies this one, writes the units and the record, and the
// rollback puts the old binary and the old ClickHouse version back.
func TestWitnessUpgradeRehearsal(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	m := cluster.Membership{ID: "abc123abc123", Name: "lab", Created: time.Now().UTC()}
	for _, n := range []cluster.Node{
		{Name: "a", Addr: "10.0.0.1", Roles: cluster.FullNode, KeeperID: 1},
		{Name: "b", Addr: "10.0.0.2", Roles: cluster.FullNode, KeeperID: 2},
		{Name: "w", Addr: "10.0.0.3", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3},
	} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	loc := cluster.Local{Membership: m, This: "w"}
	for _, d := range []string{p.Etc(), p.KeeperEtc(), p.Bin(), p.OptBin(), p.Data(), p.Units()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := loc.Marshal()
	if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.KeeperConfig(), []byte(KeeperXML(p, loc)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Engine(), []byte("#!/bin/sh\necho 1.2.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Versions(), []byte(`{"clickhouse": "26.3.1.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	if _, ok := witnessHost(p); !ok {
		t.Fatal("not seen as a witness")
	}
	rep, rec := UpgradeCheck(context.Background(), p, sys, "1.3.0", false)
	if rep.Failed() || !strings.Contains(message(rep, "installed"), "witness w of cluster lab, Keeper 3") || rec.FromClickHouse != "26.3.1.1" || rec.ToEngine != "1.3.0" {
		t.Fatalf("witness check: %+v %+v", rep, rec)
	}
	if !strings.Contains(message(rep, "cluster quorum"), "rehearsal") {
		t.Errorf("quorum in rehearsal: %q", message(rep, "cluster quorum"))
	}

	var out bytes.Buffer
	opt := UpgradeOptions{Root: root, Yes: true, Out: &out, CacheDir: t.TempDir(), now: func() time.Time { return time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC) }}
	// Logline is open source since 1.9.0: --yes alone upgrades a witness,
	// and no agreement record is written.
	if err := Upgrade(context.Background(), opt, "1.3.0"); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out.String())
	}
	if exists(filepath.Join(p.EngineData(), "license-acceptance.json")) {
		t.Fatal("the upgrade wrote an agreement record")
	}
	// The old binary is a shell script; this test's binary replaces it
	// (and carries this source's strings, so the check is on the prefix).
	script := []byte("#!/bin/sh")
	if prev, err := os.ReadFile(p.PreviousEngine()); err != nil || !bytes.HasPrefix(prev, script) {
		t.Errorf("the previous binary was not kept: %v", err)
	}
	if now, _ := os.ReadFile(p.Engine()); bytes.HasPrefix(now, script) {
		t.Errorf("the engine binary was not replaced:\n%s", out.String())
	}
	for _, u := range []string{KeeperUnit, WitnessSyncUnit, WitnessSyncTimer} {
		if !exists(p.Unit(u)) {
			t.Errorf("%s not written", u)
		}
	}
	if have := Components(p); have["clickhouse"] != ClickHouseVersion {
		t.Errorf("versions.json after the upgrade: %v", have)
	}
	r, err := ReadUpgradeRecord(p)
	if err != nil || r.Outcome != "ok" || r.ToEngine != "1.3.0" || r.FromClickHouse != "26.3.1.1" || r.ToClickHouse != ClickHouseVersion || r.Backup != "" {
		t.Fatalf("record: %+v %v", r, err)
	}
	if !strings.Contains(out.String(), "Upgraded the witness") || !strings.Contains(out.String(), "ClickHouse 26.3.1.1 -> "+ClickHouseVersion) {
		t.Errorf("summary:\n%s", out.String())
	}

	// The witness's rollback check says nothing of an events table or a
	// pre-upgrade backup, and the record names no Vector (#361).
	rrep, rrec := RollbackCheck(context.Background(), opt)
	if rrep.Failed() || message(rrep, "events table") != "" || !strings.Contains(message(rrep, "data"), "a witness holds no events") || message(rrep, "vector") != "" || rrec.FromVector != "" || rrec.ToVector != "" {
		t.Errorf("the witness's rollback check: %+v %+v", rrep, rrec)
	}

	out.Reset()
	if err := Rollback(context.Background(), opt); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out.String())
	}
	if now, err := os.ReadFile(p.Engine()); err != nil || !bytes.HasPrefix(now, script) {
		t.Errorf("the previous binary is not back: %v", err)
	}
	if have := Components(p); have["clickhouse"] != "26.3.1.1" {
		t.Errorf("versions.json after the rollback: %v", have)
	}
	if r, err := ReadUpgradeRecord(p); err != nil || r.Outcome != "rolled-back" {
		t.Errorf("record after the rollback: %+v %v", r, err)
	}
	if logText, _ := os.ReadFile(filepath.Join(p.Logs(), "install.log")); !strings.Contains(string(logText), "Rolled") && !strings.Contains(out.String(), "Rolled the witness back") {
		t.Errorf("rollback summary:\n%s", out.String())
	}
}

// TestLeaveRound: a rollback takes its node out of the round to the
// version it left, and the last node out closes the round (#368).
func TestLeaveRound(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := &Log{Out: io.Discard}
	now := time.Date(2026, 11, 18, 17, 0, 0, 0, time.UTC)
	round := cluster.UpgradeRound{Target: "1.4.1", StartedBy: "a", Started: now, Nodes: []cluster.UpgradedNode{{Node: "a"}, {Node: "b"}}}
	if _, err := cluster.WriteUpgradeRound(st, round, ""); err != nil {
		t.Fatal(err)
	}
	read := func() *cluster.UpgradeRound {
		r, _, err := cluster.ReadUpgradeRound(st)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// A rollback from another version leaves the round alone.
	leaveRound(st, "a", "1.4.0", log)
	if r := read(); r == nil || len(r.Nodes) != 2 {
		t.Fatalf("a rollback from another version changed the round: %+v", r)
	}
	// a rolls back: b stays done.
	leaveRound(st, "a", "1.4.1", log)
	if r := read(); r == nil || r.Done("a") || !r.Done("b") {
		t.Fatalf("after a's rollback: %+v", r)
	}
	// Again for a: nothing to do.
	leaveRound(st, "a", "1.4.1", log)
	if r := read(); r == nil || len(r.Nodes) != 1 {
		t.Fatalf("a second rollback of a: %+v", r)
	}
	// b rolls back: no node is on 1.4.1, the round is closed.
	leaveRound(st, "b", "1.4.1", log)
	if r := read(); r != nil {
		t.Fatalf("the round is still open: %+v", r)
	}
	// No round: nothing happens.
	leaveRound(st, "b", "1.4.1", log)
}

// TestDoctorRolledBackRound: doctor's cluster upgrade check reads a round
// whose every upgraded node was rolled back as over, as the upgrade's own
// check does (#368); a round with a node still on its target is under way.
func TestDoctorRolledBackRound(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := upgradeLab(t, "a")
	for _, v := range f.Versions {
		if _, err := cluster.WriteNodeVersions(st, v); err != nil {
			t.Fatal(err)
		}
	}
	round := cluster.UpgradeRound{Target: "1.4.1", StartedBy: "i", Started: f.Now.Add(-time.Hour), Nodes: []cluster.UpgradedNode{{Node: "i"}}}
	if _, err := cluster.WriteUpgradeRound(st, round, ""); err != nil {
		t.Fatal(err)
	}
	check := func() health.Check {
		c := &checker{}
		c.versions(context.Background(), st, f.Loc, f.Now)
		for _, x := range c.r {
			if x.Name == "cluster upgrade" {
				return x
			}
		}
		t.Fatalf("no cluster upgrade check: %+v", c.r)
		return health.Check{}
	}
	// i is back on 1.2.0: the round was rolled back everywhere it went.
	if got := check(); got.Status != health.OK || !strings.Contains(got.Message, "rolled back on every node that took it (i)") {
		t.Errorf("a rolled-back round: %+v", got)
	}
	// i on 1.4.1: the round is under way.
	v := f.Versions["i"]
	v.Engine, v.Seen = "1.4.1", f.Now.Add(time.Minute)
	if _, err := cluster.WriteNodeVersions(st, v); err != nil {
		t.Fatal(err)
	}
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "under way since") {
		t.Errorf("a round under way: %+v", got)
	}
}
