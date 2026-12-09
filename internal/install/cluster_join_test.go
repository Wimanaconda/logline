// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// TestClusterBundleAndJoinRehearsal walks the second host's path on
// rehearsal roots: node a bundles, node b joins with the cluster's keys
// and passwords, a applies the membership with b in it, and a witness
// joins with a Keeper alone.
func TestClusterBundleAndJoinRehearsal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}

	rootA := t.TempDir()
	instA := New(Options{Root: rootA, Yes: true, Out: io.Discard, Profile: "small"}, "test")
	if err := instA.Run(ctx); err != nil {
		t.Fatalf("install a: %v", err)
	}
	pA := instA.Paths()
	if _, err := ClusterInit(ctx, pA, sys, ClusterInitOptions{Addr: "10.0.0.1", Name: "a", NoBackup: true, Now: clock}); err != nil {
		t.Fatalf("init: %v", err)
	}

	// The bundle: the cluster's keys, a join reserved in the membership.
	bundlePath := filepath.Join(t.TempDir(), "join.json")
	for _, bad := range []string{"", "127.0.0.1", "10.0.0.1", "nope"} {
		if _, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath, Addr: bad, Now: clock}); err == nil {
			t.Errorf("a bundle for %q was made", bad)
		}
	}
	b, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath, Addr: "10.0.0.2", Now: clock})
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	if usersA, _ := os.ReadFile(pA.ClickHouseUsers()); !strings.Contains(string(usersA), "<ip>10.0.0.2</ip>") {
		t.Error("node a does not admit the host the bundle is for")
	}
	keyText, _ := os.ReadFile(pA.MasterKey())
	caCert, _ := os.ReadFile(pA.CACert())
	caKey, _ := os.ReadFile(pA.CAKey())
	if b.KeeperID != 2 || b.Addr != "10.0.0.2" || b.From != "a" || b.Token == "" || b.MasterKey != strings.TrimSpace(string(keyText)) || b.CACert != string(caCert) || b.CAKey != string(caKey) {
		t.Errorf("bundle: keeper %d from %s, key/CA differ from node a's", b.KeeperID, b.From)
	}
	if !secrets.IsSealed(b.CHPassword) || !secrets.IsSealed(b.CHSearchPassword) {
		t.Error("the bundle's passwords are not sealed")
	}
	if b.Membership.FindJoin(b.Token) == nil || len(b.Membership.Joins) != 1 {
		t.Errorf("the bundle's membership does not carry its join: %+v", b.Membership.Joins)
	}
	locA, _, err := LoadCluster(pA)
	if err != nil || len(locA.Joins) != 1 || locA.Joins[0].KeeperID != 2 {
		t.Errorf("node a's copy does not carry the pending join: %v %+v", err, locA.Joins)
	}
	data, _ := os.ReadFile(bundlePath)
	if parsed, err := cluster.ParseBundle(data); err != nil || parsed.Token != b.Token || !strings.Contains(string(data), cluster.BundleNote) {
		t.Errorf("the bundle file: %v", err)
	}
	if _, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath, Addr: "10.0.0.3", Now: clock}); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("a bundle over an existing file: %v", err)
	}
	if _, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".x", Addr: "10.0.0.2", Now: clock}); err == nil || !strings.Contains(err.Error(), "not used yet") {
		t.Errorf("a second bundle for the same host: %v", err)
	}
	b2, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".2", Addr: "10.0.0.3", Now: clock})
	if err != nil || b2.KeeperID != 3 || b2.Shard != 1 {
		t.Fatalf("second bundle: %v, keeper %d, shard %d", err, b2.KeeperID, b2.Shard)
	}
	// A bundle for a new shard reserves the next number; one for a shard
	// that does not exist is refused, as are both flags at once.
	if _, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".x", Addr: "10.0.0.4", Shard: 2, Now: clock}); err == nil || !strings.Contains(err.Error(), "no shard 2") {
		t.Errorf("a bundle for a shard that does not exist: %v", err)
	}
	if _, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".x", Addr: "10.0.0.4", Shard: 1, NewShard: true, Now: clock}); err == nil || !strings.Contains(err.Error(), "give one of them") {
		t.Errorf("both shard flags: %v", err)
	}
	b3, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".3", Addr: "10.0.0.4", NewShard: true, Now: clock})
	if err != nil || b3.KeeperID != 4 || b3.Shard != 2 {
		t.Fatalf("new-shard bundle: %v, keeper %d, shard %d", err, b3.KeeperID, b3.Shard)
	}
	if locA, _, _ := LoadCluster(pA); locA.NextShard() != 3 || len(locA.Joins) != 3 {
		t.Errorf("the reserved shard is not in node a's copy: next %d, joins %+v", locA.NextShard(), locA.Joins)
	}
	// Only `add-shard` opens it; a witness takes no shard; `add-shard`
	// with a replica's bundle is refused.
	rootS := t.TempDir()
	pS := Paths{Root: rootS}
	for _, c := range []struct {
		opt  ClusterJoinOptions
		want string
	}{
		{ClusterJoinOptions{Bundle: b3, Name: "c", Now: clock}, "opens shard 2"},
		{ClusterJoinOptions{Bundle: b3, Name: "c", Witness: true, Now: clock}, "a witness takes no shard"},
		{ClusterJoinOptions{Bundle: b3, Name: "c", Witness: true, NewShard: true, Now: clock}, "do not go together"},
		{ClusterJoinOptions{Bundle: b2, Name: "c", NewShard: true, Now: clock}, "replica of shard 1"},
	} {
		if _, err := ClusterJoin(ctx, pS, sys, c.opt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("join wanting %q: %v", c.want, err)
		}
	}
	resC, err := ClusterJoin(ctx, pS, sys, ClusterJoinOptions{Bundle: b3, Name: "c", NewShard: true, Profile: "small", Version: "test", Out: io.Discard, Now: clock})
	if err != nil {
		t.Fatalf("add-shard: %v", err)
	}
	if resC.Shard != 2 || !resC.NewShard || resC.Local.Self().Shard != 2 || len(resC.Local.Shards()) != 2 {
		t.Errorf("add-shard result: shard %d new %v self %+v", resC.Shard, resC.NewShard, resC.Local.Self())
	}
	cxC, _ := os.ReadFile(pS.ClickHouseClusterConfig())
	if !strings.Contains(string(cxC), "<shard>2</shard>") || strings.Count(string(cxC), "<internal_replication>") != 2 {
		t.Errorf("node c's cluster.xml is not shard 2 of two:\n%s", cxC)
	}
	if got := stateTablePath("CREATE TABLE IF NOT EXISTS logline_meta.documents (`name` String) ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{shard}/{database}/{table}', '{replica}', version) ORDER BY name"); !strings.Contains(got, "'/clickhouse/tables/1/{database}/{table}'") {
		t.Errorf("the state table's path: %s", got)
	}

	// An ingest node: no Keeper and no shard in its bundle; its bundle
	// is refused for a witness and for add-shard; the join leaves it out
	// of remote_servers and without a Keeper of its own.
	if _, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".x", Addr: "10.0.0.5", Ingest: true, NewShard: true, Now: clock}); err == nil || !strings.Contains(err.Error(), "takes no shard") {
		t.Errorf("an ingest bundle with --new-shard: %v", err)
	}
	bi, err := ClusterBundle(ctx, pA, sys, ClusterBundleOptions{Out: bundlePath + ".i", Addr: "10.0.0.5", Ingest: true, Now: clock})
	if err != nil || !bi.Ingest || bi.KeeperID != 0 || bi.Shard != 0 {
		t.Fatalf("ingest bundle: %v, ingest %v keeper %d shard %d", err, bi.Ingest, bi.KeeperID, bi.Shard)
	}
	dataI, _ := os.ReadFile(bundlePath + ".i")
	if parsed, err := cluster.ParseBundle(dataI); err != nil || !parsed.Ingest || parsed.Shard != 0 {
		t.Errorf("the ingest bundle file: %v, shard %d", err, parsed.Shard)
	}
	rootI := t.TempDir()
	pI := Paths{Root: rootI}
	for _, c := range []struct {
		opt  ClusterJoinOptions
		want string
	}{
		{ClusterJoinOptions{Bundle: bi, Name: "i", Witness: true, Now: clock}, "for an ingest node"},
		{ClusterJoinOptions{Bundle: bi, Name: "i", NewShard: true, Now: clock}, "opens no shard"},
	} {
		if _, err := ClusterJoin(ctx, pI, sys, c.opt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("join wanting %q: %v", c.want, err)
		}
	}
	resI, err := ClusterJoin(ctx, pI, sys, ClusterJoinOptions{Bundle: bi, Name: "i", Profile: "small", Version: "test", Out: io.Discard, Now: clock})
	if err != nil {
		t.Fatalf("ingest join: %v", err)
	}
	if self := resI.Local.Self(); self == nil || self.Has(cluster.RoleData) || !self.Has(cluster.RoleIngest) || !self.Has(cluster.RoleEngine) || self.KeeperID != 0 || self.Shard != 0 {
		t.Errorf("ingest node: %+v", resI.Local.Self())
	}
	if !IngestNode(pI) || IngestNode(pS) {
		t.Error("IngestNode says otherwise")
	}
	cxI, _ := os.ReadFile(pI.ClickHouseClusterConfig())
	if strings.Contains(string(cxI), "<keeper_server>") || !strings.Contains(string(cxI), "<zookeeper>") || strings.Contains(string(cxI), "<host>10.0.0.5</host>") || !strings.Contains(string(cxI), "<host>10.0.0.1</host>") {
		t.Errorf("the ingest node's cluster.xml: a Keeper of its own, no Keepers to use, or itself in remote_servers:\n%s", cxI)
	}

	// Node b: the refusals, then the join.
	rootB := t.TempDir()
	pB := Paths{Root: rootB}
	for _, c := range []struct {
		p    Paths
		opt  ClusterJoinOptions
		want string
	}{
		{pA, ClusterJoinOptions{Bundle: b, Name: "b", Now: clock}, "is node a of cluster"},
		{pB, ClusterJoinOptions{Bundle: b, Name: "a", Now: clock}, "already has a node named"},
		{pB, ClusterJoinOptions{Bundle: b, Addr: "10.0.0.9", Name: "b", Now: clock}, "made for 10.0.0.2"},
		{pB, ClusterJoinOptions{Bundle: b, Name: "b", Now: func() time.Time { return now.Add(cluster.JoinTTL + time.Hour) }}, "expired"},
	} {
		if _, err := ClusterJoin(ctx, c.p, sys, c.opt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("join wanting %q: %v", c.want, err)
		}
	}
	bad := b
	bad.Token = "ffff"
	if _, err := ClusterJoin(ctx, pB, sys, ClusterJoinOptions{Bundle: bad, Name: "b", Now: clock}); err == nil || !strings.Contains(err.Error(), "not in its own membership") {
		t.Errorf("a foreign token: %v", err)
	}
	bad = b
	bad.Addr = "10.0.0.9"
	if _, err := ClusterJoin(ctx, pB, sys, ClusterJoinOptions{Bundle: bad, Name: "b", Now: clock}); err == nil || !strings.Contains(err.Error(), "not in its own membership") {
		t.Errorf("an edited address: %v", err)
	}
	// Logline is open source since 1.9.0: a join needs no agreement, and
	// --accept-license is accepted and ignored. Nothing license-related is
	// written: no acceptance record, no license file, even when a 1.8
	// leader's bundle carries one.
	b.License = "-----BEGIN LOGLINE LICENSE-----\nfrom a 1.8 leader\n-----END LOGLINE LICENSE-----\n"
	res, err := ClusterJoin(ctx, pB, sys, ClusterJoinOptions{Bundle: b, Addr: "10.0.0.2", Name: "b", Profile: "small", Version: "test", Out: io.Discard, Now: clock})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	for _, f := range []string{pB.License(), filepath.Join(pB.EngineData(), "license-acceptance.json")} {
		if exists(f) {
			t.Errorf("the join wrote %s", f)
		}
	}
	if res.KeeperID != 2 || res.Local.This != "b" || len(res.Local.Nodes) != 2 || !res.Local.Self().Has(cluster.RoleData) {
		t.Errorf("join result: %+v", res)
	}
	// The cluster's key and CA, not new ones; the same passwords, so the
	// same hashes in users.xml; the store in ClickHouse.
	if keyB, _ := os.ReadFile(pB.MasterKey()); string(keyB) != string(keyText) {
		t.Error("node b has a master key of its own")
	}
	if caB, _ := os.ReadFile(pB.CACert()); string(caB) != string(caCert) {
		t.Error("node b has a CA of its own")
	}
	hashRe := regexp.MustCompile(`<password_sha256_hex>[0-9a-f]+</password_sha256_hex>`)
	usersA, _ := os.ReadFile(pA.ClickHouseUsers())
	usersB, _ := os.ReadFile(pB.ClickHouseUsers())
	if ha, hb := hashRe.FindAllString(string(usersA), -1), hashRe.FindAllString(string(usersB), -1); len(ha) != 2 || strings.Join(ha, ",") != strings.Join(hb, ",") {
		t.Errorf("the accounts differ between the nodes: %v %v", ha, hb)
	}
	// b's own address is a node's and a pending join's in the bundle's
	// snapshot of the membership: admitted once.
	if !strings.Contains(string(usersB), "<ip>10.0.0.1</ip>") || strings.Count(string(usersB), "<ip>10.0.0.2</ip>") != 2 {
		t.Error("node b's users.xml does not admit both nodes once per account")
	}
	if env, err := ReadEnv(pB.EngineEnv()); err != nil || env[StoreEnv] != "clickhouse" {
		t.Errorf("node b's store: %v %q", err, env[StoreEnv])
	}
	for _, f := range []string{pB.ClusterState(), pB.ClickHouseClusterConfig(), pB.ClickHouseKeeperDropIn(), pB.ClickHouseCert(), pB.ClickHouseKey(), pB.ClickHouseCA(), filepath.Join(pB.KeeperData(), "snapshots"), pB.ServerCert()} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("node b is missing %s", f)
		}
	}
	cx, _ := os.ReadFile(pB.ClickHouseClusterConfig())
	for _, want := range []string{"<replica>b</replica>", "<server_id>2</server_id>", "<hostname>10.0.0.1</hostname>", "<hostname>10.0.0.2</hostname>", "<host>10.0.0.1</host>", "<host>10.0.0.2</host>"} {
		if !strings.Contains(string(cx), want) {
			t.Errorf("node b's cluster.xml lacks %s", want)
		}
	}
	if cfg, _ := os.ReadFile(pB.ClickHouseConfig()); !strings.Contains(string(cfg), "<listen_host>10.0.0.2</listen_host>") {
		t.Error("node b's config.xml does not listen on its address")
	}
	// Joining again: another cluster's bundle is refused, another name
	// is refused, and the same bundle under the same name runs the join
	// through once more (the live membership, which the rehearsal does
	// not reach, is what says a finished join is not run twice).
	other := b2
	other.Membership.ID = "000000000000"
	if _, err := ClusterJoin(ctx, pB, sys, ClusterJoinOptions{Bundle: other, Now: clock}); err == nil || !strings.Contains(err.Error(), "began joining cluster") {
		t.Errorf("another cluster's bundle on a joining host: %v", err)
	}
	if _, err := os.Stat(pB.ClusterJoining()); err != nil {
		t.Error("the rehearsed join, which writes no membership, left no marker")
	}
	if _, err := ClusterJoin(ctx, pB, sys, ClusterJoinOptions{Bundle: b, Name: "c", Now: clock}); err == nil || !strings.Contains(err.Error(), "began joining as node b") {
		t.Errorf("another name on a joined host: %v", err)
	}
	if again, err := ClusterJoin(ctx, pB, sys, ClusterJoinOptions{Bundle: b, Profile: "small", Version: "test", Out: io.Discard, Now: clock}); err != nil || again.Local.This != "b" {
		t.Errorf("the join run again: %v %+v", err, again.Local.This)
	}
	if usersB2, _ := os.ReadFile(pB.ClickHouseUsers()); string(usersB2) != string(usersB) {
		t.Error("the join run again rewrote users.xml differently")
	}

	// Node a applies the membership as b's join leaves it in the store
	// (b's token consumed, b a node, the witness's bundle still pending):
	// cluster.json and cluster.xml change once, users.xml not at all,
	// since b's address was admitted with the bundle.
	locA, _, _ = LoadCluster(pA)
	after := locA.Membership
	if _, err := after.Consume(b.Token, now); err != nil {
		t.Fatal(err)
	}
	if err := after.Add(*res.Local.Self()); err != nil {
		t.Fatal(err)
	}
	locB := cluster.Local{Membership: after, This: "b"}
	changed, err := ApplyMembership(pA, sys, locB.Membership)
	// Between the two, the bundles node a made that are done with go
	// (D328-2): this test's clock is a week back, so they read as expired.
	if err != nil || len(changed) < 2 || changed[0] != "cluster.json" || changed[len(changed)-1] != "cluster.xml" {
		t.Fatalf("apply: %v %v", changed, err)
	}
	for _, c := range changed[1 : len(changed)-1] {
		if !strings.Contains(c, "deleted (") {
			t.Fatalf("apply: %v", changed)
		}
	}
	cxA, _ := os.ReadFile(pA.ClickHouseClusterConfig())
	usersA, _ = os.ReadFile(pA.ClickHouseUsers())
	if !strings.Contains(string(cxA), "<hostname>10.0.0.2</hostname>") || !strings.Contains(string(cxA), "<host>10.0.0.2</host>") || !strings.Contains(string(cxA), "<replica>a</replica>") || !strings.Contains(string(usersA), "<ip>10.0.0.2</ip>") {
		t.Error("node a's files do not carry node b")
	}
	if ha := hashRe.FindAllString(string(usersA), -1); len(ha) != 2 || strings.Join(ha, ",") != strings.Join(hashRe.FindAllString(string(usersB), -1), ",") {
		t.Error("applying the membership changed node a's account hashes")
	}
	if changed, err := ApplyMembership(pA, sys, locB.Membership); err != nil || len(changed) != 0 {
		t.Errorf("a second apply changed %v: %v", changed, err)
	}
	foreign := locB.Membership
	foreign.ID = "000000000000"
	if _, err := ApplyMembership(pA, sys, foreign); err == nil || !strings.Contains(err.Error(), "cluster 000000000000's") {
		t.Errorf("another cluster's membership: %v", err)
	}
	without := locB.Membership
	without.Nodes = without.Nodes[1:]
	if _, err := ApplyMembership(pA, sys, without); err == nil || !strings.Contains(err.Error(), "node a is not in the membership") {
		t.Errorf("a membership without this node: %v", err)
	}
	if _, err := ApplyMembership(Paths{Root: t.TempDir()}, sys, locB.Membership); err == nil || !strings.Contains(err.Error(), "not in a cluster") {
		t.Errorf("a host outside the cluster: %v", err)
	}

	// A witness on a third host: a Keeper and nothing else.
	rootC := t.TempDir()
	pC := Paths{Root: rootC}
	resW, err := ClusterJoin(ctx, pC, sys, ClusterJoinOptions{Bundle: b2, Name: "w", Witness: true, Now: clock})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	if resW.KeeperID != 3 || !resW.Local.Self().Has(cluster.RoleWitness) || resW.Local.Self().Has(cluster.RoleData) {
		t.Errorf("witness result: %+v", resW.Local.Self())
	}
	for _, f := range []string{pC.KeeperConfig(), pC.Unit(KeeperUnit), pC.Unit(WitnessSyncUnit), pC.Unit(WitnessSyncTimer), pC.ClusterState(), pC.ClusterJoining(), filepath.Join(pC.KeeperData(), "log")} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("the witness is missing %s", f)
		}
	}
	if unit, _ := os.ReadFile(pC.Unit(WitnessSyncUnit)); !strings.Contains(string(unit), pC.Host(pC.Engine())+" cluster witness-sync") || !strings.Contains(string(unit), "After="+KeeperUnit) {
		t.Errorf("witness sync unit:\n%s", unit)
	}
	if timer, _ := os.ReadFile(pC.Unit(WitnessSyncTimer)); !strings.Contains(string(timer), "OnUnitActiveSec=1min") {
		t.Errorf("witness sync timer:\n%s", timer)
	}
	for _, f := range []string{pC.EngineEnv(), pC.MasterKey(), pC.ClickHouseConfig(), pC.CAKey()} {
		if exists(f) {
			t.Errorf("the witness has %s, which is not its business", f)
		}
	}
	kx, _ := os.ReadFile(pC.KeeperConfig())
	for _, want := range []string{"<server_id>3</server_id>", "<listen_host>10.0.0.3</listen_host>", "<id>1</id>", "<id>3</id>", "<enable_reconfiguration>true</enable_reconfiguration>"} {
		if !strings.Contains(string(kx), want) {
			t.Errorf("keeper.xml lacks %s", want)
		}
	}
	if unit, _ := os.ReadFile(pC.Unit(KeeperUnit)); !strings.Contains(string(unit), "keeper --config-file="+pC.Host(pC.KeeperConfig())) || !strings.Contains(string(unit), "User="+ClickHouseUser) {
		t.Errorf("keeper unit:\n%s", unit)
	}
	if locW, _, err := LoadCluster(pC); err != nil || locW.This != "w" || len(locW.Keepers()) != 2 {
		t.Errorf("the witness's copy: %v %+v", err, locW)
	}

	// Later joins reach the witness through the copy of the membership in
	// Keeper (#271): ApplyWitnessMembership is what `cluster witness-sync`
	// does with it. A fourth Keeper and an ingest node join after the
	// witness: both files follow, once; a membership of another cluster,
	// one without the witness, and a data node's own files are refused.
	later := resW.Local.Membership
	later.Nodes = append(later.Nodes,
		cluster.Node{Name: "c", Addr: "10.0.0.4", Roles: []cluster.Role{cluster.RoleData, cluster.RoleEngine, cluster.RoleIngest}, KeeperID: 4, Shard: 2, Added: clock()},
		cluster.Node{Name: "i", Addr: "10.0.0.5", Roles: []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}, Added: clock()})
	changed, err = ApplyWitnessMembership(pC, sys, later)
	if err != nil || strings.Join(changed, ",") != "cluster.json,keeper.xml" {
		t.Fatalf("the witness follows a later join: %v %v", changed, err)
	}
	if locW, _, err := LoadCluster(pC); err != nil || len(locW.Nodes) != len(later.Nodes) || len(locW.Keepers()) != 3 || locW.This != "w" {
		t.Errorf("the witness's copy after the joins: %v %+v", err, locW)
	}
	kx, _ = os.ReadFile(pC.KeeperConfig())
	if !strings.Contains(string(kx), "<id>4</id>") || !strings.Contains(string(kx), "<hostname>10.0.0.4</hostname>") || !strings.Contains(string(kx), "<server_id>3</server_id>") {
		t.Errorf("keeper.xml after the joins lacks the fourth Keeper or its own id:\n%s", kx)
	}
	if changed, err := ApplyWitnessMembership(pC, sys, later); err != nil || len(changed) != 0 {
		t.Errorf("the same membership again: %v %v", changed, err)
	}
	elsewhere := later
	elsewhere.ID = "ffffffffffff"
	if _, err := ApplyWitnessMembership(pC, sys, elsewhere); err == nil || !strings.Contains(err.Error(), "the membership is cluster") {
		t.Errorf("another cluster's membership: %v", err)
	}
	withoutW := later
	withoutW.Nodes = nil
	for _, n := range later.Nodes {
		if n.Name != "w" {
			withoutW.Nodes = append(withoutW.Nodes, n)
		}
	}
	if _, err := ApplyWitnessMembership(pC, sys, withoutW); err == nil || !strings.Contains(err.Error(), "node w is not in the membership") {
		t.Errorf("a membership without the witness: %v", err)
	}
	if _, err := ApplyWitnessMembership(pA, sys, later); err == nil || !strings.Contains(err.Error(), "is not a witness") {
		t.Errorf("a data node's files: %v", err)
	}
	if _, err := WitnessSync(context.Background(), pA, sys); err == nil || !strings.Contains(err.Error(), "not a witness") {
		t.Errorf("witness-sync on a data node: %v", err)
	}
	// In a rehearsal nothing reads Keeper: the sync says so, after the
	// units are in place.
	if _, err := WitnessSync(context.Background(), pC, sys); err == nil || !strings.Contains(err.Error(), "not in Keeper yet") {
		t.Errorf("witness-sync without the copy in Keeper: %v", err)
	}
	if _, err := os.Stat(pC.Unit(WitnessSyncTimer)); err != nil {
		t.Errorf("witness-sync must leave the timer in place: %v", err)
	}
	if lit := keeperLiteral(`{"a":"it's","b":"\\"}`); lit != `'{"a":"it\'s","b":"\\\\"}'` {
		t.Errorf("keeperLiteral: %s", lit)
	}
}
