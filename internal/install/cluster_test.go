// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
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

func testMembership(t *testing.T) cluster.Local {
	t.Helper()
	m := cluster.Membership{ID: "0123456789ab", Name: "prod", Created: time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC), Interserver: "sealed"}
	for _, n := range []cluster.Node{
		{Name: "a", Addr: "10.0.0.1", Roles: cluster.FullNode, KeeperID: 1},
		{Name: "b", Addr: "10.0.0.2", Roles: cluster.FullNode, KeeperID: 2},
		{Name: "w", Addr: "10.0.0.3", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3},
	} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	return cluster.Local{Membership: m, This: "a"}
}

func TestClusterXML(t *testing.T) {
	p := Paths{Root: "/"}
	loc := testMembership(t)
	out := ClusterXML(p, loc, "inter<secret>")
	var doc struct {
		HTTPS       int    `xml:"https_port"`
		TCPSecure   int    `xml:"tcp_port_secure"`
		Interserver int    `xml:"interserver_https_port"`
		InterHost   string `xml:"interserver_https_host"`
		Creds       struct {
			User     string `xml:"user"`
			Password string `xml:"password"`
		} `xml:"interserver_http_credentials"`
		SSL struct {
			Server struct {
				Cert string `xml:"certificateFile"`
				Key  string `xml:"privateKeyFile"`
				CA   string `xml:"caConfig"`
			} `xml:"server"`
			Client struct {
				CA   string `xml:"caConfig"`
				Mode string `xml:"verificationMode"`
			} `xml:"client"`
		} `xml:"openSSL"`
		Keeper struct {
			Port     int    `xml:"tcp_port"`
			ID       int    `xml:"server_id"`
			Log      string `xml:"log_storage_path"`
			Reconfig string `xml:"enable_reconfiguration"`
			Raft     []struct {
				ID   int    `xml:"id"`
				Host string `xml:"hostname"`
				Port int    `xml:"port"`
			} `xml:"raft_configuration>server"`
		} `xml:"keeper_server"`
		ZK []struct {
			Host string `xml:"host"`
			Port int    `xml:"port"`
		} `xml:"zookeeper>node"`
		Macros struct {
			Cluster string `xml:"cluster"`
			Shard   string `xml:"shard"`
			Replica string `xml:"replica"`
		} `xml:"macros"`
		DefaultPath string `xml:"default_replica_path"`
		DefaultName string `xml:"default_replica_name"`
		Remote      struct {
			Logline struct {
				Secret string `xml:"secret"`
				Shards []struct {
					Internal string `xml:"internal_replication"`
					Replicas []struct {
						Host   string `xml:"host"`
						Port   int    `xml:"port"`
						Secure int    `xml:"secure"`
					} `xml:"replica"`
				} `xml:"shard"`
			} `xml:"logline"`
		} `xml:"remote_servers"`
	}
	if err := xml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("cluster.xml does not parse: %v\n%s", err, out)
	}
	if doc.HTTPS != cluster.HTTPSPort || doc.TCPSecure != cluster.TCPSecurePort || doc.Interserver != cluster.InterserverPort || doc.InterHost != "10.0.0.1" {
		t.Errorf("ports: %+v", doc)
	}
	if doc.Creds.User != InterserverUser || doc.Creds.Password != "inter<secret>" || doc.Remote.Logline.Secret != "inter<secret>" {
		t.Errorf("credential not carried (escaped): %+v %q", doc.Creds, doc.Remote.Logline.Secret)
	}
	if doc.SSL.Server.Cert != "/etc/logline/clickhouse/tls/clickhouse.crt" || doc.SSL.Server.Key != "/etc/logline/clickhouse/tls/clickhouse.key" || doc.SSL.Server.CA != "/etc/logline/clickhouse/tls/ca.crt" || doc.SSL.Client.Mode != "strict" || doc.SSL.Client.CA != doc.SSL.Server.CA {
		t.Errorf("tls: %+v", doc.SSL)
	}
	if doc.Keeper.ID != 1 || doc.Keeper.Port != cluster.KeeperPort || doc.Keeper.Reconfig != "true" || doc.Keeper.Log != "/var/lib/logline/keeper/log" || len(doc.Keeper.Raft) != 3 || doc.Keeper.Raft[2].Host != "10.0.0.3" || doc.Keeper.Raft[2].Port != cluster.KeeperRaftPort {
		t.Errorf("keeper: %+v", doc.Keeper)
	}
	if len(doc.ZK) != 3 || doc.ZK[1].Host != "10.0.0.2" || doc.ZK[1].Port != cluster.KeeperPort {
		t.Errorf("zookeeper: %+v", doc.ZK)
	}
	if doc.Macros.Cluster != ClusterName || doc.Macros.Shard != "1" || doc.Macros.Replica != "a" || doc.DefaultPath != "/clickhouse/tables/{shard}/{database}/{table}" || doc.DefaultName != "{replica}" {
		t.Errorf("macros: %+v %q %q", doc.Macros, doc.DefaultPath, doc.DefaultName)
	}
	// One shard of the two data nodes; the witness is no replica.
	if len(doc.Remote.Logline.Shards) != 1 || len(doc.Remote.Logline.Shards[0].Replicas) != 2 || doc.Remote.Logline.Shards[0].Replicas[1].Host != "10.0.0.2" || doc.Remote.Logline.Shards[0].Replicas[1].Port != cluster.TCPSecurePort || doc.Remote.Logline.Shards[0].Replicas[1].Secure != 1 || doc.Remote.Logline.Shards[0].Internal != "true" {
		t.Errorf("remote_servers: %+v", doc.Remote)
	}
	// A second shard: its own <shard> with its nodes, and on one of
	// them the {shard} macro is 2.
	if err := loc.Add(cluster.Node{Name: "c", Addr: "10.0.0.4", Roles: cluster.FullNode, KeeperID: 4, Shard: 2}); err != nil {
		t.Fatal(err)
	}
	var two struct {
		Macros struct {
			Shard string `xml:"shard"`
		} `xml:"macros"`
		Remote struct {
			Logline struct {
				Shards []struct {
					Replicas []struct {
						Host string `xml:"host"`
					} `xml:"replica"`
				} `xml:"shard"`
			} `xml:"logline"`
		} `xml:"remote_servers"`
	}
	if err := xml.Unmarshal([]byte(ClusterXML(p, loc, "x")), &two); err != nil {
		t.Fatal(err)
	}
	sh := two.Remote.Logline.Shards
	if two.Macros.Shard != "1" || len(sh) != 2 || len(sh[0].Replicas) != 2 || len(sh[1].Replicas) != 1 || sh[1].Replicas[0].Host != "10.0.0.4" {
		t.Errorf("two shards from node a: macro %s, %+v", two.Macros.Shard, sh)
	}
	loc.This = "c"
	two.Remote.Logline.Shards = nil
	if err := xml.Unmarshal([]byte(ClusterXML(p, loc, "x")), &two); err != nil {
		t.Fatal(err)
	}
	if two.Macros.Shard != "2" || len(two.Remote.Logline.Shards) != 2 {
		t.Errorf("node c's macro %s, %d shards", two.Macros.Shard, len(two.Remote.Logline.Shards))
	}
	loc.This = "a"
	loc.Nodes = loc.Nodes[:3]
	// The witness runs no ClickHouse server, and a node that is no Keeper
	// gets no keeper_server block.
	loc.This = "w"
	wout := ClusterXML(p, loc, "x")
	if !strings.Contains(wout, "<server_id>3</server_id>") || !strings.Contains(wout, "<interserver_https_host>10.0.0.3") {
		t.Errorf("witness xml:\n%s", wout)
	}
	loc.Nodes[0].KeeperID = 0
	loc.This = "a"
	if strings.Contains(ClusterXML(p, loc, "x"), "<keeper_server>") {
		t.Error("a node with no Keeper got a keeper_server block")
	}
	if !strings.Contains(KeeperDropIn(p), "ReadWritePaths=/var/lib/logline/keeper\n") {
		t.Errorf("drop-in:\n%s", KeeperDropIn(p))
	}
}

func TestClusterListenAndNetworks(t *testing.T) {
	loc := testMembership(t)
	if got := strings.Join(clusterListen(nil), ","); got != "127.0.0.1" {
		t.Errorf("single host listens on %s", got)
	}
	if got := strings.Join(clusterListen(&loc), ","); got != "127.0.0.1,10.0.0.1" {
		t.Errorf("node a listens on %s", got)
	}
	if got := strings.Join(clusterNetworks(&loc), ","); got != "127.0.0.1,::1,10.0.0.1,10.0.0.2,10.0.0.3" {
		t.Errorf("networks %s", got)
	}
	prof := Tune(16*gib, 8, "")
	cfg := ClickHouseConfigOn(Paths{Root: "/"}, prof, clusterListen(&loc))
	if strings.Count(cfg, "<listen_host>") != 2 || !strings.Contains(cfg, "<listen_host>10.0.0.1</listen_host>") {
		t.Errorf("config.xml listen hosts:\n%s", cfg)
	}
	users := ClickHouseUsersFrom("a", "b", prof, prof.Search, clusterNetworks(&loc), true)
	if strings.Count(users, "<ip>10.0.0.2</ip>") != 2 {
		t.Errorf("users.xml networks (both accounts):\n%s", users)
	}
	if strings.Count(ClickHouseUsers("a", "b", prof, prof.Search), "<ip>") != 4 {
		t.Error("the single-host users.xml changed")
	}
	// A cluster node's search account reads the shards through
	// cluster(), which needs REMOTE; a single host's has none (D411-5).
	if !strings.Contains(users, "<query>GRANT REMOTE ON *.*</query>") {
		t.Errorf("a cluster node's search account lacks REMOTE:\n%s", users)
	}
	if single := ClickHouseUsers("a", "b", prof, prof.Search); strings.Contains(single, "REMOTE") {
		t.Errorf("a single host's search account holds REMOTE:\n%s", single)
	}
}

// A rehearsal of cluster init on a rehearsed install: the preflight's
// refusals, then the files it writes, with the install's own re-run
// keeping the cluster's listen hosts and networks.
func TestClusterInitRehearsal(t *testing.T) {
	root := t.TempDir()
	var out bytes.Buffer
	inst := New(Options{Root: root, Yes: true, Out: io.MultiWriter(&out, testWriter{t}), Profile: "small"}, "test")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := inst.Paths()
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	ctx := context.Background()
	for _, c := range []struct{ opt, want string }{
		{"", "not an IP address"},
		{"127.0.0.1", "not loopback"},
	} {
		if _, err := ClusterInit(ctx, p, sys, ClusterInitOptions{Addr: c.opt, Name: "a"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("addr %q: %v", c.opt, err)
		}
	}
	if _, err := ClusterInit(ctx, p, sys, ClusterInitOptions{Addr: "10.0.0.1", Name: "Bad"}); err == nil || !strings.Contains(err.Error(), "node name") {
		t.Errorf("bad name: %v", err)
	}
	if _, err := ClusterInit(ctx, Paths{Root: t.TempDir()}, sys, ClusterInitOptions{Addr: "10.0.0.1"}); err == nil || !strings.Contains(err.Error(), "no install found") {
		t.Errorf("no install: %v", err)
	}
	usersBefore, _ := os.ReadFile(p.ClickHouseUsers())
	res, err := ClusterInit(ctx, p, sys, ClusterInitOptions{Addr: "10.0.0.1", Name: "a", NoBackup: true})
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	// The accounts keep their passwords: the hashes in users.xml are the
	// install's (install.json holds the passwords sealed; init opens them).
	hashRe := regexp.MustCompile(`<password_sha256_hex>[0-9a-f]+</password_sha256_hex>`)
	usersAfter, _ := os.ReadFile(p.ClickHouseUsers())
	if hb, ha := hashRe.FindAllString(string(usersBefore), -1), hashRe.FindAllString(string(usersAfter), -1); len(hb) != 2 || strings.Join(hb, ",") != strings.Join(ha, ",") {
		t.Errorf("users.xml hashes changed: %v -> %v", hb, ha)
	}
	if res.Local.This != "a" || res.Local.Name != ClusterName || len(res.Local.ID) != 12 || len(res.Local.Nodes) != 1 || res.Local.Nodes[0].KeeperID != 1 || res.Local.Nodes[0].Addr != "10.0.0.1" {
		t.Errorf("membership: %+v", res.Local)
	}
	for _, f := range []string{p.ClusterState(), p.ClickHouseClusterConfig(), p.ClickHouseKeeperDropIn(), p.ClickHouseCert(), p.ClickHouseKey(), p.ClickHouseCA(), filepath.Join(p.KeeperData(), "log"), filepath.Join(p.KeeperData(), "snapshots")} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	loc, ok, err := LoadCluster(p)
	if err != nil || !ok || loc.This != "a" || loc.ID != res.Local.ID {
		t.Fatalf("cluster.json: %+v %v %v", loc, ok, err)
	}
	cfg, _ := os.ReadFile(p.ClickHouseConfig())
	users, _ := os.ReadFile(p.ClickHouseUsers())
	if !strings.Contains(string(cfg), "<listen_host>10.0.0.1</listen_host>") || !strings.Contains(string(users), "<ip>10.0.0.1</ip>") {
		t.Error("config.xml or users.xml do not admit the node's address")
	}
	cx, _ := os.ReadFile(p.ClickHouseClusterConfig())
	if !strings.Contains(string(cx), "<replica>a</replica>") || !strings.Contains(string(cx), "<hostname>10.0.0.1</hostname>") {
		t.Errorf("cluster.xml:\n%s", cx)
	}
	// The interserver credential is in cluster.xml in the clear (0640,
	// ClickHouse's) and in the membership sealed with the master key the
	// install made.
	if !secrets.IsSealed(loc.Interserver) {
		t.Error("the membership's interserver credential is not sealed")
	}
	inter, err := MasterKey(p).Open(cluster.Interserver, loc.Interserver)
	if err != nil || len(inter) != 32 || !strings.Contains(string(cx), "<password>"+inter+"</password>") {
		t.Errorf("the interserver credential in cluster.xml is not the membership's: %v", err)
	}
	names, ips, _, err := CertInfo(p.ClickHouseCert())
	if err != nil || !covers(names, []string{"localhost"}) || len(ips) != 2 {
		t.Errorf("clickhouse cert: %v %v %v", names, ips, err)
	}
	ca, _ := os.ReadFile(p.CACert())
	if cp, _ := os.ReadFile(p.ClickHouseCA()); string(cp) != string(ca) {
		t.Error("ClickHouse's copy of the CA certificate differs")
	}
	// A restart that fails puts the single-host configuration back and
	// leaves no membership, so init can be run again.
	root2 := t.TempDir()
	inst3 := New(Options{Root: root2, Yes: true, Out: io.Discard, Profile: "small"}, "test")
	if err := inst3.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	p2 := inst3.Paths()
	before, _ := os.ReadFile(p2.ClickHouseConfig())
	restarts := 0
	failOnce := func(context.Context) error {
		restarts++
		if restarts == 1 {
			return errors.New("boom")
		}
		return nil // the restart on the previous configuration
	}
	_, err = ClusterInit(ctx, p2, sys, ClusterInitOptions{Addr: "10.0.0.9", Name: "c", NoBackup: true, Restart: failOnce})
	if err == nil || !strings.Contains(err.Error(), "boom") || !strings.Contains(err.Error(), "previous configuration is back") {
		t.Fatalf("failed restart: %v", err)
	}
	after, _ := os.ReadFile(p2.ClickHouseConfig())
	if restarts != 2 || string(after) != string(before) || exists(p2.ClickHouseClusterConfig()) || exists(p2.ClickHouseKeeperDropIn()) || exists(p2.ClusterState()) {
		t.Error("the failed init did not put the single-host configuration back")
	}
	// Twice is refused.
	if _, err := ClusterInit(ctx, p, sys, ClusterInitOptions{Addr: "10.0.0.1", Name: "a"}); err == nil || !strings.Contains(err.Error(), "already node a") {
		t.Errorf("second init: %v", err)
	}
	// An install re-run keeps the cluster's listen hosts and networks and
	// the ClickHouse certificate.
	inst2 := New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small"}, "test")
	if err := inst2.Run(context.Background()); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	cfg, _ = os.ReadFile(p.ClickHouseConfig())
	users, _ = os.ReadFile(p.ClickHouseUsers())
	if !strings.Contains(string(cfg), "<listen_host>10.0.0.1</listen_host>") || !strings.Contains(string(users), "<ip>10.0.0.1</ip>") {
		t.Error("the re-run dropped the cluster's listen host or networks")
	}
	if _, err := os.Stat(p.ClickHouseCert()); err != nil {
		t.Error("the re-run lost the ClickHouse certificate")
	}
}
