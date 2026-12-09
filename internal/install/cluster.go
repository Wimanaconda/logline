// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

// The cluster's files on a node (docs/CLUSTER.md).
func (p Paths) ClusterState() string { return filepath.Join(p.Etc(), "cluster.json") }
func (p Paths) ClickHouseClusterConfig() string {
	return filepath.Join(p.ClickHouseEtc(), "config.d", "cluster.xml")
}
func (p Paths) ClickHouseTLS() string  { return filepath.Join(p.ClickHouseEtc(), "tls") }
func (p Paths) ClickHouseCert() string { return filepath.Join(p.ClickHouseTLS(), "clickhouse.crt") }
func (p Paths) ClickHouseKey() string  { return filepath.Join(p.ClickHouseTLS(), "clickhouse.key") }
func (p Paths) ClickHouseCA() string   { return filepath.Join(p.ClickHouseTLS(), "ca.crt") }
func (p Paths) KeeperData() string     { return filepath.Join(p.Data(), "keeper") }
func (p Paths) ClickHouseKeeperDropIn() string {
	return filepath.Join(p.Units(), ClickHouseUnit+".d", "keeper.conf")
}

// ClusterName is the name of the one cluster in remote_servers and the
// {cluster} macro.
const ClusterName = "logline"

// InterserverUser is the account replicas fetch parts from each other
// with; its password is the membership's Interserver credential.
const InterserverUser = "logline-interserver"

// PreClusterPrefix names the backup `cluster init` takes first.
const PreClusterPrefix = "pre-cluster"

// LoadCluster reads this node's copy of the membership; ok is false on a
// host that is not in a cluster.
func LoadCluster(p Paths) (cluster.Local, bool, error) {
	return cluster.ReadLocal(p.ClusterState())
}

// EventsTable is the table this host writes events to: Vector's sink,
// the engine's own samples and a saved search's index action. On a data
// or ingest node of a cluster it is the Distributed table over the
// shards (docs/CLUSTER.md, "Shards"), whose inserts the renderer and the
// engine make synchronous; a host alone, or a witness, writes to events.
// Every writer of Vector's configuration decides with this one function:
// a configuration naming events on an ingest node, where events is itself
// a Distributed table, sends the batches asynchronously and the shards
// refuse the flush (#270).
func EventsTable(loc *cluster.Local) string {
	if loc != nil {
		if self := loc.Self(); self != nil && (self.Has(cluster.RoleData) || self.Has(cluster.RoleIngest)) {
			return schema.DistributedTable
		}
	}
	return "events"
}

// clusterListen is what ClickHouse listens on: loopback, and on a cluster
// node this node's address, so the other nodes reach it.
func clusterListen(loc *cluster.Local) []string {
	hosts := []string{"127.0.0.1"}
	if loc != nil {
		if self := loc.Self(); self != nil && self.Addr != "" {
			hosts = append(hosts, self.Addr)
		}
	}
	return hosts
}

// clusterNetworks is where the database accounts may connect from:
// loopback, and on a cluster every node's address, the address a node
// is moving to (cluster set-address) and the address of every host with
// a bundle pending, each once.
func clusterNetworks(loc *cluster.Local) []string {
	nets := []string{"127.0.0.1", "::1"}
	if loc != nil {
		seen := map[string]bool{}
		for _, a := range append(append(loc.Addrs(), loc.MovingAddrs()...), loc.Expected()...) {
			if !seen[a] {
				seen[a] = true
				nets = append(nets, a)
			}
		}
	}
	return nets
}

// ClusterXML renders config.d/cluster.xml for one node: the TLS ports the
// other nodes use, the interserver port and credential replicas fetch
// parts with, the embedded Keeper when this node runs one, where the
// Keepers are, the macros and default paths that make `ENGINE =
// ReplicatedMergeTree` (and `ATTACH TABLE ... AS REPLICATED`) place a
// table under /clickhouse/tables/<shard>/<database>/<table> as replica
// <node name>, and the cluster: one <shard> per shard number in the
// membership with that shard's data nodes as its replicas (one shard
// with every data node in step one).
func ClusterXML(p Paths, loc cluster.Local, interserver string) string {
	self := loc.Self()
	shard := 1
	if self != nil && self.Shard != 0 {
		shard = self.Shard
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- Written by `logline cluster`: node %s of cluster %s (%s). The membership is %s. -->\n", loc.This, loc.Name, loc.ID, p.Host(p.ClusterState()))
	b.WriteString("<clickhouse>\n")
	fmt.Fprintf(&b, "    <https_port>%d</https_port>\n    <tcp_port_secure>%d</tcp_port_secure>\n", cluster.HTTPSPort, cluster.TCPSecurePort)
	fmt.Fprintf(&b, "    <interserver_https_port>%d</interserver_https_port>\n", cluster.InterserverPort)
	if self != nil {
		fmt.Fprintf(&b, "    <interserver_https_host>%s</interserver_https_host>\n", xmlText(self.Addr))
	}
	fmt.Fprintf(&b, "    <interserver_http_credentials>\n        <user>%s</user>\n        <password>%s</password>\n    </interserver_http_credentials>\n", InterserverUser, xmlText(interserver))
	cert, key, ca := p.Host(p.ClickHouseCert()), p.Host(p.ClickHouseKey()), p.Host(p.ClickHouseCA())
	level := cluster.TLSPlain
	if self != nil {
		level = self.TLS
	}
	openSSLXML(&b, cert, key, ca, level, true)
	keepers := loc.ClientKeepers()
	if self != nil && self.KeeperID != 0 {
		keeperServerXML(&b, p, loc, self)
	}
	b.WriteString("    <zookeeper>\n")
	// Once the clients moved to the Keepers' TLS port (the clients step),
	// every session goes there; a reload takes it up.
	for _, k := range keepers {
		if loc.TLSClients() {
			fmt.Fprintf(&b, "        <node>\n            <host>%s</host>\n            <port>%d</port>\n            <secure>1</secure>\n        </node>\n", xmlText(k.Addr), cluster.KeeperSecurePort)
			continue
		}
		fmt.Fprintf(&b, "        <node>\n            <host>%s</host>\n            <port>%d</port>\n        </node>\n", xmlText(k.Addr), cluster.KeeperPort)
	}
	b.WriteString("        <session_timeout_ms>30000</session_timeout_ms>\n    </zookeeper>\n")
	fmt.Fprintf(&b, "    <macros>\n        <cluster>%s</cluster>\n        <shard>%d</shard>\n        <replica>%s</replica>\n    </macros>\n", ClusterName, shard, xmlText(loc.This))
	b.WriteString("    <default_replica_path>/clickhouse/tables/{shard}/{database}/{table}</default_replica_path>\n    <default_replica_name>{replica}</default_replica_name>\n")
	fmt.Fprintf(&b, "    <remote_servers>\n        <%s>\n            <secret>%s</secret>\n", ClusterName, xmlText(interserver))
	// A shard being removed (D327-2) is listed with weight 0 while its
	// events move, so no insert reaches it and searches still read it,
	// then not at all once they have.
	for _, s := range loc.ListedShards() {
		b.WriteString("            <shard>\n")
		if loc.RetiringShard(s) != nil {
			b.WriteString("                <weight>0</weight>\n")
		}
		b.WriteString("                <internal_replication>true</internal_replication>\n")
		// A drained node stays a replica in Keeper but takes no inserts
		// or searches: the shard lists its other nodes alone (D318-2).
		for _, n := range loc.ServingNodes(s) {
			fmt.Fprintf(&b, "                <replica>\n                    <host>%s</host>\n                    <port>%d</port>\n                    <secure>1</secure>\n                </replica>\n", xmlText(n.Addr), cluster.TCPSecurePort)
		}
		b.WriteString("            </shard>\n")
	}
	fmt.Fprintf(&b, "        </%s>\n    </remote_servers>\n", ClusterName)
	b.WriteString("    <distributed_ddl>\n        <path>/clickhouse/task_queue/ddl</path>\n    </distributed_ddl>\n")
	b.WriteString("</clickhouse>\n")
	return b.String()
}

// openSSLXML writes the <openSSL> section at a node's TLS level: the
// server's certificate, asking clients for one of the cluster's CA once
// the node is strict; the client's checks of the other nodes, and the
// node's own certificate presented from the certificates step on.
// ClickHouse has one server context for HTTPS, the native port over TLS,
// the interserver port and the embedded Keeper (D414-12), so strict is
// all of them; a reload takes a certificate up, a change of the
// verification needs a restart.
func openSSLXML(b *strings.Builder, cert, key, ca string, level cluster.TLSLevel, cache bool) {
	verification := "none"
	if level >= cluster.TLSStrict {
		verification = "strict"
	}
	b.WriteString("    <openSSL>\n        <server>\n")
	fmt.Fprintf(b, "            <certificateFile>%s</certificateFile>\n            <privateKeyFile>%s</privateKeyFile>\n            <caConfig>%s</caConfig>\n", cert, key, ca)
	fmt.Fprintf(b, "            <verificationMode>%s</verificationMode>\n            <loadDefaultCAFile>false</loadDefaultCAFile>\n", verification)
	if cache {
		b.WriteString("            <cacheSessions>true</cacheSessions>\n")
	}
	b.WriteString("            <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>\n            <preferServerCiphers>true</preferServerCiphers>\n        </server>\n")
	b.WriteString("        <client>\n")
	if level >= cluster.TLSCerts {
		fmt.Fprintf(b, "            <certificateFile>%s</certificateFile>\n            <privateKeyFile>%s</privateKeyFile>\n", cert, key)
	}
	fmt.Fprintf(b, "            <caConfig>%s</caConfig>\n", ca)
	b.WriteString("            <loadDefaultCAFile>false</loadDefaultCAFile>\n            <verificationMode>strict</verificationMode>\n            <invalidCertificateHandler>\n                <name>RejectCertificateHandler</name>\n            </invalidCertificateHandler>\n        </client>\n    </openSSL>\n")
}

// KeeperDropIn widens ClickHouse's unit to the Keeper's directory.
func KeeperDropIn(p Paths) string {
	return "# Written by `logline cluster`: the embedded Keeper's log and snapshots.\n[Service]\nReadWritePaths=" + p.Host(p.KeeperData()) + "\n"
}

// clickhouseCert issues ClickHouse its own certificate from the local CA
// for the node's names and addresses, or keeps the one there when it
// covers them, in a directory of ClickHouse's own with a copy of the CA
// certificate: the engine's TLS directory and key are not readable by
// the ClickHouse user.
func clickhouseCert(sys *Sys, p Paths, names []string, ips []net.IP) error {
	if err := sys.Dir(p.ClickHouseTLS(), 0o750, "", ClickHouseUser); err != nil {
		return err
	}
	caPEM, err := os.ReadFile(p.CACert())
	if err != nil {
		return fmt.Errorf("local CA: %w", err)
	}
	if have, _ := os.ReadFile(p.ClickHouseCA()); string(have) != string(caPEM) { // best effort: a missing copy is written
		if err := sys.WriteFile(p.ClickHouseCA(), caPEM, 0o644, "", ""); err != nil {
			return err
		}
	}
	if exists(p.ClickHouseCert()) && exists(p.ClickHouseKey()) {
		haveNames, haveIPs, notAfter, err := CertInfo(p.ClickHouseCert())
		if err == nil && covers(haveNames, names) && coversIPs(haveIPs, ips) && time.Until(notAfter) > 30*24*time.Hour {
			return nil
		}
	}
	ca, err := LoadLocalCA(p.CACert(), p.CAKey())
	if err != nil {
		return fmt.Errorf("local CA: %w", err)
	}
	// Both purposes: ClickHouse serves with it and, once the cluster's
	// traffic is authenticated, presents it to the other nodes.
	certPEM, keyPEM, err := ca.NodeCert(names, ips)
	if err != nil {
		return err
	}
	if err := sys.WriteFile(p.ClickHouseKey(), keyPEM, 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	return sys.WriteFile(p.ClickHouseCert(), certPEM, 0o644, "", "")
}

// ClusterInitOptions is what `logline cluster init` was asked.
type ClusterInitOptions struct {
	Addr        string // this host's private address, one the other nodes reach
	Name        string // this node's name; "" is the host name's first label
	ClusterName string // "" is "logline"
	NoBackup    bool
	// Client is the engine's ClickHouse; nil opens it from engine.env.
	Client *ch.Client
	// Restart restarts ClickHouse and waits for it; nil uses systemctl.
	// A rehearsal without one writes the files and stops there.
	Restart func(ctx context.Context) error
	Actor   string
	Now     func() time.Time
}

// ClusterInitResult is what init did.
type ClusterInitResult struct {
	Local     cluster.Local
	Backup    string   // the pre-cluster archive, "" with --no-backup
	Converted []string // the tables now replicated
	Migrated  bool     // the state moved from files to ClickHouse
}

// ClusterInit turns an installed single host into the first node of a
// cluster (docs/CLUSTER.md): a backup first; a certificate for
// ClickHouse; cluster.xml with the embedded Keeper, the TLS ports and the
// replica macros, config.xml listening on the node's address and
// users.xml admitting it; one ClickHouse restart; the events table and
// the state's documents table converted in place to their replicated
// engines (the data stays where it is); the state moved into ClickHouse
// when it was in files, so the next engine shares it; and the membership
// written to the store and to cluster.json. The engine is stopped for
// the conversion and the move and started again at the end; Vector keeps
// running and buffers what arrives meanwhile.
func ClusterInit(ctx context.Context, p Paths, sys *Sys, opt ClusterInitOptions) (res ClusterInitResult, err error) {
	log := sys.Log
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	defer func() {
		if sys.Rehearsal {
			return
		}
		auditRoot(p, sys, auth.AuditEvent{Event: "cluster.init", Actor: opt.Actor, Via: "cli", Target: res.Local.This, OK: err == nil, Error: errString(err),
			Details: map[string]any{"cluster": res.Local.ID, "addr": opt.Addr, "converted": res.Converted, "store_migrated": res.Migrated}})
	}()

	log.Step("Preflight")
	if !p.Installed() {
		return res, fmt.Errorf("no install found at %s; `logline install` first", p.Host(p.State()))
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return res, err
	}
	key := MasterKey(p)
	if err := openPasswords(p, key, &st); err != nil {
		return res, err
	}
	if loc, ok, err := LoadCluster(p); err != nil {
		return res, err
	} else if ok {
		return res, fmt.Errorf("this host is already node %s of cluster %s (%s); `logline cluster status` shows it", loc.This, loc.Name, loc.ID)
	}
	ip, err := nodeAddr(sys, opt.Addr)
	if err != nil {
		return res, err
	}
	name, err := nodeName(opt.Name)
	if err != nil {
		return res, err
	}
	cname := opt.ClusterName
	if cname == "" {
		cname = ClusterName
	}
	if err := cluster.ValidName(cname); err != nil {
		return res, fmt.Errorf("cluster name: %w", err)
	}
	client := opt.Client
	if client == nil && !sys.Rehearsal {
		if client, err = installedClient(p); err != nil {
			return res, err
		}
	}
	if client != nil {
		pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := client.Ping(pctx)
		cancel()
		if err != nil {
			return res, fmt.Errorf("ClickHouse is not answering: %w (systemctl status %s)", err, ClickHouseUnit)
		}
	}
	env, err := ReadEnv(p.EngineEnv())
	if err != nil && !sys.Rehearsal {
		return res, fmt.Errorf("cannot read %s: %w (run as root)", p.Host(p.EngineEnv()), err)
	}
	interserver := randomSecret(32)
	sealed, err := key.Seal(cluster.Interserver, interserver)
	if err != nil {
		return res, err
	}
	m := cluster.Membership{ID: cluster.NewID(), Name: cname, Created: now().UTC(), Interserver: sealed}
	if err := m.Add(cluster.Node{Name: name, Addr: ip.String(), Roles: cluster.FullNode, KeeperID: 1, Shard: 1, Added: now().UTC()}); err != nil {
		return res, err
	}
	loc := cluster.Local{Membership: m, This: name}
	res.Local = loc
	log.Infof("node %s at %s, the first of cluster %s (%s), shard 1", name, ip, cname, m.ID)

	if !opt.NoBackup {
		log.Step("Pre-cluster backup")
		b, err := Backup(ctx, p, sys, BackupOptions{Prefix: PreClusterPrefix, Keep: 2, ClickHouse: !sys.Rehearsal, Client: client, Actor: opt.Actor, Via: "cli", Version: st.EngineVersion, Now: now})
		if err != nil {
			return res, fmt.Errorf("pre-cluster backup: %w (fix it, or --no-backup)", err)
		}
		res.Backup = b.Archive
		log.Infof("%s (%s, %d files)", p.Host(b.Archive), Human(b.Size), b.Files)
	}

	log.Step("TLS certificate for ClickHouse")
	host, _ := os.Hostname() // best effort: without a host name the certificate covers localhost and the address
	names := []string{"localhost"}
	if host != "" {
		names = append(names, strings.ToLower(host))
	}
	if err := clickhouseCert(sys, p, names, []net.IP{net.ParseIP("127.0.0.1"), ip}); err != nil {
		return res, err
	}

	log.Step("ClickHouse configuration")
	previous, err := saveFiles([]savedFile{
		{path: p.ClickHouseConfig(), mode: 0o640, group: ClickHouseUser},
		{path: p.ClickHouseUsers(), mode: 0o640, group: ClickHouseUser},
		{path: p.ClickHouseClusterConfig(), mode: 0o640, group: ClickHouseUser},
		{path: p.ClickHouseKeeperDropIn(), mode: 0o644},
	})
	if err != nil {
		return res, err
	}
	if err := writeClusterConfig(p, sys, loc, interserver); err != nil {
		return res, err
	}
	if err := sys.WriteFile(p.ClickHouseConfig(), []byte(ClickHouseConfigOn(p, st.Profile, clusterListen(&loc))), 0o640, "", ClickHouseUser); err != nil {
		return res, err
	}
	over, err := readLocalLimits(p)
	if err != nil {
		return res, err
	}
	lim := over.WithDefaults(st.Profile.Search)
	if err := sys.WriteFile(p.ClickHouseUsers(), []byte(ClickHouseUsersFrom(st.CHPassword, st.CHSearchPassword, st.Profile, lim, clusterNetworks(&loc), true)), 0o640, "", ClickHouseUser); err != nil {
		return res, err
	}
	log.Infof("ClickHouse listens on 127.0.0.1 and %s; Keeper 1 on port %d; replicas fetch on port %d", ip, cluster.KeeperPort, cluster.InterserverPort)

	log.Step("Stopping the engine")
	if !sys.Rehearsal {
		if err := sys.Systemctl(ctx, "stop", EngineUnit); err != nil {
			return res, err
		}
	}
	defer func() {
		if sys.Rehearsal {
			return
		}
		if serr := sys.Systemctl(ctx, "start", EngineUnit); serr != nil {
			log.Warnf("the engine did not start: %v", serr)
			if err == nil {
				err = serr
			}
		}
	}()

	log.Step("Restarting ClickHouse")
	restart := opt.Restart
	if restart == nil && !sys.Rehearsal {
		restart = func(ctx context.Context) error { return restartClickHouse(ctx, sys, client) }
	}
	if restart == nil {
		log.Infof("(rehearsal: the files are written; nothing is restarted or converted)")
		if err := writeCluster(p, sys, loc); err != nil {
			return res, err
		}
		// The membership goes into the rehearsed store too, so a bundle
		// can be rehearsed after it.
		store, _, err := OpenState(ctx, p, nil)
		if err != nil {
			return res, err
		}
		defer store.Close()
		data, err := m.Marshal()
		if err != nil {
			return res, err
		}
		_, err = store.Write(cluster.Document, data, state.Any)
		return res, err
	}
	if err := restart(ctx); err != nil {
		// The single-host configuration goes back so the host is not
		// left without its database; the error says what to look at.
		log.Warnf("ClickHouse did not come back with the cluster configuration; putting the previous one back")
		rerr := restoreFiles(sys, previous)
		if rerr == nil {
			rerr = restart(ctx)
		}
		if rerr != nil {
			return res, fmt.Errorf("%w; and putting the previous configuration back: %v (journalctl -u %s)", err, rerr, ClickHouseUnit)
		}
		return res, fmt.Errorf("%w; the previous configuration is back and ClickHouse runs on it", err)
	}
	if client == nil {
		return res, writeCluster(p, sys, loc)
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, err = client.Query(qctx, "SELECT count() FROM system.zookeeper WHERE path = '/'")
	cancel()
	if err != nil {
		return res, fmt.Errorf("the embedded Keeper does not answer: %w (journalctl -u %s)", err, ClickHouseUnit)
	}
	log.Infof("Keeper answers")

	if StoreBackend(env) == state.BackendFiles && !sys.Rehearsal {
		log.Step("Moving the state into ClickHouse")
		if _, err := StoreMigrate(ctx, p, sys, state.BackendClickHouse, StoreMigrateOptions{Client: client, Actor: opt.Actor}); err != nil {
			return res, fmt.Errorf("state store: %w", err)
		}
		res.Migrated = true
	}

	log.Step("Converting the tables to replicated")
	tables, err := replicableTables(ctx, client)
	if err != nil {
		return res, err
	}
	for _, t := range tables {
		if err := ConvertReplicated(ctx, client, t.db, t.name); err != nil {
			return res, fmt.Errorf("%s.%s: %w", t.db, t.name, err)
		}
		res.Converted = append(res.Converted, t.db+"."+t.name)
		log.Infof("%s.%s: %s, writable", t.db, t.name, t.engine)
	}
	// The Distributed table over the shards (docs/CLUSTER.md, "Shards"):
	// one shard today, so an insert through it is a local write; Vector
	// writes to it from the engine's next render, and a second shard is
	// routed to from the moment it is in cluster.xml.
	if err := client.Exec(ctx, schema.DistributedStatement(ClickHouseDatabase, ClusterName)); err != nil {
		return res, fmt.Errorf("%s.%s: %w", ClickHouseDatabase, schema.DistributedTable, err)
	}
	log.Infof("%s.%s: Distributed over the cluster's shards; Vector writes through it", ClickHouseDatabase, schema.DistributedTable)

	log.Step("Membership")
	if err := writeCluster(p, sys, loc); err != nil {
		return res, err
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, err := state.OpenClickHouse(sctx, client, state.MetaDatabase, 0)
	if err != nil {
		return res, fmt.Errorf("state store: %w", err)
	}
	defer store.Close()
	data, err := m.Marshal()
	if err != nil {
		return res, err
	}
	if _, err := store.Write(cluster.Document, data, state.Any); err != nil {
		return res, fmt.Errorf("writing %s: %w", cluster.Document, err)
	}
	log.Infof("membership written to the store and %s", p.Host(p.ClusterState()))
	return res, nil
}

// writeCluster writes the node's copy of the membership: root and the
// engine's group read it.
func writeCluster(p Paths, sys *Sys, loc cluster.Local) error {
	data, err := loc.Marshal()
	if err != nil {
		return err
	}
	return sys.WriteFile(p.ClusterState(), append(data, '\n'), 0o640, "", EngineUser)
}

// restartClickHouse reloads systemd, restarts ClickHouse and waits for it.
func restartClickHouse(ctx context.Context, sys *Sys, client *ch.Client) error {
	if err := sys.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := sys.Systemctl(ctx, "restart", ClickHouseUnit); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := client.Ping(pctx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("ClickHouse did not come back within two minutes; see journalctl -u " + ClickHouseUnit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

type tableRef struct{ db, name, engine string }

// replicableTables lists the tenant's tables that a cluster replicates
// and that are still on a plain engine: the events table and the state's
// documents table. Lookup tables stay node-local (each engine keeps its
// own from the shared store), and the scratch tables a restore leaves
// are this node's alone.
func replicableTables(ctx context.Context, client *ch.Client) ([]tableRef, error) {
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := client.Query(qctx, fmt.Sprintf("SELECT database, name, engine FROM system.tables WHERE (database = '%s' AND name = 'events') OR (database = '%s' AND name = 'documents') ORDER BY database, name", ClickHouseDatabase, state.MetaDatabase))
	if err != nil {
		return nil, err
	}
	var out []tableRef
	for _, r := range res.Rows {
		t := tableRef{fmt.Sprint(r[0]), fmt.Sprint(r[1]), fmt.Sprint(r[2])}
		if strings.HasPrefix(t.engine, "Replicated") {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

// ConvertReplicated turns a MergeTree-family table into its Replicated
// form in place, keeping its parts: detached, attached as replicated
// (which rewrites the metadata with the server's default replica path
// and name), then its replica metadata created in Keeper with RESTORE
// REPLICA, without which the table stays read-only. It then checks the
// replica is writable.
func ConvertReplicated(ctx context.Context, client *ch.Client, db, table string) error {
	ref := fmt.Sprintf("`%s`.`%s`", db, table)
	for _, stmt := range []string{
		"DETACH TABLE " + ref,
		"ATTACH TABLE " + ref + " AS REPLICATED",
		"SYSTEM RESTORE REPLICA " + ref,
	} {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := client.Exec(cctx, stmt)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	ro, err := replicaReadOnly(ctx, client, db, table)
	if err != nil {
		return err
	}
	if ro {
		return errors.New("the replica is read-only after RESTORE REPLICA; see the ClickHouse log")
	}
	return nil
}

// replicaReadOnly reads system.replicas for one table; an error when the
// table is not replicated.
func replicaReadOnly(ctx context.Context, client *ch.Client, db, table string) (bool, error) {
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := client.Query(qctx, fmt.Sprintf("SELECT is_readonly FROM system.replicas WHERE database = '%s' AND table = '%s'", db, table))
	if err != nil {
		return false, err
	}
	if len(res.Rows) == 0 {
		return false, fmt.Errorf("%s.%s is not a replicated table", db, table)
	}
	return fmt.Sprint(res.Rows[0][0]) != "0", nil
}

// ReplicaStatus is one table's replica as system.replicas reports it.
type ReplicaStatus struct {
	ReadOnly       bool
	Delay          int64 // seconds behind the other replicas
	Queue          int64
	ActiveReplicas int64
	TotalReplicas  int64
	ZooKeeperError string
}

// ReadReplica reads the events table's replica on the given ClickHouse;
// ok false when the table is not replicated.
func ReadReplica(ctx context.Context, client *ch.Client, db, table string) (ReplicaStatus, bool, error) {
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := client.Query(qctx, fmt.Sprintf("SELECT is_readonly, absolute_delay, queue_size, active_replicas, total_replicas, zookeeper_exception FROM system.replicas WHERE database = '%s' AND table = '%s'", db, table))
	if err != nil {
		return ReplicaStatus{}, false, err
	}
	if len(res.Rows) == 0 {
		return ReplicaStatus{}, false, nil
	}
	r := res.Rows[0]
	return ReplicaStatus{ReadOnly: fmt.Sprint(r[0]) != "0", Delay: toInt(r[1]), Queue: toInt(r[2]), ActiveReplicas: toInt(r[3]), TotalReplicas: toInt(r[4]), ZooKeeperError: fmt.Sprint(r[5])}, true, nil
}

// cluster is the doctor's view of a cluster node: the membership, this
// replica, the Keeper, the quorum and the leader. A single host adds
// nothing.
func (c *checker) cluster(ctx context.Context) {
	loc, ok, err := LoadCluster(c.p)
	if err != nil {
		c.r.Add("cluster", health.Fail, err.Error(), "check "+c.p.Host(c.p.ClusterState()))
		return
	}
	if !ok {
		return
	}
	self := loc.Self()
	if self == nil {
		c.r.Add("cluster", health.Fail, "cluster.json does not say which node this host is", "check "+c.p.Host(c.p.ClusterState()))
		return
	}
	c.r.Add("cluster", health.OK, fmt.Sprintf("node %s (%s) of %s, %d nodes, %d shard(s)", self.Name, self.Addr, loc.Name, len(loc.Nodes), len(loc.Shards())), "")
	switch n := len(loc.Keepers()); {
	case len(loc.Nodes) == 1:
		c.r.Add("cluster quorum", health.Warn, "one node: nothing is replicated yet", "logline cluster join on a second host, then a witness")
	case n < 3:
		c.r.Add("cluster quorum", health.Warn, fmt.Sprintf("%d Keepers: no failover while one is down", n), "logline cluster join --witness on a third host")
	case n%2 == 0:
		c.r.Add("cluster quorum", health.Warn, fmt.Sprintf("%d Keepers: an even count tolerates no more failures than %d", n, n-1), "logline cluster join --witness on another host makes the count odd")
	default:
		c.r.Add("cluster quorum", health.OK, fmt.Sprintf("%d Keepers", n), "")
	}
	c.clusterTLS(loc, time.Now())
	if c.client == nil {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, err = c.client.Query(qctx, "SELECT count() FROM system.zookeeper WHERE path = '/'")
	cancel()
	if err != nil {
		c.r.Add("cluster keeper", health.Fail, "ClickHouse cannot reach a Keeper: "+err.Error(), "journalctl -u "+ClickHouseUnit+"; with no quorum the replicas are read-only")
	} else {
		c.r.Add("cluster keeper", health.OK, "answers", "")
	}
	tables := []tableRef{{ClickHouseDatabase, "events", ""}, {state.MetaDatabase, "documents", ""}}
	if !self.Has(cluster.RoleData) {
		// An ingest node holds the state table's replica alone; its
		// events table is Distributed over the shards.
		tables = tables[1:]
	}
	for _, t := range tables {
		rs, ok, err := ReadReplica(ctx, c.client, t.db, t.name)
		name := "cluster replica " + t.name
		switch {
		case err != nil:
			c.r.Add(name, health.Warn, "cannot read system.replicas: "+err.Error(), "")
		case !ok:
			c.r.Add(name, health.Fail, t.db+"."+t.name+" is not replicated", "logline cluster init was interrupted before the conversion; run it again")
		case rs.ReadOnly:
			c.r.Add(name, health.Fail, "read-only"+zkNote(rs), "the Keeper quorum is lost or the replica metadata is missing; `SYSTEM RESTORE REPLICA` once the Keepers are back")
		case rs.Delay > 60:
			c.r.Add(name, health.Warn, fmt.Sprintf("%d s behind, %d in the queue", rs.Delay, rs.Queue), "the replica is catching up; see the Cluster page")
		default:
			c.r.Add(name, health.OK, fmt.Sprintf("%d of %d replicas active, %d s behind, %d in the queue", rs.ActiveReplicas, rs.TotalReplicas, rs.Delay, rs.Queue), "")
		}
	}
	if self.Has(cluster.RoleData) || self.Has(cluster.RoleIngest) {
		c.shards(ctx, loc)
	}
	st, err := doctorState(ctx, c.p, c.client)
	if err != nil {
		return // the state store check says why
	}
	defer st.Close()
	c.versions(ctx, st, loc, time.Now())
	node, valid, err := (&cluster.Lease{Store: st}).Holder()
	switch {
	case err != nil:
		c.r.Add("cluster leader", health.Warn, err.Error(), "")
	case !valid:
		c.r.Add("cluster leader", health.Warn, "no engine holds the leader lease", "an engine takes it within "+cluster.LeaseTTL.String()+" of starting; journalctl -u "+EngineUnit)
	default:
		c.r.Add("cluster leader", health.OK, node, "")
		if len(loc.With(cluster.RoleData)) > 1 {
			c.self, c.leader = self.Name, node
			if loc.Sharded() && self.Has(cluster.RoleData) {
				if bn, err := cluster.BackupNode(st, loc.Membership, node, self.Shard, time.Now()); err == nil {
					c.leader, c.shard = bn, self.Shard
				}
				if node == self.Name {
					c.shardBackups(st, loc, time.Now())
				}
			}
		}
	}
}

// versions is the `cluster versions` check (docs/decisions/CLUSTER-UPGRADE.md,
// D234-5): every node on one engine version, or which are on which; the
// nodes without a record or not heard from; the upgrade round under way.
func (c *checker) versions(ctx context.Context, st state.Store, loc cluster.Local, now time.Time) {
	vs := ClusterVersions(ctx, c.client, st)
	less := func(a, b string) bool {
		cmp, ok := CompareVersions(a, b)
		if !ok {
			return a < b
		}
		return cmp < 0
	}
	summary := cluster.EngineVersions(loc.Membership, vs, less)
	distinct := map[string]bool{}
	var none, stale []string
	for _, n := range loc.Nodes {
		v, ok := vs[n.Name]
		if !ok || v.Engine == "" {
			none = append(none, n.Name)
			continue
		}
		distinct[v.Engine] = true
		if v.Stale(now) {
			stale = append(stale, n.Name)
		}
	}
	switch {
	case len(distinct) > 1:
		c.r.Add("cluster versions", health.Warn, "two versions: an upgrade is under way, or was left unfinished ("+summary+")", "upgrade the nodes behind, in order, or roll the others back (docs/CLUSTER.md, \"Upgrading a cluster\")")
	case len(none) > 0:
		c.r.Add("cluster versions", health.Warn, summary+" (an engine before 1.3.0, or a witness not yet upgraded by this version, leaves no record)", "sudo logline upgrade on each node without a record")
	default:
		c.r.Add("cluster versions", health.OK, summary, "")
	}
	if len(stale) > 0 {
		c.r.Add("cluster versions seen", health.Warn, fmt.Sprintf("not heard from in %s: %s", cluster.NodeVersionsStale, strings.Join(stale, ", ")), "their engines are down or cannot reach the store; journalctl -u "+EngineUnit+" there")
	}
	r, _, err := cluster.ReadUpgradeRound(st)
	switch {
	case err != nil || r == nil:
	case roundRolledBack(r, vs):
		// Every node it took was rolled back: the round is over, and the
		// next upgrade starts its own (#368). A rollback since #368 closes
		// the record itself; this one was left by an older rollback.
		c.r.Add("cluster upgrade", health.OK, fmt.Sprintf("no upgrade under way: the one to %s started on %s at %s was rolled back on every node that took it (%s); the next upgrade starts a new round", r.Target, r.StartedBy, r.Started.Format("2006-01-02 15:04 UTC"), orNone(r.DoneNames())), "")
	default:
		c.r.Add("cluster upgrade", health.Warn, fmt.Sprintf("an upgrade to %s is under way since %s, started on %s; done: %s", r.Target, r.Started.Format("2006-01-02 15:04 UTC"), r.StartedBy, orNone(r.DoneNames())), "upgrade the remaining nodes in order, or roll back; the record is "+cluster.UpgradeDocument)
	}
}

func zkNote(rs ReplicaStatus) string {
	if rs.ZooKeeperError == "" {
		return ""
	}
	return ": " + rs.ZooKeeperError
}

func hasIP(have []net.IP, ip net.IP) bool {
	for _, h := range have {
		if h.Equal(ip) {
			return true
		}
	}
	return false
}

func joinIPs(ips []net.IP) string {
	s := make([]string, len(ips))
	for i, ip := range ips {
		s[i] = ip.String()
	}
	return strings.Join(s, ", ")
}
