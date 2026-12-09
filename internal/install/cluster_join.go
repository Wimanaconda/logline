// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// KeeperUnit is the witness's service: a Keeper and nothing else.
const KeeperUnit = "logline-keeper.service"

func (p Paths) KeeperEtc() string    { return filepath.Join(p.Etc(), "keeper") }
func (p Paths) KeeperConfig() string { return filepath.Join(p.KeeperEtc(), "keeper.xml") }

// ClusterJoining marks a join in progress: written before the install
// runs, removed once the membership holds the node. A join that stopped
// between the two is run again with the same bundle.
func (p Paths) ClusterJoining() string { return filepath.Join(p.Etc(), "cluster.joining") }
func (p Paths) KeeperLogs() string     { return filepath.Join(p.Logs(), "keeper") }

// ClusterJoinOptions drive `logline cluster join`.
type ClusterJoinOptions struct {
	Bundle  cluster.Bundle
	Addr    string // this host's private address; "" takes the bundle's, and one given must agree with it
	Name    string // the node's name; "" takes the host name's first label
	Witness bool   // a Keeper only
	// NewShard is `cluster add-shard`: the bundle must open a shard that
	// has no node yet (`cluster bundle --new-shard`), and this host
	// becomes its first replica. Without it a bundle that opens a shard
	// is refused, so a mistyped `join` cannot open one.
	NewShard bool
	Profile  string // the installer's profile: auto, small, medium, large
	// AcceptLicense is --accept-license and AcceptedLicense a yes at the
	// command's question. Logline is open source since 1.9.0 and asks for
	// no agreement: both are accepted and ignored, and go away in 2.0.
	AcceptLicense, AcceptedLicense bool
	Version                        string // the engine's version, for install.json
	Out                            io.Writer
	Actor                          string
	Now                            func() time.Time
	// Remote is a data node's ClickHouse: the join reads the table
	// definitions from it and a witness records itself through it. Nil
	// reaches one of the bundle's data nodes over HTTPS with the CA.
	Remote *ch.Client
}

// ClusterJoinResult says what the join did.
type ClusterJoinResult struct {
	Local    cluster.Local
	KeeperID int
	Shard    int      // the shard a data node joined (0 for a witness)
	NewShard bool     // the node opened the shard: it is its first replica
	Tables   []string // the replicated tables created on a full node
}

// clusterJoin is what the installer does differently on a host that
// joins a cluster; ClusterJoin sets Options.cluster.
type clusterJoin struct {
	loc                      cluster.Local // the membership with this node in it, This set
	password, searchPassword string        // the cluster's, opened
	interserver              string
	remote                   *ch.Client
	token                    string
	now                      func() time.Time
	res                      *ClusterJoinResult
}

// ClusterJoin makes a fresh host a node of the bundle's cluster, as
// root. A full node is installed as a single host would be, with the
// cluster's keys and passwords in place of new ones and the store in
// ClickHouse; its Keeper joins the quorum, its replicas are created
// from the definitions a data node holds and fetch the parts in the
// background, and the node writes itself into the membership, which the
// other nodes' engines take up. A witness installs the ClickHouse
// binary alone and runs a Keeper. An ingest node, from a bundle made
// with --ingest, is a full install whose events table is Distributed
// over the shards: no Keeper, no events of its own (docs/CLUSTER.md).
func ClusterJoin(ctx context.Context, p Paths, sys *Sys, opt ClusterJoinOptions) (res ClusterJoinResult, err error) {
	log := sys.Log
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	b := opt.Bundle

	log.Step("Preflight")
	// A join that stopped (ClickHouse did not come up, the replica did
	// not catch up in time) is run again with the same bundle: the host
	// has cluster.json from the first run but is not in the membership
	// yet, and every step is written to be repeated.
	resume := false
	if exists(p.ClusterJoining()) {
		prev, ok, err := LoadCluster(p)
		if err != nil {
			return res, err
		}
		if !ok {
			return res, fmt.Errorf("%s says a join is in progress but %s is missing; remove the first and `logline uninstall` before joining again", p.Host(p.ClusterJoining()), p.Host(p.ClusterState()))
		}
		if prev.ID != b.Membership.ID {
			return res, fmt.Errorf("this host began joining cluster %s (%s); this bundle is cluster %s's", prev.Name, prev.ID, b.Membership.ID)
		}
		if opt.Name != "" && strings.TrimSpace(opt.Name) != prev.This {
			return res, fmt.Errorf("this host began joining as node %s; the join goes on under that name, without --name %s", prev.This, opt.Name)
		}
		opt.Name = prev.This
		resume = true
	} else if prev, ok, err := LoadCluster(p); err != nil {
		return res, err
	} else if ok {
		return res, fmt.Errorf("this host is node %s of cluster %s (%s) already; `logline cluster status` shows it", prev.This, prev.Name, prev.ID)
	} else if p.Installed() {
		return res, fmt.Errorf("this host has an install (%s); a node joins a cluster fresh: another host, or `logline uninstall` first", p.Host(p.State()))
	}
	join := b.Membership.FindJoin(b.Token)
	if join == nil || join.Addr != b.Addr || join.KeeperID != b.KeeperID || join.Shard != b.Shard || join.Ingest != b.Ingest {
		return res, errors.New("the bundle's token is not in its own membership; make a new bundle")
	}
	// The shard the bundle is for: one with nodes, or a new one that
	// only `cluster add-shard` may open.
	opens := !join.Ingest && len(b.Membership.ShardNodes(join.Shard)) == 0
	switch {
	case join.Ingest && opt.NewShard:
		return res, errors.New("this bundle is for an ingest node, which holds no events and opens no shard; `cluster join --bundle` makes it")
	case join.Ingest && opt.Witness:
		return res, errors.New("this bundle is for an ingest node; a witness needs a bundle of its own (`cluster bundle --for` without --ingest)")
	case opt.NewShard && opt.Witness:
		return res, errors.New("a witness takes no shard; `cluster add-shard` and `--witness` do not go together")
	case opt.Witness && opens:
		return res, fmt.Errorf("a witness takes no shard, and this bundle opens shard %d (`cluster bundle --new-shard`); make one without it", join.Shard)
	case opt.NewShard && !opens:
		return res, fmt.Errorf("the bundle is for a replica of shard %d, which has nodes; `cluster add-shard` needs a bundle from `cluster bundle --new-shard`, or `cluster join` adds the replica", join.Shard)
	case !opt.NewShard && !opt.Witness && opens:
		return res, fmt.Errorf("this bundle opens shard %d; `logline cluster add-shard --bundle` does that, and `cluster join` adds a replica of a shard that exists", join.Shard)
	}
	if now().After(join.Expires) {
		return res, fmt.Errorf("the bundle expired at %s; make a new one with `logline cluster bundle`", join.Expires.Format(time.RFC3339))
	}
	if opt.Addr != "" && strings.TrimSpace(opt.Addr) != join.Addr {
		return res, fmt.Errorf("the bundle was made for %s (`cluster bundle --for`), not %s; a bundle is for one host", join.Addr, opt.Addr)
	}
	ip, err := nodeAddr(sys, join.Addr)
	if err != nil {
		return res, fmt.Errorf("the bundle was made for %s, and this host does not have that address (%v)", join.Addr, err)
	}
	name, err := nodeName(opt.Name)
	if err != nil {
		return res, err
	}
	if b.Membership.Node(name) != nil {
		return res, fmt.Errorf("the cluster already has a node named %s; --name gives this one another", name)
	}
	for _, n := range b.Membership.Nodes {
		if n.Addr == ip.String() {
			return res, fmt.Errorf("%s is already node %s's address", ip, n.Name)
		}
	}
	key, err := secrets.Parse(b.MasterKey)
	if err != nil {
		return res, fmt.Errorf("bundle: master key: %w", err)
	}
	pw, err := key.Open(secrets.PurposeClickHouse, b.CHPassword)
	if err != nil {
		return res, fmt.Errorf("bundle: the ClickHouse password does not open with the bundle's key: %w", err)
	}
	spw, err := key.Open(secrets.PurposeClickHouse, b.CHSearchPassword)
	if err != nil {
		return res, fmt.Errorf("bundle: the search password does not open with the bundle's key: %w", err)
	}
	interserver, err := key.Open(cluster.Interserver, b.Membership.Interserver)
	if err != nil {
		return res, fmt.Errorf("bundle: the interserver credential does not open with the bundle's key: %w", err)
	}
	remote := opt.Remote
	if remote == nil && !sys.Rehearsal {
		// The data node may ask for a certificate (a strict cluster): one
		// issued here from the bundle's CA, for this join alone.
		joinCert, err := joinClientCert(b, net.ParseIP(join.Addr))
		if err != nil {
			return res, err
		}
		if remote, err = reachDataNode(ctx, b.Membership, pw, b.CACert, joinCert, log); err != nil {
			return res, err
		}
	}
	if remote != nil {
		// The live membership, not the bundle's snapshot of it: a join
		// that was finished is not run twice, and a name taken since the
		// bundle was made is refused.
		live, err := remoteMembership(ctx, remote)
		if err != nil {
			return res, err
		}
		if live.ID != b.Membership.ID {
			return res, fmt.Errorf("the data node's membership is cluster %s's, the bundle's is %s's", live.ID, b.Membership.ID)
		}
		if n := live.Node(name); n != nil {
			if resume && n.Addr == ip.String() {
				return res, fmt.Errorf("this host is node %s of the cluster already; `logline cluster status` shows it", name)
			}
			return res, fmt.Errorf("the cluster has a node named %s since the bundle was made; --name gives this one another", name)
		}
		if live.FindJoin(b.Token) == nil {
			return res, errors.New("the bundle was used already, or it expired and was pruned; make a new one with `logline cluster bundle`")
		}
		// The cluster's TLS as it is now, not as the bundle saw it.
		lv, ok := live.JoinLevel()
		bv, _ := b.Membership.JoinLevel()
		switch {
		case !ok:
			return res, errors.New("a TLS step is under way on the cluster, or stopped part way: join once it is finished (sudo logline cluster tls status on a data node)")
		case lv != bv || live.TLSClients() != b.Membership.TLSClients():
			return res, fmt.Errorf("the cluster's TLS changed since the bundle was made (%s, the bundle says %s); make a new bundle", lv, bv)
		}
	}
	if resume {
		log.Infof("finishing the join of node %s that stopped before the membership was written", name)
	}
	roles := cluster.FullNode
	shard := join.Shard
	switch {
	case opt.Witness:
		roles, shard = []cluster.Role{cluster.RoleWitness}, 0
	case join.Ingest:
		roles, shard = []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}, 0
	}
	m := b.Membership
	level, ok := m.JoinLevel()
	if !ok {
		return res, errors.New("the bundle was made during a TLS step; make a new one once the step is finished")
	}
	self := cluster.Node{Name: name, Addr: ip.String(), Roles: roles, KeeperID: join.KeeperID, Shard: shard, Added: now().UTC(), TLS: level}
	if err := m.Add(self); err != nil {
		return res, err
	}
	loc := cluster.Local{Membership: m, This: name}
	res.Local, res.KeeperID, res.Shard, res.NewShard = loc, join.KeeperID, shard, opens && !opt.Witness
	kind := fmt.Sprintf("a full node, a replica of shard %d, Keeper %d", shard, join.KeeperID)
	switch {
	case opt.Witness:
		kind = fmt.Sprintf("a witness, Keeper %d", join.KeeperID)
	case join.Ingest:
		kind = "an ingest node: it takes events and sends them to the shards, holds none and runs no Keeper"
	case opens:
		kind = fmt.Sprintf("a full node, the first replica of shard %d, which it opens, Keeper %d", shard, join.KeeperID)
	}
	log.Infof("node %s at %s joins cluster %s (%s) as %s", name, ip, m.Name, m.ID, kind)
	if level > cluster.TLSPlain {
		log.Infof("the cluster's own traffic is at the TLS stage %q: this node joins at it, with a certificate from the cluster's CA", m.TLSSummary().Stage)
	}

	defer func() {
		if sys.Rehearsal || opt.Witness {
			return
		}
		auditRoot(p, sys, auth.AuditEvent{Event: "cluster.join", Actor: opt.Actor, Via: "cli", Target: name, OK: err == nil, Error: errString(err),
			Details: map[string]any{"cluster": m.ID, "addr": ip.String(), "keeper_id": join.KeeperID, "shard": shard, "new_shard": res.NewShard, "tables": res.Tables}})
	}()
	if opt.Witness {
		if err := sys.Dir(p.Etc(), 0o755, "", ""); err != nil {
			return res, err
		}
		if err := sys.WriteFile(p.ClusterJoining(), []byte(name+"\n"), 0o600, "", ""); err != nil {
			return res, err
		}
		if level >= cluster.TLSCerts {
			if err := witnessCertFromBundle(sys, p, b, *loc.Self()); err != nil {
				return res, err
			}
		}
		if err := witnessJoin(ctx, p, sys, loc, remote, b.Token, now); err != nil {
			return res, err
		}
		return res, nil
	}

	log.Step("The cluster's secrets")
	for _, u := range []string{EngineUser, VectorUser, ClickHouseUser} {
		if err := sys.EnsureUser(ctx, u); err != nil {
			return res, err
		}
	}
	if err := sys.Dir(p.Etc(), 0o755, "", ""); err != nil {
		return res, err
	}
	if err := sys.Dir(p.TLS(), 0o751, "", EngineUser); err != nil {
		return res, err
	}
	if err := writeUnlessSame(sys, p.MasterKey(), []byte(secrets.Encode(key)), 0o440, EngineUser); err != nil {
		return res, err
	}
	if err := writeUnlessSame(sys, p.CAKey(), []byte(b.CAKey), 0o600, ""); err != nil {
		return res, err
	}
	if err := writeUnlessSame(sys, p.CACert(), []byte(b.CACert), 0o644, ""); err != nil {
		return res, err
	}
	// b.License is a 1.8 leader's license file: 1.9 needs none and does
	// not write it.
	if err := writeCluster(p, sys, loc); err != nil {
		return res, err
	}
	if err := sys.WriteFile(p.ClusterJoining(), []byte(name+"\n"), 0o600, "", ""); err != nil {
		return res, err
	}
	log.Infof("the cluster's master key, CA and membership are in place; the install runs with them")

	cj := &clusterJoin{loc: loc, password: pw, searchPassword: spw, interserver: interserver, remote: remote, token: b.Token, now: now, res: &res}
	inst := New(Options{Root: p.Root, Profile: opt.Profile, Yes: true, Out: opt.Out, Command: "cluster join", cluster: cj}, opt.Version)
	if err := inst.Run(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// writeUnlessSame writes a file the join may be repeating: one that
// holds what it should already is left alone (the master key is
// read-only once written).
func writeUnlessSame(sys *Sys, path string, data []byte, mode os.FileMode, group string) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, data) { // #nosec G304 -- a file of the install, compared before it is written
		return nil
	}
	return sys.WriteFile(path, data, mode, "", group)
}

// remoteMembership reads the membership through a data node's ClickHouse.
func remoteMembership(ctx context.Context, remote *ch.Client) (cluster.Membership, error) {
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st, err := state.OpenClickHouse(sctx, remote, state.MetaDatabase, 0)
	if err != nil {
		return cluster.Membership{}, fmt.Errorf("the cluster's state store: %w", err)
	}
	defer st.Close()
	data, _, err := st.Read(cluster.Document)
	if err != nil {
		return cluster.Membership{}, fmt.Errorf("reading %s on the data node: %w", cluster.Document, err)
	}
	return cluster.Parse(data)
}

// nodeAddr checks a --addr: an IP address of this host, not loopback.
func nodeAddr(sys *Sys, addr string) (net.IP, error) {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return nil, fmt.Errorf("--addr %q is not an IP address; give the private address the other nodes will reach this host on", addr)
	}
	if ip.IsLoopback() {
		return nil, errors.New("--addr must be an address the other nodes can reach, not loopback")
	}
	if !sys.Rehearsal && !hasIP(hostIPs(), ip) {
		return nil, fmt.Errorf("%s is not one of this host's addresses (%s)", ip, joinIPs(hostIPs()))
	}
	return ip, nil
}

// nodeName checks a --name, or takes the host name's first label.
func nodeName(name string) (string, error) {
	if name == "" {
		host, _ := os.Hostname() // best effort: an empty name falls through to the validation below
		name, _, _ = strings.Cut(strings.ToLower(host), ".")
	}
	if err := cluster.ValidName(name); err != nil {
		return "", fmt.Errorf("node name: %w (--name gives another)", err)
	}
	return name, nil
}

// reachDataNode opens the first of the membership's data nodes that
// answers over HTTPS with the cluster's CA.
func reachDataNode(ctx context.Context, m cluster.Membership, password, caPEM string, cert func(*tls.CertificateRequestInfo) (*tls.Certificate, error), log *Log) (*ch.Client, error) {
	var errs []string
	for _, n := range m.With(cluster.RoleData) {
		u := url.URL{Scheme: "https", User: url.UserPassword(ClickHouseDBUser, password), Host: net.JoinHostPort(n.Addr, strconv.Itoa(cluster.HTTPSPort))}
		c, err := ch.Open(u.String(), "")
		if err != nil {
			return nil, err
		}
		if c, err = c.WithCA([]byte(caPEM)); err != nil {
			return nil, fmt.Errorf("bundle: CA certificate: %w", err)
		}
		if cert != nil {
			c = c.WithClientCert(cert)
		}
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		v, err := c.Ping(pctx)
		cancel()
		if err == nil {
			log.Infof("data node %s (%s) answers over TLS: ClickHouse %s", n.Name, n.Addr, v)
			return c, nil
		}
		errs = append(errs, n.Name+": "+err.Error())
	}
	return nil, fmt.Errorf("no data node answers on port %d with the cluster's CA (%s); the hosts must reach each other on the cluster's ports (docs/CLUSTER.md)", cluster.HTTPSPort, strings.Join(errs, "; "))
}

// joinClientCert is the certificate a joining host presents to the data
// node it reads from: issued from the bundle's CA for the host's address,
// kept in memory alone.
func joinClientCert(b cluster.Bundle, ip net.IP) (func(*tls.CertificateRequestInfo) (*tls.Certificate, error), error) {
	ca, err := ParseLocalCA([]byte(b.CACert), []byte(b.CAKey))
	if err != nil {
		return nil, fmt.Errorf("bundle: the CA: %w", err)
	}
	certPEM, keyPEM, err := ca.NodeCert([]string{"localhost"}, []net.IP{ip})
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }, nil
}

// prepare puts the cluster's passwords and store into the install's
// state before the steps run.
func (cj *clusterJoin) prepare(i *Installer) {
	i.state.CHPassword, i.state.CHSearchPassword = cj.password, cj.searchPassword
	i.state.Store = state.BackendClickHouse
}

// clusterConfig writes the cluster's ClickHouse configuration on a
// joining node: cluster.xml, the Keeper's directories and the unit
// drop-in. config.xml and users.xml carry the listen hosts and networks
// already, from the local copy of the membership.
func (i *Installer) clusterConfig(ctx context.Context) error {
	cj := i.opt.cluster
	// A node that joins a cluster on TLS issues its certificates from the
	// cluster's CA (in place since the join's first step) before its
	// ClickHouse first starts, so it starts at the cluster's stage.
	loc := cj.loc
	if s := loc.Self(); s != nil && s.TLS >= cluster.TLSCerts {
		if !i.rehearsal {
			issued, err := ensureNodeCerts(i.sys, i.p, *s, loc.TLSRotated())
			if err != nil {
				return err
			}
			for _, c := range issued {
				i.log.Infof("issued %s", c)
			}
		}
		loc.Membership = withLevel(loc.Membership, loc.This, renderLevel(i.p, i.sys, s))
	}
	if err := writeClusterConfig(i.p, i.sys, loc, cj.interserver); err != nil {
		return err
	}
	self := cj.loc.Self()
	if !self.Has(cluster.RoleData) {
		i.log.Infof("no Keeper here: ClickHouse uses the cluster's %d; inserts go to the shards' replicas on port %d", len(cj.loc.Keepers()), cluster.TCPSecurePort)
		return nil
	}
	port := cluster.KeeperPort
	if cj.loc.TLSClients() {
		port = cluster.KeeperSecurePort
	}
	i.log.Infof("Keeper %d on port %d, in a quorum of %d; replicas fetch on port %d", self.KeeperID, port, len(cj.loc.Keepers()), cluster.InterserverPort)
	return nil
}

// clusterTables runs on a joining node once its ClickHouse answers: the
// node's Keeper joins the quorum, then the tenant's replicated tables
// are created from the definitions a data node holds, so this replica
// has the same metadata and fetches the parts in the background, and
// the Distributed table over the shards is created. On a shard other
// than the first the events table takes the shard's own path through
// the {shard} macro (a new shard starts empty), and the state table is
// created at the first shard's path, written out, so there is one state
// store for the cluster (docs/decisions/CLUSTER-STEP-TWO.md, D129-2).
func (i *Installer) clusterTables(ctx context.Context, client *ch.Client) error {
	cj := i.opt.cluster
	if !cj.loc.Self().Has(cluster.RoleData) {
		return i.ingestTables(ctx, client)
	}
	if err := joinKeeper(ctx, i.sys, i.p, cj.loc, i.log); err != nil {
		return err
	}
	if cj.remote == nil {
		i.log.Infof("(no data node to read the tables from)")
		return nil
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rs, err := cj.remote.Query(qctx, "SELECT database, name, create_table_query FROM system.tables WHERE database IN ('"+ClickHouseDatabase+"', '"+state.MetaDatabase+"') AND engine LIKE 'Replicated%' ORDER BY database, name")
	if err != nil {
		return fmt.Errorf("reading the table definitions from the cluster: %w", err)
	}
	if len(rs.Rows) == 0 {
		return errors.New("the cluster's data node has no replicated tables; `cluster init` did not finish there")
	}
	shard := cj.loc.Self().Shard
	for _, row := range rs.Rows {
		db, name, create := fmt.Sprint(row[0]), fmt.Sprint(row[1]), fmt.Sprint(row[2])
		if err := client.Exec(ctx, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", db)); err != nil {
			return err
		}
		q := strings.Replace(create, "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
		if db == state.MetaDatabase && shard != 1 {
			q = stateTablePath(q)
		}
		if err := client.Exec(ctx, q); err != nil {
			return fmt.Errorf("%s.%s: %w", db, name, err)
		}
		ro, err := replicaReadOnly(ctx, client, db, name)
		if err != nil {
			return err
		}
		if ro {
			return fmt.Errorf("%s.%s is read-only after its creation: the Keeper is not answering (journalctl -u %s)", db, name, ClickHouseUnit)
		}
		cj.res.Tables = append(cj.res.Tables, db+"."+name)
		switch {
		case db == state.MetaDatabase && shard != 1:
			i.log.Infof("%s.%s: replica %s created at the first shard's path, so the cluster's state is one; it arrives in the background", db, name, cj.loc.This)
		case cj.res.NewShard && db == ClickHouseDatabase:
			i.log.Infof("%s.%s: replica %s created on shard %d, which starts empty", db, name, cj.loc.This, shard)
		default:
			i.log.Infof("%s.%s: replica %s created; the parts arrive in the background", db, name, cj.loc.This)
		}
	}
	if err := client.Exec(ctx, schema.DistributedStatement(ClickHouseDatabase, ClusterName)); err != nil {
		return fmt.Errorf("%s.%s: %w", ClickHouseDatabase, schema.DistributedTable, err)
	}
	i.log.Infof("%s.%s: Distributed over the cluster's shards; Vector writes through it", ClickHouseDatabase, schema.DistributedTable)
	return nil
}

// ingestTables runs on a joining ingest node once its ClickHouse
// answers: the state table's replica at the first shard's path, created
// from a data node's definition, and the events table and events_all as
// Distributed tables over the shards, so Vector and the engine write and
// read the shards' events through this node (D129-8).
func (i *Installer) ingestTables(ctx context.Context, client *ch.Client) error {
	cj := i.opt.cluster
	if cj.remote == nil {
		i.log.Infof("(no data node to read the tables from)")
		return nil
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rs, err := cj.remote.Query(qctx, "SELECT create_table_query FROM system.tables WHERE database = '"+state.MetaDatabase+"' AND name = 'documents' AND engine LIKE 'Replicated%'")
	if err != nil {
		return fmt.Errorf("reading the state table's definition from the cluster: %w", err)
	}
	if len(rs.Rows) == 0 {
		return errors.New("the cluster's data node has no replicated state table; `cluster init` did not finish there")
	}
	for _, stmt := range []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", state.MetaDatabase),
		stateTablePath(strings.Replace(fmt.Sprint(rs.Rows[0][0]), "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)),
	} {
		if err := client.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("%s.documents: %w", state.MetaDatabase, err)
		}
	}
	ro, err := replicaReadOnly(ctx, client, state.MetaDatabase, "documents")
	if err != nil {
		return err
	}
	if ro {
		return fmt.Errorf("%s.documents is read-only after its creation: no Keeper answers (journalctl -u %s)", state.MetaDatabase, ClickHouseUnit)
	}
	cj.res.Tables = append(cj.res.Tables, state.MetaDatabase+".documents")
	i.log.Infof("%s.documents: replica %s created at the first shard's path; it arrives in the background", state.MetaDatabase, cj.loc.This)
	for _, stmt := range []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", ClickHouseDatabase),
		schema.IngestEventsStatement(ClickHouseDatabase, ClusterName),
		schema.DistributedStatement(ClickHouseDatabase, ClusterName),
	} {
		if err := client.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("the Distributed tables: %w", err)
		}
	}
	cj.res.Tables = append(cj.res.Tables, ClickHouseDatabase+".events", ClickHouseDatabase+"."+schema.DistributedTable)
	i.log.Infof("%s.events and %s.%s: Distributed over the cluster's shards; this node holds no events", ClickHouseDatabase, ClickHouseDatabase, schema.DistributedTable)
	return nil
}

// stateTablePath rewrites a replicated table's Keeper path from the
// {shard} macro to shard 1, written out, in a CREATE statement a data
// node printed: the state table is one for the cluster, whatever shard
// the node is on.
func stateTablePath(create string) string {
	return strings.Replace(create, "/clickhouse/tables/{shard}/", "/clickhouse/tables/1/", 1)
}

// joinKeeper adds this node's Keeper to the quorum through one that is
// in it already (Keeper's dynamic reconfiguration), then waits until the
// new one follows. A Keeper already in the configuration is fine.
func joinKeeper(ctx context.Context, sys *Sys, p Paths, loc cluster.Local, log *Log) error {
	self := loc.Self()
	if sys.Rehearsal {
		log.Infof("(rehearsal: the Keeper is not reconfigured)")
		return nil
	}
	spec := fmt.Sprintf("server.%d=%s:%d", self.KeeperID, self.Addr, cluster.KeeperRaftPort)
	var lastErr error
	added := false
	for _, k := range loc.Keepers() {
		if k.KeeperID == self.KeeperID {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		out, err := keeperClient(rctx, sys, p, k.Addr, "reconfig add \""+spec+"\"")
		cancel()
		text := strings.ToLower(out)
		if err != nil {
			text += " " + strings.ToLower(err.Error())
		}
		if (err == nil && !strings.Contains(text, "exception")) || strings.Contains(text, "already") {
			added = true
			break
		}
		lastErr = fmt.Errorf("Keeper %d at %s: %v %s", k.KeeperID, k.Addr, err, strings.TrimSpace(out))
	}
	if !added {
		return fmt.Errorf("no Keeper took the reconfiguration: %v", lastErr)
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := ProbeKeeperAt(pctx, p, loc.KeeperClientAddr(*self))
		cancel()
		if err == nil && info.InQuorum() {
			log.Infof("Keeper %d is a %s of the quorum", self.KeeperID, info.State)
			return nil
		}
		if time.Now().After(deadline) {
			if err == nil {
				err = fmt.Errorf("its state is %q", info.State)
			}
			unit := ClickHouseUnit
			if self.Has(cluster.RoleWitness) {
				unit = KeeperUnit
			}
			return fmt.Errorf("Keeper %d did not join the quorum within 90 s: %v (journalctl -u %s)", self.KeeperID, err, unit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// clusterMembership records the node in the membership once this
// replica of the state table has caught up, through the local store:
// the write replicates, and the other nodes' engines apply it.
func (i *Installer) clusterMembership(ctx context.Context) error {
	cj := i.opt.cluster
	if i.rehearsal || i.opt.NoStart {
		i.log.Infof("skipped (%s): the membership is not written", skipReason(i))
		return nil
	}
	client, err := ch.Open(i.dsn(), "")
	if err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		rs, ok, err := ReadReplica(ctx, client, state.MetaDatabase, "documents")
		if err != nil {
			return err
		}
		if ok && !rs.ReadOnly && rs.Queue == 0 && rs.Delay == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the state table's replica did not catch up within two minutes (%d in the queue, %d s behind%s)", rs.Queue, rs.Delay, zkNote(rs))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	i.log.Infof("the state table is in step with the cluster")
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st, err := state.OpenClickHouse(sctx, client, state.MetaDatabase, 0)
	if err != nil {
		return fmt.Errorf("state store: %w", err)
	}
	defer st.Close()
	if err := recordNode(st, &cj.loc, cj.token, cj.now()); err != nil {
		return err
	}
	if err := writeCluster(i.p, i.sys, cj.loc); err != nil {
		return err
	}
	_ = os.Remove(i.p.ClusterJoining()) // best effort: a marker left behind makes the next join resume, which finds the node in the membership and says so
	cj.res.Local = cj.loc
	i.log.Infof("node %s is in the membership; the other nodes' engines take it up within %s", cj.loc.This, cluster.ReconcileEvery)
	return nil
}

// recordNode consumes the join token and adds this node to the
// membership in the store, with the store's version check; the local
// copy is brought to what was written.
func recordNode(st state.Store, loc *cluster.Local, token string, now time.Time) error {
	self := *loc.Self()
	for attempt := 0; ; attempt++ {
		data, version, err := st.Read(cluster.Document)
		if err != nil {
			return fmt.Errorf("reading %s: %w", cluster.Document, err)
		}
		m, err := cluster.Parse(data)
		if err != nil {
			return err
		}
		if m.ID != loc.ID {
			return fmt.Errorf("the cluster's membership is %s's, the bundle was %s's", m.ID, loc.ID)
		}
		if _, err := m.Consume(token, now); err != nil {
			return err
		}
		m.Prune(now)
		if err := m.Add(self); err != nil {
			return fmt.Errorf("joining the membership: %w", err)
		}
		out, err := m.Marshal()
		if err != nil {
			return err
		}
		if _, err := st.Write(cluster.Document, out, version); errors.Is(err, state.ErrConflict) && attempt < 5 {
			continue
		} else if err != nil {
			return fmt.Errorf("writing %s: %w", cluster.Document, err)
		}
		loc.Membership = m
		return nil
	}
}

// witnessJoin makes a host a witness: a Keeper and nothing else. It
// installs the ClickHouse binary (and this one, for `cluster status`),
// writes keeper.xml and a unit, starts it, joins the quorum and records
// the node through a data node's ClickHouse.
func witnessJoin(ctx context.Context, p Paths, sys *Sys, loc cluster.Local, remote *ch.Client, token string, now func() time.Time) error {
	log := sys.Log
	self := loc.Self()

	log.Step("System user and directories")
	if err := sys.EnsureUser(ctx, ClickHouseUser); err != nil {
		return err
	}
	for _, d := range []struct {
		path         string
		mode         os.FileMode
		owner, group string
	}{
		{p.Bin(), 0o755, "", ""},
		{p.OptBin(), 0o755, "", ""},
		{p.Etc(), 0o755, "", ""},
		{p.KeeperEtc(), 0o750, "", ClickHouseUser},
		{p.Data(), 0o751, "", ""},
		{p.KeeperData(), 0o750, ClickHouseUser, ClickHouseUser},
		{filepath.Join(p.KeeperData(), "log"), 0o750, ClickHouseUser, ClickHouseUser},
		{filepath.Join(p.KeeperData(), "snapshots"), 0o750, ClickHouseUser, ClickHouseUser},
		{p.Logs(), 0o755, "", ""},
		{p.KeeperLogs(), 0o750, ClickHouseUser, ClickHouseUser},
		{p.Units(), 0o755, "", ""},
		{p.Cache(), 0o750, "", ""},
	} {
		if err := sys.Dir(d.path, d.mode, d.owner, d.group); err != nil {
			return err
		}
	}

	log.Step("Binaries")
	if self, err := os.Executable(); err == nil {
		if self, err = filepath.EvalSymlinks(self); err == nil {
			if same, _ := sameFile(self, p.Engine()); !same { // best effort: a destination that is not there is not the same file
				if err := CopyFile(self, p.Engine(), 0o755); err != nil {
					return err
				}
				log.Infof("copied %s -> %s", self, p.Host(p.Engine()))
			}
		}
	}
	facts := Gather(ctx, sys)
	arch := facts.Arch
	if sys.Rehearsal && arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}
	chArt, _, ok := Artifacts(arch)
	if !ok {
		return fmt.Errorf("no ClickHouse build for %s", arch)
	}
	var have map[string]string
	_ = readJSON(p.Versions(), &have) // best effort: no versions.json means nothing is installed yet
	switch {
	case exists(p.ClickHouseBinary()) && have["clickhouse"] == ClickHouseVersion:
		log.Infof("clickhouse %s already installed", ClickHouseVersion)
	case sys.Rehearsal && !exists(filepath.Join(p.Cache(), chArt.Name)):
		log.Infof("rehearsal: not downloading %s", chArt.Name)
	default:
		tarball, err := Fetch(ctx, log, chArt, p.Cache())
		if err != nil {
			return err
		}
		if err := ExtractMember(tarball, chArt, p.ClickHouseBinary()); err != nil {
			return err
		}
		if have == nil {
			have = map[string]string{}
		}
		have["clickhouse"] = ClickHouseVersion
		data, _ := json.MarshalIndent(have, "", "  ") // cannot fail: a map of strings
		if err := sys.WriteFile(p.Versions(), data, 0o644, "", ""); err != nil {
			return err
		}
		log.Infof("installed clickhouse %s at %s (the Keeper is in the same binary)", ClickHouseVersion, p.Host(p.ClickHouseBinary()))
	}

	log.Step("Keeper configuration")
	if err := sys.WriteFile(p.KeeperConfig(), []byte(KeeperXML(p, loc)), 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	if err := sys.WriteFile(p.Unit(KeeperUnit), []byte(KeeperUnitFile(p)), 0o644, "", ""); err != nil {
		return err
	}
	// The witness has no engine to follow the membership: a timer runs
	// `cluster witness-sync` every minute, which reads the copy the data
	// nodes keep in Keeper and rewrites these two files where they
	// differ (cluster_witness.go).
	for _, u := range []struct{ name, body string }{{WitnessSyncUnit, WitnessSyncUnitFile(p)}, {WitnessSyncTimer, WitnessSyncTimerFile()}} {
		if err := sys.WriteFile(p.Unit(u.name), []byte(u.body), 0o644, "", ""); err != nil {
			return err
		}
	}
	if err := writeWitnessCluster(p, sys, loc); err != nil {
		return err
	}
	kport := cluster.KeeperPort
	if loc.TLSClients() {
		kport = cluster.KeeperSecurePort
	}
	log.Infof("Keeper %d listens on 127.0.0.1 and %s, port %d; raft on %d", self.KeeperID, self.Addr, kport, cluster.KeeperRaftPort)
	log.Infof("%s keeps %s and %s in step with the membership, from the copy in Keeper", WitnessSyncTimer, p.Host(p.ClusterState()), p.Host(p.KeeperConfig()))

	log.Step("Keeper: start and join the quorum")
	if sys.Rehearsal {
		log.Infof("(rehearsal: nothing is started)")
		return nil
	}
	if err := sys.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := sys.Systemctl(ctx, "enable", KeeperUnit); err != nil {
		return err
	}
	if err := sys.Systemctl(ctx, "restart", KeeperUnit); err != nil {
		return fmt.Errorf("%w\n    journalctl -u %s -n 50 shows why", err, KeeperUnit)
	}
	// A Keeper that is not in the quorum's configuration yet does not
	// open its client port: it starts, finds itself absent and waits for
	// the leader to add it. So: its Raft port first, the reconfiguration,
	// then the client port (joinKeeper waits for that).
	deadline := time.Now().Add(60 * time.Second)
	for {
		var d net.Dialer
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(self.Addr, strconv.Itoa(cluster.KeeperRaftPort)))
		cancel()
		if err == nil {
			conn.Close()
			break
		}
		if !sys.UnitActive(ctx, KeeperUnit) {
			return fmt.Errorf("%s stopped\n    journalctl -u %s -n 50 and %s show why", KeeperUnit, KeeperUnit, p.Host(p.KeeperLogs()))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Keeper did not open its Raft port %d within 60 s (journalctl -u %s)", cluster.KeeperRaftPort, KeeperUnit)
		}
		time.Sleep(time.Second)
	}
	if err := joinKeeper(ctx, sys, p, loc, log); err != nil {
		return err
	}

	log.Step("Membership")
	if remote == nil {
		return errors.New("no data node to record the witness through")
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st, err := state.OpenClickHouse(sctx, remote, state.MetaDatabase, 0)
	if err != nil {
		return fmt.Errorf("the cluster's state store: %w", err)
	}
	defer st.Close()
	if err := recordNode(st, &loc, token, now()); err != nil {
		return err
	}
	if err := writeWitnessCluster(p, sys, loc); err != nil {
		return err
	}
	_ = os.Remove(p.ClusterJoining()) // best effort: as above
	log.Infof("witness %s is in the membership; the data nodes' engines take it up within %s", loc.This, cluster.ReconcileEvery)
	if err := sys.Systemctl(ctx, "enable", "--now", WitnessSyncTimer); err != nil {
		return err
	}
	return nil
}

// witnessCertFromBundle issues a witness that joins a cluster on TLS its
// certificate from the bundle's CA and puts it where `cluster tls
// install` would; the CA's key is not kept.
func witnessCertFromBundle(sys *Sys, p Paths, b cluster.Bundle, self cluster.Node) error {
	ca, err := ParseLocalCA([]byte(b.CACert), []byte(b.CAKey))
	if err != nil {
		return fmt.Errorf("bundle: the CA: %w", err)
	}
	certPEM, keyPEM, err := ca.NodeCert([]string{"localhost", self.Name}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP(self.Addr)})
	if err != nil {
		return err
	}
	if err := sys.EnsureUser(context.Background(), ClickHouseUser); err != nil {
		return err
	}
	for _, d := range []string{p.Etc(), p.KeeperEtc()} {
		mode, group := os.FileMode(0o755), ""
		if d == p.KeeperEtc() {
			mode, group = 0o750, ClickHouseUser
		}
		if err := sys.Dir(d, mode, "", group); err != nil {
			return err
		}
	}
	if err := sys.Dir(p.WitnessTLS(), 0o750, "", ClickHouseUser); err != nil {
		return err
	}
	if err := sys.WriteFile(p.WitnessCA(), []byte(b.CACert), 0o644, "", ""); err != nil {
		return err
	}
	if err := sys.WriteFile(p.WitnessKey(), keyPEM, 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	if err := sys.WriteFile(p.WitnessCert(), certPEM, 0o644, "", ""); err != nil {
		return err
	}
	sys.Log.Infof("the witness's certificate from the cluster's CA is in %s (the CA's key is not kept)", p.Host(p.WitnessTLS()))
	return nil
}

// writeWitnessCluster writes the membership copy on a witness, which has
// no logline user: root's alone.
func writeWitnessCluster(p Paths, sys *Sys, loc cluster.Local) error {
	data, err := loc.Marshal()
	if err != nil {
		return err
	}
	return sys.WriteFile(p.ClusterState(), append(data, '\n'), 0o640, "", "")
}

// KeeperXML is a witness's keeper.xml: a standalone Keeper with the
// same raft configuration a data node's embedded one carries.
func KeeperXML(p Paths, loc cluster.Local) string {
	self := loc.Self()
	logs := p.Host(p.KeeperLogs())
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- Written by `logline cluster join` for a witness: Keeper %d of cluster %s (%s). The membership is %s. -->\n", self.KeeperID, loc.Name, loc.ID, p.Host(p.ClusterState()))
	b.WriteString("<clickhouse>\n")
	fmt.Fprintf(&b, "    <logger>\n        <level>warning</level>\n        <log>%s/keeper.log</log>\n        <errorlog>%s/keeper.err.log</errorlog>\n        <size>100M</size>\n        <count>5</count>\n    </logger>\n", logs, logs)
	fmt.Fprintf(&b, "    <listen_host>127.0.0.1</listen_host>\n    <listen_host>%s</listen_host>\n", self.Addr)
	fmt.Fprintf(&b, "    <path>%s/</path>\n", p.Host(p.KeeperData()))
	b.WriteString("    <max_connections>1024</max_connections>\n")
	if self.TLS >= cluster.TLSCerts {
		openSSLXML(&b, p.Host(p.WitnessCert()), p.Host(p.WitnessKey()), p.Host(p.WitnessCA()), self.TLS, false)
	}
	keeperServerXML(&b, p, loc, self)
	b.WriteString("</clickhouse>\n")
	return b.String()
}

// keeperServerXML writes the <keeper_server> section a data node's
// ClickHouse and a witness's Keeper share.
func keeperServerXML(b *strings.Builder, p Paths, loc cluster.Local, self *cluster.Node) {
	dir := p.Host(p.KeeperData())
	b.WriteString("    <keeper_server>\n")
	// The plain client port until the node is strict, the TLS one from
	// the keeper step on (docs/CLUSTER.md, "Encrypting the cluster's own
	// traffic"); both are read at start.
	if self.TLS < cluster.TLSStrict {
		fmt.Fprintf(b, "        <tcp_port>%d</tcp_port>\n", cluster.KeeperPort)
	}
	if self.TLS >= cluster.TLSKeeper {
		fmt.Fprintf(b, "        <tcp_port_secure>%d</tcp_port_secure>\n", cluster.KeeperSecurePort)
	}
	fmt.Fprintf(b, "        <server_id>%d</server_id>\n", self.KeeperID)
	fmt.Fprintf(b, "        <log_storage_path>%s/log</log_storage_path>\n        <snapshot_storage_path>%s/snapshots</snapshot_storage_path>\n", dir, dir)
	b.WriteString("        <enable_reconfiguration>true</enable_reconfiguration>\n")
	b.WriteString("        <coordination_settings>\n            <operation_timeout_ms>10000</operation_timeout_ms>\n            <session_timeout_ms>30000</session_timeout_ms>\n            <raft_logs_level>warning</raft_logs_level>\n        </coordination_settings>\n")
	b.WriteString("        <raft_configuration>\n")
	if self.TLS >= cluster.TLSKeeper {
		b.WriteString("            <secure>true</secure>\n")
	}
	for _, k := range loc.Keepers() {
		fmt.Fprintf(b, "            <server>\n                <id>%d</id>\n                <hostname>%s</hostname>\n                <port>%d</port>\n            </server>\n", k.KeeperID, xmlText(k.Addr), cluster.KeeperRaftPort)
	}
	b.WriteString("        </raft_configuration>\n    </keeper_server>\n")
}

// KeeperUnitFile renders logline-keeper.service, the witness's one
// service.
func KeeperUnitFile(p Paths) string {
	return fmt.Sprintf(`# Written by `+"`logline cluster join --witness`"+`. Configuration: %[1]s
[Unit]
Description=Logline cluster witness (ClickHouse Keeper)
Documentation=https://clickhouse.com/docs/guides/sre/keeper/clickhouse-keeper
After=network.target

[Service]
Type=simple
User=%[2]s
Group=%[2]s
ExecStart=%[3]s keeper --config-file=%[1]s
Restart=always
RestartSec=5
TimeoutStopSec=60
LimitNOFILE=65536
LimitCORE=0
ReadWritePaths=%[4]s %[5]s
%[6]s
[Install]
WantedBy=multi-user.target
`, p.Host(p.KeeperConfig()), ClickHouseUser, p.Host(p.ClickHouseBinary()), p.Host(p.KeeperData()), p.Host(p.KeeperLogs()), hardening)
}
