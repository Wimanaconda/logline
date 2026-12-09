// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
)

// The Cluster page (docs/CLUSTER.md, "Watching it"): what this node
// knows about its cluster, read on the spot. Nothing is asked of the
// other engines; the Keepers answer `mntr`, ClickHouse's system.replicas
// says how the replicas are, one replica of each shard says how the
// shard is, the picker says which replicas take searches, the lease
// says who leads.

// ClusterReport is GET /api/cluster.
type ClusterReport struct {
	InCluster bool                  `json:"in_cluster"`
	ID        string                `json:"id,omitempty"`
	Name      string                `json:"name,omitempty"`
	Created   time.Time             `json:"created,omitempty"`
	This      string                `json:"this,omitempty"`
	Nodes     []ClusterNode         `json:"nodes,omitempty"`
	Shards    []install.ShardReport `json:"shards,omitempty"`       // each shard, read on one of its replicas in step
	Queue     *install.DistQueue    `json:"insert_queue,omitempty"` // events_all's queue on this node
	Pending   []string              `json:"pending,omitempty"`      // addresses bundles were made for and not used yet
	// Joins are those bundles in full: what each makes, who made it,
	// where its file is, until when (#328).
	Joins []cluster.BundleView `json:"joins,omitempty"`
	// Retiring are the shards being removed (#327).
	Retiring []cluster.RetiringShard `json:"retiring,omitempty"`
	Quorum   bool                    `json:"quorum"` // three Keepers or more: one may be down
	Keepers  []ClusterKeeper         `json:"keepers,omitempty"`
	Replicas []cluster.ReplicaHealth `json:"replicas,omitempty"` // the replicas as the search picker sees them
	Tables   []ClusterTable          `json:"tables,omitempty"`
	Leader   *ClusterLeader          `json:"leader,omitempty"`
	Backup   *ClusterBackup          `json:"backup,omitempty"`
	// Versions groups the nodes by engine version ("1.2.0: a, b; 1.3.0:
	// c"); Upgrade is the round under way, if one is (D234-5).
	Versions string                `json:"versions,omitempty"`
	Upgrade  *cluster.UpgradeRound `json:"upgrade,omitempty"`
	// Order is the upgrade order with each node's version
	// (docs/CLUSTER.md, "Upgrading a cluster").
	Order []install.UpgradeStep `json:"upgrade_order,omitempty"`
	// TLS is the encryption of the cluster's own traffic (docs/CLUSTER.md,
	// "Encrypting the cluster's own traffic").
	TLS       *ClusterTLS `json:"tls,omitempty"`
	CheckedAt time.Time   `json:"checked_at"`
}

// ClusterTLS is the Cluster page's TLS section: where the cluster is,
// the step enable and disable would take, the step under way, and this
// node's certificates.
type ClusterTLS struct {
	cluster.TLSSummary
	Step    *cluster.TLSStep `json:"step,omitempty"`
	Rotated time.Time        `json:"rotated,omitzero"`
	// Certs are this node's: ClickHouse's and the engine's client one.
	Certs []ClusterCert `json:"certs,omitempty"`
}

// ClusterCert is one certificate of this node.
type ClusterCert struct {
	What     string    `json:"what"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Client   bool      `json:"client"`
	Error    string    `json:"error,omitempty"`
}

// ClusterNode is one member.
type ClusterNode struct {
	Name     string    `json:"name"`
	Addr     string    `json:"addr"`
	Roles    []string  `json:"roles"`
	KeeperID int       `json:"keeper_id,omitempty"`
	Shard    int       `json:"shard,omitempty"` // a data node's shard
	Added    time.Time `json:"added"`
	This     bool      `json:"this,omitempty"`
	// What the node runs, from its record (cluster/nodes/<name>.json);
	// empty when it has none. Stale says the record is older than
	// cluster.NodeVersionsStale.
	Engine     string    `json:"engine,omitempty"`
	ClickHouse string    `json:"clickhouse,omitempty"`
	Vector     string    `json:"vector,omitempty"`
	Seen       time.Time `json:"seen,omitempty"`
	Stale      bool      `json:"stale,omitempty"`
	// Drained and Moving are the membership's (D318-2, D318-4).
	Drained time.Time `json:"drained,omitzero"`
	Moving  string    `json:"moving,omitempty"`
	// TLS is the node's level along the encryption of the cluster's
	// traffic (0 plain to 3 certificates required), TLSName its words.
	TLS     int    `json:"tls"`
	TLSName string `json:"tls_name"`
	// Leader says the lease names this node.
	Leader bool `json:"leader,omitempty"`
	// Health is the node at a glance, as this engine sees it: ok, warn or
	// fail, with what is wrong (its Keeper, its replica, its engine's
	// record, drained or moving).
	Health   string   `json:"health"`
	Problems []string `json:"problems,omitempty"`
}

// ClusterKeeper is a Keeper's answer to mntr.
type ClusterKeeper struct {
	ID              int    `json:"id"`
	Node            string `json:"node"`
	Addr            string `json:"addr"`
	State           string `json:"state,omitempty"` // leader, follower, standalone, or "" while not in the quorum
	Followers       int    `json:"followers,omitempty"`
	SyncedFollowers int    `json:"synced_followers,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ClusterTable is a replicated table on this node, from system.replicas.
type ClusterTable struct {
	Database   string `json:"database"`
	Table      string `json:"table"`
	Replicated bool   `json:"replicated"`
	ReadOnly   bool   `json:"read_only,omitempty"`
	Delay      int64  `json:"delay_s"`
	Queue      int64  `json:"queue"`
	Active     int64  `json:"active_replicas"`
	Total      int64  `json:"total_replicas"`
	Error      string `json:"error,omitempty"`
}

// ClusterLeader is the leader lease as the store has it.
type ClusterLeader struct {
	Node  string `json:"node,omitempty"`
	Valid bool   `json:"valid"`
	This  bool   `json:"this,omitempty"` // this engine leads
	Error string `json:"error,omitempty"`
}

// ClusterBackup is this node's last backup and whether the nightly one
// is its to take (docs/BACKUP.md, "On a cluster"), and on a cluster of
// shards each shard's last backup.
type ClusterBackup struct {
	Nightly bool `json:"nightly"` // this node takes the nightly backup
	// Node takes the nightly backup of this node's events: the leader,
	// or on a cluster of shards the node that backs up Shard.
	Node  string    `json:"node,omitempty"`
	Shard int       `json:"shard,omitempty"`
	Time  time.Time `json:"time,omitempty"`
	OK    bool      `json:"ok"`
	Name  string    `json:"name,omitempty"`
	Error string    `json:"error,omitempty"`
	// Shards is each shard's last backup as the store records it.
	Shards []cluster.ShardBackup `json:"shards,omitempty"`
}

// nodeClient is another data node's ClickHouse through the replica
// clients the picker opened, as the engine's own account.
func (s *Server) nodeClient(n cluster.Node) (*ch.Client, error) {
	if s.cfg.Replicas != nil {
		if r, ok := s.cfg.Replicas.Find(n.Name); ok && r.Client != nil {
			return r.Client, nil
		}
	}
	return nil, errors.New("not reached from this engine (the cluster CA is not readable here)")
}

// probeKeeper asks a Keeper for its state: over TLS with the engine's
// own certificate once the clients moved to the TLS port.
func (s *Server) probeKeeper(ctx context.Context, addr string) (cluster.KeeperInfo, error) {
	if _, port, _ := net.SplitHostPort(addr); port == strconv.Itoa(cluster.KeeperSecurePort) { // best effort: an address without a port is not the TLS port
		conf, err := install.EngineClusterTLS(s.paths())
		if err != nil {
			return cluster.KeeperInfo{}, err
		}
		return cluster.ProbeKeeperTLS(ctx, addr, conf)
	}
	return cluster.ProbeKeeper(ctx, addr)
}

// clusterTLS is the TLS section of the report.
func (s *Server) clusterTLS(loc cluster.Local) *ClusterTLS {
	t := &ClusterTLS{TLSSummary: loc.TLSSummary(), Step: loc.TLSStepUnderWay(), Rotated: loc.TLSRotated()}
	p := s.paths()
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleEngine) {
		return t
	}
	for _, c := range []struct{ what, path string }{{"ClickHouse", p.ClickHouseCert()}, {"engine (client)", p.ClusterClientCert()}} {
		d, err := install.ReadCertDetails(c.path)
		if err != nil {
			if self.TLS >= cluster.TLSCerts {
				t.Certs = append(t.Certs, ClusterCert{What: c.what, Error: "not readable: " + err.Error()})
			}
			continue
		}
		t.Certs = append(t.Certs, ClusterCert{What: c.what, NotAfter: d.NotAfter, Client: d.Client})
	}
	return t
}

func (s *Server) handleCluster(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.clusterReport(ctx))
}

func (s *Server) clusterReport(ctx context.Context) ClusterReport {
	rep := ClusterReport{CheckedAt: time.Now().UTC()}
	loc, ok, err := install.LoadCluster(s.paths())
	if err != nil {
		s.cfg.Logger.Warn("cluster.json not readable", "err", err.Error())
	}
	if err != nil || !ok {
		return rep
	}
	rep.InCluster, rep.ID, rep.Name, rep.Created, rep.This = true, loc.ID, loc.Name, loc.Created, loc.This
	rep.TLS = s.clusterTLS(loc)
	rep.Pending, rep.Quorum, rep.Retiring = loc.Expected(), loc.Quorum(), loc.Retiring
	for _, j := range loc.Joins {
		rep.Joins = append(rep.Joins, cluster.ViewJoin(&loc.Membership, j, rep.CheckedAt))
	}
	for _, n := range loc.Nodes {
		roles := make([]string, len(n.Roles))
		for i, r := range n.Roles {
			roles[i] = string(r)
		}
		rep.Nodes = append(rep.Nodes, ClusterNode{Name: n.Name, Addr: n.Addr, Roles: roles, KeeperID: n.KeeperID, Shard: n.Shard, Added: n.Added, This: n.Name == loc.This, Drained: n.Drained, Moving: n.Moving, TLS: int(n.TLS), TLSName: n.TLS.String()})
	}
	var versions map[string]cluster.NodeVersions
	if s.cfg.ClusterState != nil {
		vs := install.ClusterVersions(ctx, s.cfg.Client, s.cfg.ClusterState)
		versions = vs
		for i := range rep.Nodes {
			if v, ok := vs[rep.Nodes[i].Name]; ok && v.Engine != "" {
				rep.Nodes[i].Engine, rep.Nodes[i].ClickHouse, rep.Nodes[i].Vector, rep.Nodes[i].Seen = v.Engine, v.ClickHouse, v.Vector, v.Seen
				rep.Nodes[i].Stale = v.Stale(rep.CheckedAt)
			}
		}
		rep.Versions = cluster.EngineVersions(loc.Membership, vs, func(a, b string) bool {
			c, ok := install.CompareVersions(a, b)
			if !ok {
				return a < b
			}
			return c < 0
		})
		if r, _, err := cluster.ReadUpgradeRound(s.cfg.ClusterState); err != nil {
			s.cfg.Logger.Warn("the upgrade round not read", "err", err.Error())
		} else {
			rep.Upgrade = r
		}
	}
	// The Keepers, asked at once: an unreachable one costs its timeout
	// alone.
	keepers := loc.Keepers()
	rep.Keepers = make([]ClusterKeeper, len(keepers))
	var wg sync.WaitGroup
	for i, k := range keepers {
		rep.Keepers[i] = ClusterKeeper{ID: k.KeeperID, Node: k.Name, Addr: loc.KeeperClientAddr(k)}
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			info, err := s.probeKeeper(kctx, addr)
			if err != nil {
				rep.Keepers[i].Error = err.Error()
				return
			}
			rep.Keepers[i].State, rep.Keepers[i].Followers, rep.Keepers[i].SyncedFollowers = info.State, info.Followers, info.SyncedFollowers
		}(i, rep.Keepers[i].Addr)
	}
	wg.Wait()
	if s.cfg.Replicas != nil {
		rep.Replicas = s.cfg.Replicas.Health()
	}
	self := loc.Self()
	if self != nil && self.Has(cluster.RoleData) && s.cfg.Client != nil {
		for _, t := range [][2]string{{s.cfg.Database, "events"}, {state.MetaDatabase, "documents"}} {
			ct := ClusterTable{Database: t[0], Table: t[1]}
			rs, replicated, err := install.ReadReplica(ctx, s.cfg.Client, t[0], t[1])
			switch {
			case err != nil:
				ct.Error = err.Error()
			case replicated:
				ct.Replicated, ct.ReadOnly, ct.Delay, ct.Queue, ct.Active, ct.Total = true, rs.ReadOnly, rs.Delay, rs.Queue, rs.ActiveReplicas, rs.TotalReplicas
				if rs.ZooKeeperError != "" {
					ct.Error = rs.ZooKeeperError
				}
			}
			rep.Tables = append(rep.Tables, ct)
		}
		// Each shard from one replica in step: this node's for its own,
		// the others' through the clients the picker opened.
		rep.Shards = install.ReadShards(ctx, loc, s.cfg.Client, s.nodeClient)
		if q, err := install.ReadDistQueue(ctx, s.cfg.Client); err != nil {
			s.cfg.Logger.Debug("distribution queue not read", "err", err.Error())
		} else {
			rep.Queue = &q
		}
	} else {
		for _, sh := range loc.Shards() {
			r := install.ShardReport{Shard: sh}
			for _, n := range loc.ShardNodes(sh) {
				r.Nodes = append(r.Nodes, n.Name)
			}
			rep.Shards = append(rep.Shards, r)
		}
	}
	if s.cfg.LeaseHolder != nil {
		node, valid, err := s.cfg.LeaseHolder()
		l := &ClusterLeader{Node: node, Valid: valid, This: valid && node == loc.This}
		if err != nil {
			l.Error = err.Error()
		}
		rep.Leader = l
	}
	leader := ""
	if rep.Leader != nil && rep.Leader.Valid {
		leader = rep.Leader.Node
	}
	rep.Order = install.UpgradeOrder(loc.Membership, leader, versions)
	nodeHealth(&rep, loc, versions != nil)
	if self != nil && self.Has(cluster.RoleEngine) {
		b := &ClusterBackup{Nightly: rep.Leader == nil || !rep.Leader.Valid || rep.Leader.This || len(loc.With(cluster.RoleData)) < 2}
		if rep.Leader != nil && rep.Leader.Valid {
			b.Node = rep.Leader.Node
		}
		if loc.Sharded() && s.cfg.ClusterState != nil {
			if self.Has(cluster.RoleData) && rep.Leader != nil && rep.Leader.Valid {
				if n, err := cluster.BackupNode(s.cfg.ClusterState, loc.Membership, rep.Leader.Node, self.Shard, time.Now()); err == nil {
					b.Node, b.Nightly, b.Shard = n, n == loc.This, self.Shard
				}
			}
			if got, err := cluster.ReadShardBackups(s.cfg.ClusterState, loc.Shards()); err != nil {
				s.cfg.Logger.Warn("the shards' backup records not read", "err", err.Error())
			} else {
				b.Shards = got
			}
		}
		if st, err := install.ReadBackupStatus(s.paths()); err == nil {
			b.Time, b.OK, b.Name, b.Error = st.Time, st.OK, st.Name, st.Error
		}
		rep.Backup = b
	}
	return rep
}

// nodeHealth sums up each node from what the report found: its Keeper,
// its events replica as the search picker last saw it, its engine's
// version record, and whether it is drained or moving.
func nodeHealth(rep *ClusterReport, loc cluster.Local, recorded bool) {
	keepers := map[string]ClusterKeeper{}
	for _, k := range rep.Keepers {
		keepers[k.Node] = k
	}
	replicas := map[string]cluster.ReplicaHealth{}
	for _, r := range rep.Replicas {
		replicas[r.Node] = r
	}
	for i := range rep.Nodes {
		n := &rep.Nodes[i]
		level := "ok"
		bad := func(l, msg string) {
			if l == "fail" || level == "ok" {
				level = l
			}
			n.Problems = append(n.Problems, msg)
		}
		n.Leader = rep.Leader != nil && rep.Leader.Valid && rep.Leader.Node == n.Name
		if k, ok := keepers[n.Name]; ok {
			switch {
			case k.Error != "":
				bad("fail", fmt.Sprintf("Keeper %d not answering", k.ID))
			case k.State != "leader" && k.State != "follower" && k.State != "standalone":
				bad("warn", fmt.Sprintf("Keeper %d not in the quorum", k.ID))
			}
		}
		if r, ok := replicas[n.Name]; ok && !r.Checked.IsZero() {
			switch {
			case !r.OK:
				bad("fail", "ClickHouse not answering"+map[bool]string{true: ": " + r.Error, false: ""}[r.Error != ""])
			case r.ReadOnly:
				bad("fail", "replica read-only")
			case r.Delay > cluster.LagMax:
				bad("warn", fmt.Sprintf("replica %d s behind", r.Delay))
			}
		}
		if recorded && slices.Contains(n.Roles, string(cluster.RoleEngine)) {
			switch {
			case n.Engine == "":
				bad("warn", "no version record from its engine")
			case n.Stale:
				bad("warn", "engine not heard from since "+n.Seen.UTC().Format("2006-01-02 15:04 UTC"))
			}
		}
		if !n.Drained.IsZero() {
			bad("warn", "drained: takes no inserts or searches")
		}
		if n.Moving != "" {
			bad("warn", "moving to "+n.Moving)
		}
		n.Health = level
	}
}

// clusterBrief is the cluster part of /api/health, so the UI knows
// whether to show the Cluster page: the name and this node, or nothing
// on a single host.
func (s *Server) clusterBrief() map[string]any {
	loc, ok, err := install.LoadCluster(s.paths())
	if err != nil || !ok {
		return nil
	}
	return map[string]any{"name": loc.Name, "node": loc.This}
}
