// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/schema"
)

// ShardReport is one shard of a cluster as one of its replicas reports
// it (docs/CLUSTER.md, "Shards"): the Cluster page, `cluster status` and
// doctor read every shard this way.
type ShardReport struct {
	Shard int      `json:"shard"`
	Nodes []string `json:"nodes"`
	// Node is the replica read: this node for its own shard while its
	// replica is in step, else the first of the shard's nodes, by name,
	// whose replica is.
	Node           string `json:"node,omitempty"`
	ActiveReplicas int64  `json:"active_replicas"`
	TotalReplicas  int64  `json:"total_replicas"`
	Delay          int64  `json:"delay_s"`
	Queue          int64  `json:"queue"`
	// Rows, Bytes and Parts are the shard's events table: its active
	// parts on that replica.
	Rows  int64 `json:"rows"`
	Bytes int64 `json:"bytes"`
	Parts int64 `json:"parts"`
	// Error says why no replica of the shard was read: each node tried
	// and what it answered.
	Error string `json:"error,omitempty"`
}

// NodeOpener makes a client for another data node's ClickHouse.
type NodeOpener func(cluster.Node) (*ch.Client, error)

// InStep says whether a replica in this state takes the work of its
// shard: writable and no more than cluster.LagMax seconds behind.
func (rs ReplicaStatus) InStep() bool { return !rs.ReadOnly && rs.Delay <= cluster.LagMax }

// ReadShards reads every shard of loc from one replica in step. local is
// this node's ClickHouse (nil on a node without one); open makes a client
// for another data node's (DataNodeClient as root, the engine's own
// account in the engine).
func ReadShards(ctx context.Context, loc cluster.Local, local *ch.Client, open func(cluster.Node) (*ch.Client, error)) []ShardReport {
	var out []ShardReport
	for _, s := range loc.Shards() {
		nodes := loc.ShardNodes(s)
		rep := ShardReport{Shard: s}
		for _, n := range nodes {
			rep.Nodes = append(rep.Nodes, n.Name)
		}
		// This node first: its replica answers without the network.
		for i, n := range nodes {
			if n.Name == loc.This && i > 0 {
				nodes[0], nodes[i] = nodes[i], nodes[0]
			}
		}
		var tried []string
		for _, n := range nodes {
			c := local
			if n.Name != loc.This || local == nil {
				var err error
				if c, err = open(n); err != nil {
					tried = append(tried, n.Name+": "+brief(err))
					continue
				}
			}
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			rs, replicated, err := ReadReplica(rctx, c, ClickHouseDatabase, "events")
			cancel()
			switch {
			case err != nil:
				tried = append(tried, n.Name+": "+brief(err))
				continue
			case !replicated:
				tried = append(tried, n.Name+": the events table is not replicated")
				continue
			case rs.ReadOnly:
				tried = append(tried, n.Name+": read-only"+zkNote(rs))
				continue
			case !rs.InStep():
				tried = append(tried, fmt.Sprintf("%s: %d s behind", n.Name, rs.Delay))
				continue
			}
			fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			rows, bytes, parts, err := shardFigures(fctx, c)
			cancel()
			if err != nil {
				tried = append(tried, n.Name+": "+brief(err))
				continue
			}
			rep.Node, rep.ActiveReplicas, rep.TotalReplicas, rep.Delay, rep.Queue = n.Name, rs.ActiveReplicas, rs.TotalReplicas, rs.Delay, rs.Queue
			rep.Rows, rep.Bytes, rep.Parts = rows, bytes, parts
			break
		}
		if rep.Node == "" {
			rep.Error = "no replica in step"
			if len(tried) > 0 {
				rep.Error += ": " + strings.Join(tried, "; ")
			}
		}
		out = append(out, rep)
	}
	return out
}

// brief is an error without the request URL a failed HTTP request
// carries (ClickHouse's query string is long and says nothing here):
// "dial tcp 10.0.0.12:8443: connect: connection refused".
func brief(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

// shardFigures are the events table's rows, bytes on disk and active
// parts on one replica.
func shardFigures(ctx context.Context, c *ch.Client) (rows, bytes, parts int64, err error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT sum(rows), sum(bytes_on_disk), count() FROM system.parts WHERE database = '%s' AND table = 'events' AND active", ClickHouseDatabase))
	if err != nil {
		return 0, 0, 0, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 3 {
		return 0, 0, 0, nil
	}
	r := res.Rows[0]
	return toInt(r[0]), toInt(r[1]), toInt(r[2]), nil
}

// DistQueue is the Distributed table's queue on one node: the inserts it
// holds for other shards, when an insert went out in the background
// (distributed_foreground_insert off) or a shard did not take it.
type DistQueue struct {
	Files     int64  `json:"files"`
	Bytes     int64  `json:"bytes"`
	Broken    int64  `json:"broken_files"`
	Errors    int64  `json:"errors"`
	Blocked   bool   `json:"blocked,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// ReadDistQueue reads events_all's queue from system.distribution_queue.
func ReadDistQueue(ctx context.Context, c *ch.Client) (DistQueue, error) {
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := c.Query(qctx, fmt.Sprintf("SELECT sum(data_files), sum(data_compressed_bytes), sum(broken_data_files), sum(error_count), max(is_blocked), anyIf(last_exception, last_exception != '') FROM system.distribution_queue WHERE database = '%s' AND table = '%s'", ClickHouseDatabase, schema.DistributedTable))
	if err != nil {
		return DistQueue{}, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 6 {
		return DistQueue{}, nil
	}
	r := res.Rows[0]
	return DistQueue{Files: toInt(r[0]), Bytes: toInt(r[1]), Broken: toInt(r[2]), Errors: toInt(r[3]), Blocked: toInt(r[4]) != 0, LastError: fmt.Sprint(r[5])}, nil
}

// distributedShards is how many shards events_all's cluster has in this
// node's remote_servers, and whether the table exists.
func distributedShards(ctx context.Context, c *ch.Client) (exists bool, shards int64, err error) {
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := c.Query(qctx, fmt.Sprintf("SELECT (SELECT count() FROM system.tables WHERE database = '%s' AND name = '%s'), (SELECT uniqExact(shard_num) FROM system.clusters WHERE cluster = '%s')", ClickHouseDatabase, schema.DistributedTable, ClusterName))
	if err != nil {
		return false, 0, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 2 {
		return false, 0, nil
	}
	return toInt(res.Rows[0][0]) > 0, toInt(res.Rows[0][1]), nil
}

// IngestNode says whether this host is a cluster's ingest node: in the
// membership without the data role, so its events table is Distributed
// over the shards and it holds no events.
func IngestNode(p Paths) bool {
	loc, ok, err := LoadCluster(p)
	if err != nil || !ok {
		return false
	}
	self := loc.Self()
	return self != nil && self.Has(cluster.RoleIngest) && !self.Has(cluster.RoleData)
}

// shards is the doctor's view of the shards from a data node: every
// shard with a replica in step (on a cluster of shards), events_all with
// the membership's shards, its queue empty, and every data node with the
// volume the cold tier moves events to.
func (c *checker) shards(ctx context.Context, loc cluster.Local) {
	open := c.open
	if open == nil {
		open = func(n cluster.Node) (*ch.Client, error) {
			cl, err := DataNodeClient(c.p, n)
			if os.IsPermission(err) {
				// The engine account reads neither install.json nor the
				// master key; only root opens another node's ClickHouse so.
				return nil, fmt.Errorf("not reached: %s is root's alone; run sudo logline doctor", c.p.Host(c.p.State()))
			}
			return cl, err
		}
	}
	if len(loc.Shards()) > 1 || IngestNode(c.p) {
		for _, s := range ReadShards(ctx, loc, c.client, open) {
			name := fmt.Sprintf("cluster shard %d", s.Shard)
			if s.Error != "" {
				c.r.Add(name, health.Fail, s.Error, "the shard's events are not searched or written while none of its replicas is in step; `logline cluster status` and journalctl -u "+ClickHouseUnit+" on its nodes")
				continue
			}
			c.r.Add(name, health.OK, fmt.Sprintf("read on %s: %d of %d replicas active, %d s behind; %d events, %s, %d parts", s.Node, s.ActiveReplicas, s.TotalReplicas, s.Delay, s.Rows, Human(s.Bytes), s.Parts), "")
		}
	}
	exists, n, err := distributedShards(ctx, c.client)
	switch want := int64(len(loc.ListedShards())); {
	case err != nil:
		c.r.Add("cluster events_all", health.Warn, "cannot read it: "+err.Error(), "")
	case !exists:
		c.r.Add("cluster events_all", health.Fail, ClickHouseDatabase+"."+schema.DistributedTable+" does not exist: Vector's writes through it fail", "the engine creates it when it starts: systemctl restart "+EngineUnit)
	case n != want:
		c.r.Add("cluster events_all", health.Warn, fmt.Sprintf("cluster.xml lists %d shard(s), the membership %d", n, want), "the reconciler rewrites cluster.xml within ten seconds of a change; journalctl -u logline-helper")
	default:
		c.r.Add("cluster events_all", health.OK, fmt.Sprintf("over %d shard(s)", n), "")
	}
	if exists {
		q, err := ReadDistQueue(ctx, c.client)
		switch {
		case err != nil:
			c.r.Add("cluster insert queue", health.Warn, "cannot read system.distribution_queue: "+err.Error(), "")
		case q.Broken > 0:
			c.r.Add("cluster insert queue", health.Fail, fmt.Sprintf("%d insert(s) a shard refused for good%s", q.Broken, lastError(q)), "ClickHouse keeps them in the table's broken directory; see the error, then journalctl -u "+ClickHouseUnit)
		case q.Files > 0:
			c.r.Add("cluster insert queue", health.Warn, fmt.Sprintf("%d insert(s), %s, wait for a shard%s", q.Files, Human(q.Bytes), lastError(q)), "a shard with no replica answering; they go out once one does")
		default:
			c.r.Add("cluster insert queue", health.OK, "empty", "")
		}
	}
	if vol := ColdVolume(c.p); vol != "" && len(loc.With(cluster.RoleData)) > 1 {
		var missing []string
		for _, n := range loc.With(cluster.RoleData) {
			cl := c.client
			if n.Name != loc.This {
				if cl, err = open(n); err != nil {
					missing = append(missing, n.Name+" (not reached: "+err.Error()+")")
					continue
				}
			}
			ok, err := hasVolume(ctx, cl, vol)
			switch {
			case err != nil:
				missing = append(missing, n.Name+" (not reached: "+err.Error()+")")
			case !ok:
				missing = append(missing, n.Name)
			}
		}
		if len(missing) > 0 {
			c.r.Add("cluster cold tier", health.Warn, fmt.Sprintf("volume %s is not in the events table's storage policy on %s: the retention ALTER with a hot window fails there", vol, strings.Join(missing, ", ")), "logline storage add-tier on each of those hosts")
		} else {
			c.r.Add("cluster cold tier", health.OK, fmt.Sprintf("volume %s on every data node", vol), "")
		}
	}
}

func lastError(q DistQueue) string {
	if q.LastError == "" {
		return ""
	}
	return "; last error: " + q.LastError
}

// hasVolume says whether the events table's storage policy has the
// volume.
func hasVolume(ctx context.Context, c *ch.Client, vol string) (bool, error) {
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := c.Query(qctx, fmt.Sprintf("SELECT count() FROM system.storage_policies WHERE volume_name = '%s' AND policy_name = (SELECT storage_policy FROM system.tables WHERE database = '%s' AND name = 'events')", strings.ReplaceAll(vol, "'", ""), ClickHouseDatabase))
	if err != nil {
		return false, err
	}
	return len(res.Rows) > 0 && len(res.Rows[0]) > 0 && toInt(res.Rows[0][0]) > 0, nil
}
