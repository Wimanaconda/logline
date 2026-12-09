// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/schema"
)

// Removing a whole shard (`logline cluster remove-shard N`, #327; the
// decisions are D327-1 to D327-5) and cancelling a join bundle that was
// not used (`logline cluster bundle --cancel ADDRESS`, #328, D328-1 to
// D328-3): two more changes ClusterChange plans and carries out.

// shardFacts reads what a shard's removal plans with: the shard's hosts
// and size on one of its replicas in step, and the room on the hot
// volume of every node of the shards that take its events.
func (r *changeRun) shardFacts(m cluster.Membership, which string) *cluster.ShardFacts {
	shard, err := cluster.ParseShard(which)
	if err != nil || len(m.ShardNodes(shard)) == 0 {
		return nil
	}
	sf := &cluster.ShardFacts{Shard: shard, Disks: map[string]cluster.DiskFact{}}
	if ret := m.RetiringShard(shard); ret == nil || !ret.Emptied {
		c, node, why := r.shardReplica(m, shard)
		if c == nil {
			sf.Error = why
		} else {
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Minute)
			hosts, err := shardHosts(ctx, c)
			var rows, bytes int64
			if err == nil {
				rows, bytes, _, err = shardFigures(ctx, c)
			}
			cancel()
			if err != nil {
				sf.Error = node + ": " + shortErr(err)
			} else {
				sf.Read, sf.Hosts, sf.Rows, sf.Bytes = node, hosts, rows, bytes
			}
		}
	}
	for _, s := range m.InsertShards() {
		if s == shard {
			continue
		}
		for _, n := range m.ServingNodes(s) {
			d := cluster.DiskFact{}
			if fact, ok := r.facts.Replicas[n.Name]; ok && !fact.Answering {
				d.Error = "not answering"
			} else if c, err := r.open(n, n.Addr); err != nil {
				d.Error = shortErr(err)
			} else {
				ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
				d.Free, d.Total, err = hotRoom(ctx, c)
				cancel()
				if err != nil {
					d.Error = shortErr(err)
				}
			}
			sf.Disks[n.Name] = d
		}
	}
	return sf
}

// shardReplica is a replica of the shard in step to read and move its
// events on: one not drained first.
func (r *changeRun) shardReplica(m cluster.Membership, shard int) (*ch.Client, string, string) {
	nodes := m.ShardNodes(shard)
	sort.SliceStable(nodes, func(i, j int) bool { return !nodes[i].IsDrained() && nodes[j].IsDrained() })
	var tried []string
	for _, n := range nodes {
		fact := r.facts.Replicas[n.Name]
		if !fact.Fit() {
			tried = append(tried, n.Name+": not in step"+errSuffix(fact.Error))
			continue
		}
		c, err := r.open(n, n.Addr)
		if err != nil {
			tried = append(tried, n.Name+": "+shortErr(err))
			continue
		}
		return c, n.Name, ""
	}
	return nil, "", strings.Join(tried, "; ")
}

func errSuffix(e string) string {
	if e == "" {
		return ""
	}
	return " (" + e + ")"
}

// shardHosts are the hosts on a replica's events table, each with its
// rows, the size of its text and its hash, as the Distributed table
// hashes it.
func shardHosts(ctx context.Context, c *ch.Client) ([]cluster.HostFact, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT host, toString(cityHash64(host)), count(), sum(length(_raw)) FROM `%s`.`events` GROUP BY host ORDER BY host", ClickHouseDatabase))
	if err != nil {
		return nil, err
	}
	var out []cluster.HostFact
	for _, row := range res.Rows {
		if len(row) < 4 {
			continue
		}
		h, err := strconv.ParseUint(fmt.Sprint(row[1]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("the hash of host %v: %w", row[0], err)
		}
		out = append(out, cluster.HostFact{Host: fmt.Sprint(row[0]), Hash: h, Rows: toInt(row[2]), RawBytes: toInt(row[3])})
	}
	return out, nil
}

// hotRoom is the free and total space of the volume new parts of the
// events table land on: the first of its storage policy.
func hotRoom(ctx context.Context, c *ch.Client) (free, total int64, err error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT sum(free_space), sum(total_space) FROM system.disks WHERE name IN (SELECT arrayJoin(disks) FROM system.storage_policies WHERE policy_name = (SELECT storage_policy FROM system.tables WHERE database = '%s' AND name = 'events') AND volume_priority = 1)", ClickHouseDatabase))
	if err != nil {
		return 0, 0, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 2 {
		return 0, 0, errors.New("no disk")
	}
	free, total = toInt(res.Rows[0][0]), toInt(res.Rows[0][1])
	if total == 0 {
		return 0, 0, errors.New("the events table's disk was not found")
	}
	return free, total, nil
}

// removeShard carries out a shard's removal, or goes on with one that
// stopped: out of the routing, its events moved host by host, out of
// cluster.xml, then each of its nodes removed.
func (r *changeRun) removeShard() error {
	shard, err := cluster.ParseShard(r.opt.Node)
	if err != nil {
		return err
	}
	m, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return err
	}
	ret := m.RetiringShard(shard)
	if ret == nil {
		r.next(fmt.Sprintf("Shard %d out of the routing", shard))
		if m, err = r.update(func(m *cluster.Membership) error {
			if len(m.ShardNodes(shard)) == 0 {
				return fmt.Errorf("shard %d left the membership meanwhile", shard)
			}
			if m.RetiringShard(shard) == nil {
				m.Retiring = append(m.Retiring, cluster.RetiringShard{Shard: shard, Started: r.opt.Now().UTC(), By: r.loc.This})
			}
			return nil
		}); err != nil {
			return err
		}
		r.sys.Log.Infof("shard %d is marked as being removed; every node's cluster.xml gives it weight 0 within %s", shard, cluster.ReconcileEvery)
		ret = m.RetiringShard(shard)
	} else {
		// The plan's first step says where the removal that stopped got to.
		r.next(fmt.Sprintf("Shard %d's removal goes on", shard))
		r.sys.Log.Infof("started on %s at %s%s", ret.By, ret.Started.UTC().Format("2006-01-02 15:04 UTC"), map[bool]string{true: "; its events moved already", false: "; it is out of the routing"}[ret.Emptied])
	}
	if !ret.Emptied {
		r.next("Every node with the new weights")
		r.waitWeight(m, shard)
		r.next(fmt.Sprintf("Shard %d's events to the other shards", shard))
		if err := r.moveShard(shard); err != nil {
			return err
		}
		r.next(fmt.Sprintf("Shard %d counted", shard))
		old, node, why := r.shardReplica(m, shard)
		if old == nil {
			return fmt.Errorf("no replica of shard %d in step to count it on: %s", shard, why)
		}
		left, err := countEvents(r.ctx, old)
		if err != nil {
			return fmt.Errorf("counting shard %d on %s: %w", shard, node, err)
		}
		if left != 0 {
			return fmt.Errorf("shard %d still holds %d events on %s after the move; run the removal again, which moves them (look at system.mutations on %s if it stays)", shard, left, node, node)
		}
		r.sys.Log.Infof("shard %d holds no events (counted on %s)", shard, node)
		r.next(fmt.Sprintf("Shard %d out of cluster.xml", shard))
		if m, err = r.update(func(m *cluster.Membership) error {
			ret := m.RetiringShard(shard)
			if ret == nil {
				return fmt.Errorf("shard %d's removal record left the membership meanwhile", shard)
			}
			ret.Emptied = true
			return nil
		}); err != nil {
			return err
		}
		for _, n := range m.ShardNodes(shard) {
			r.waitListed(m, n.Addr, false)
		}
	}
	for _, n := range m.ShardNodes(shard) {
		r.next("Remove " + n.Name)
		// The state table's last writes on the node are on this node's
		// replica before the node's goes.
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Minute)
		if tables, err := sharedTables(ctx, r.client, n.Name); err == nil {
			for _, tb := range tables {
				if tb[1] == "events" {
					continue
				}
				if err := r.client.Exec(ctx, fmt.Sprintf("SYSTEM SYNC REPLICA `%s`.`%s`", tb[0], tb[1])); err != nil {
					r.note("SYSTEM SYNC REPLICA %s.%s here before %s goes: %v", tb[0], tb[1], n.Name, err)
				}
			}
		}
		cancel()
		if err := r.retireReplicas(n); err != nil {
			return err
		}
		if n.KeeperID != 0 {
			if err := r.keeperRemove(n); err != nil {
				return err
			}
		}
		left, err := r.update(func(m *cluster.Membership) error { return m.Remove(n.Name) })
		if err != nil {
			return err
		}
		r.recordsGone(n)
		r.sys.Log.Infof("%s is out of the membership: %d node(s) left, %d Keeper(s)", n.Name, len(left.Nodes), len(left.Keepers()))
	}
	if err := r.st.Remove(cluster.ShardBackupDocument(shard)); err == nil {
		r.sys.Log.Infof("shard %d's backup record removed from the store", shard)
	}
	r.next("Recorded")
	return nil
}

// waitWeight waits until every node that answers gives the shard weight
// 0 in system.clusters and holds no insert for another shard in its
// queue.
func (r *changeRun) waitWeight(m cluster.Membership, shard int) {
	clients := r.engineNodes(m)
	names := make([]string, 0, len(clients))
	for n := range clients {
		names = append(names, n)
	}
	sort.Strings(names)
	var addrs []string
	for _, n := range m.ServingNodes(shard) {
		addrs = append(addrs, chString(n.Addr))
	}
	q := fmt.Sprintf("SELECT max(shard_weight), (SELECT sum(data_files) FROM system.distribution_queue WHERE database = '%s' AND table = '%s') FROM system.clusters WHERE cluster = '%s' AND host_name IN (%s)", ClickHouseDatabase, schema.DistributedTable, ClusterName, strings.Join(addrs, ", "))
	var behind []string
	err := r.waitFor("every node's cluster.xml with the new weights", func() (bool, error) {
		behind = behind[:0]
		for _, name := range names {
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
			res, err := clients[name].Query(ctx, q)
			cancel()
			switch {
			case err != nil:
				behind = append(behind, name+" (not answering)")
			case len(res.Rows) == 0 || len(res.Rows[0]) < 2:
				behind = append(behind, name+" (no answer)")
			case toInt(res.Rows[0][0]) != 0:
				behind = append(behind, name+" (weight not 0 yet)")
			case toInt(res.Rows[0][1]) != 0:
				behind = append(behind, fmt.Sprintf("%s (%d insert(s) queued)", name, toInt(res.Rows[0][1])))
			}
		}
		if len(behind) == 0 {
			return true, nil
		}
		return false, fmt.Errorf("still behind: %s", strings.Join(behind, ", "))
	})
	if err != nil {
		r.note("%v; their inserts may still reach the shard, and the count after the move catches any that did", err)
		return
	}
	r.sys.Log.Infof("every node that answers (%s) routes nothing to shard %d", strings.Join(names, ", "), shard)
}

// moveShard moves every host on the shard to the shard the hash picks
// among the others, in passes until none is left (a host that reached
// the shard before every node had the weight is in the next pass).
func (r *changeRun) moveShard(shard int) error {
	var moved, rows int64
	start := time.Now()
	for pass := 1; pass <= 3; pass++ {
		m, _, err := readMembership(r.st, r.loc.ID)
		if err != nil {
			return err
		}
		old, node, why := r.shardReplica(m, shard)
		if old == nil {
			return fmt.Errorf("no replica of shard %d in step to move its events from: %s", shard, why)
		}
		ctx, cancel := context.WithTimeout(r.ctx, 10*time.Minute)
		hosts, err := shardHosts(ctx, old)
		cancel()
		if err != nil {
			return fmt.Errorf("the hosts on shard %d (%s): %w", shard, node, err)
		}
		if len(hosts) == 0 {
			break
		}
		ins := m.InsertShards()
		if len(ins) == 0 {
			return errors.New("no shard takes inserts")
		}
		r.sys.Log.Infof("pass %d: %d host(s) on shard %d, read and deleted on %s", pass, len(hosts), shard, node)
		for _, h := range hosts {
			to := cluster.TargetShard(h.Hash, ins)
			mv := &RebalanceMove{Host: h.Host, From: shard, To: to, ToPlace: m.PlaceOf(to), Rows: h.Rows, RawBytes: h.RawBytes}
			if err := moveHost(r.ctx, r.sys.Log, r.st, r.client, old, mv); err != nil {
				return fmt.Errorf("%s from shard %d to %d: %w; run the removal again once it is fixed: the hosts moved stay moved, and this one resumes from the journal", h.Host, shard, to, err)
			}
			moved++
			rows += h.Rows
		}
	}
	r.sys.Log.Infof("%d host(s), %d event(s) moved in %s", moved, rows, time.Since(start).Round(time.Second))
	return nil
}

func countEvents(ctx context.Context, c *ch.Client) (int64, error) {
	qctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := c.Query(qctx, fmt.Sprintf("SELECT count() FROM `%s`.`events`", ClickHouseDatabase))
	if err != nil {
		return 0, err
	}
	if len(res.Rows) == 0 {
		return 0, errors.New("no count")
	}
	return toInt(res.Rows[0][0]), nil
}

// cancelBundle takes a bundle's join out of the membership, waits until
// no node admits its address, and has its file deleted.
func (r *changeRun) cancelBundle() error {
	addr := r.plan.Addr
	r.next("Cancel the reservation for " + addr)
	var j cluster.Join
	m, err := r.update(func(m *cluster.Membership) error {
		var err error
		j, err = m.CancelJoin(addr)
		return err
	})
	if err != nil {
		return err
	}
	r.sys.Log.Infof("the bundle for %s (made by %s at %s) stands for nothing now", addr, j.Node, j.Made.UTC().Format("2006-01-02 15:04 UTC"))
	r.next("No node admits " + addr)
	r.waitAdmitted(m, addr)
	r.next("The bundle's file")
	switch {
	case j.Node == r.loc.This:
		done, err := SweepBundles(r.p, r.sys, m, r.opt.Now())
		if err != nil {
			r.note("the record of the bundles made here not read: %v", err)
		}
		for _, d := range done {
			r.sys.Log.Infof("%s", d)
		}
		if j.File != "" && exists(j.File) {
			if h, ok := bundleTokenHash(j.File); ok && h == j.Hash {
				r.note("%s is still there; delete it: sudo rm %s", j.File, j.File)
			}
		} else if j.File != "" {
			r.sys.Log.Infof("%s is gone", j.File)
		} else {
			r.sys.Log.Infof("the bundle was made before this node recorded its bundles: delete its file by hand if it is still there")
		}
	case m.Node(j.Node) != nil:
		file := "its file"
		if j.File != "" {
			file = j.File
		}
		r.sys.Log.Infof("%s made it: its helper deletes %s with this membership, within %s", j.Node, file, cluster.ReconcileEvery)
	default:
		r.sys.Log.Infof("%s, which made it, is no longer a node: delete the file there by hand if the host still has it", j.Node)
	}
	r.next("Recorded")
	return nil
}

// waitAdmitted waits until no node that answers admits addr in its
// accounts' networks.
func (r *changeRun) waitAdmitted(m cluster.Membership, addr string) {
	clients := r.engineNodes(m)
	names := make([]string, 0, len(clients))
	for n := range clients {
		names = append(names, n)
	}
	sort.Strings(names)
	a := chString(addr)
	q := fmt.Sprintf("SELECT count() FROM system.users WHERE arrayExists(x -> x IN (%s, %s, %s, %s), host_ip)", a, chString(addr+"/32"), chString("::ffff:"+addr), chString("::ffff:"+addr+"/128"))
	var behind []string
	err := r.waitFor("every node's users.xml without "+addr, func() (bool, error) {
		behind = behind[:0]
		for _, name := range names {
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
			res, err := clients[name].Query(ctx, q)
			cancel()
			if err != nil {
				behind = append(behind, name+" (not answering)")
				continue
			}
			if len(res.Rows) > 0 && toInt(res.Rows[0][0]) > 0 {
				behind = append(behind, name)
			}
		}
		if len(behind) == 0 {
			return true, nil
		}
		return false, fmt.Errorf("still admitting it: %s", strings.Join(behind, ", "))
	})
	if err != nil {
		r.note("%v; those nodes drop it when their engines next look", err)
		return
	}
	r.sys.Log.Infof("no node that answers (%s) admits %s", strings.Join(names, ", "), addr)
}
