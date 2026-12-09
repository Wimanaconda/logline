// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/state"
)

// The changes to a node (docs/CLUSTER.md, "Removing a node, draining it,
// changing its address"; D318-1 to D318-6): `logline cluster remove`,
// `drain`, `undrain` and `set-address`, run as root on a data or ingest
// node, and the Cluster page's actions through the root helper's jobs.
// ClusterChange finds what the cluster is like, plans the change
// (cluster.PlanChange) and, unless it is a dry run or refused, carries
// it out step by step, saying each step as it starts.

// ClusterChangeOptions drive one change.
type ClusterChangeOptions struct {
	Action cluster.Action
	Node   string
	Addr   string // set-address: the node's new address
	DryRun bool
	Force  bool
	Actor  string
	// Planned is shown the plan before anything changes (the CLI prints
	// it, so the job's output starts with the preview it carries out).
	Planned func(cluster.Plan)
	// Client is this node's ClickHouse; nil opens it from engine.env.
	Client *ch.Client
	// Open reaches another node's ClickHouse over TLS at addr; nil uses
	// the install's passwords and CA.
	Open func(n cluster.Node, addr string) (*ch.Client, error)
	// Keeper runs one keeper-client query against the Keeper at host;
	// nil runs the ClickHouse binary's keeper-client.
	Keeper func(ctx context.Context, host, query string) (string, error)
	// Probe asks a Keeper (host:port) for its state; nil is mntr.
	Probe func(ctx context.Context, addr string) (cluster.KeeperInfo, error)
	// Dial checks that a TCP port answers; nil dials.
	Dial func(ctx context.Context, addr string) error
	// Poll is the pause between two looks while waiting; Wait bounds one
	// wait. Zero is 2 s and 2 minutes.
	Poll, Wait time.Duration
	Now        func() time.Time
}

// ClusterChangeResult is the plan and what was done.
type ClusterChangeResult struct {
	Plan cluster.Plan `json:"plan"`
	Done bool         `json:"done"`
	// Notes are what the steps found on the way that the operator should
	// know (a node that did not answer, a count that took a while).
	Notes []string `json:"notes,omitempty"`
}

// ErrChangeRefused wraps the first refusal of a change that does not go
// ahead.
var ErrChangeRefused = errors.New("refused")

// changeRun is one change under way.
type changeRun struct {
	ctx    context.Context
	p      Paths
	sys    *Sys
	opt    ClusterChangeOptions
	loc    cluster.Local
	client *ch.Client
	st     state.Store
	plan   cluster.Plan
	res    *ClusterChangeResult
	step   int
	facts  cluster.ChangeFacts
	// noApply leaves this node's files to the caller after a write (a TLS
	// step's flip applies them beside its own waiting).
	noApply bool
}

// ClusterChange plans a change to a node and, unless it is a dry run or
// refused, makes it.
func ClusterChange(ctx context.Context, p Paths, sys *Sys, opt ClusterChangeOptions) (res ClusterChangeResult, err error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Poll <= 0 {
		opt.Poll = 2 * time.Second
	}
	if opt.Wait <= 0 {
		opt.Wait = 2 * time.Minute
	}
	audited := false
	defer func() {
		if sys.Rehearsal || opt.DryRun || !audited {
			return
		}
		event := "cluster." + strings.ReplaceAll(string(opt.Action), "-", "_")
		auditRoot(p, sys, auth.AuditEvent{Event: event, Actor: opt.Actor, Via: "cli", Target: opt.Node, OK: err == nil, Error: errString(err),
			Details: map[string]any{"kind": res.Plan.Kind, "addr": res.Plan.Addr, "new_addr": res.Plan.NewAddr, "shard": res.Plan.Shard, "keeper_id": res.Plan.Keeper, "forced": opt.Force, "notes": res.Notes}})
	}()
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return res, err
	}
	if !ok {
		return res, errors.New("this host is not in a cluster")
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleEngine) {
		return res, fmt.Errorf("a change to a node runs on a data or ingest node; %s is a witness", loc.This)
	}
	run := &changeRun{ctx: ctx, p: p, sys: sys, opt: opt, loc: loc, res: &res}
	run.client = opt.Client
	if run.client == nil {
		if run.client, err = installedClient(p); err != nil {
			return res, err
		}
	}
	// A node changing its own address whose ClickHouse cannot start on
	// the old one (the address is gone already) rewrites its own files
	// first, so the store is there to plan with (D318-4).
	if opt.Action == cluster.ActionSetAddress && opt.Node == loc.This && !opt.DryRun {
		if err := run.localFirst(); err != nil {
			return res, err
		}
	}
	st, _, err := OpenState(ctx, p, run.client)
	if err != nil {
		return res, fmt.Errorf("state store: %w", err)
	}
	defer st.Close()
	run.st = st
	m, _, err := readMembership(st, loc.ID)
	if err != nil {
		return res, err
	}
	run.facts = run.gather(m)
	if opt.Action == cluster.ActionRemoveShard {
		run.facts.Shard = run.shardFacts(m, opt.Node)
	}
	plan, err := cluster.PlanChange(run.facts, opt.Action, opt.Node, opt.Addr)
	if err != nil {
		return res, err
	}
	res.Plan, run.plan = plan, plan
	if opt.Planned != nil {
		opt.Planned(plan)
	}
	if opt.DryRun {
		return res, nil
	}
	if plan.Refused() {
		return res, fmt.Errorf("%w: %s", ErrChangeRefused, plan.Refusals[0].Why)
	}
	audited = true
	switch opt.Action {
	case cluster.ActionRemove:
		err = run.remove()
	case cluster.ActionDrain:
		err = run.drain(true)
	case cluster.ActionUndrain:
		err = run.undrain()
	case cluster.ActionSetAddress:
		err = run.setAddress()
	case cluster.ActionRemoveShard:
		err = run.removeShard()
	case cluster.ActionCancelBundle:
		err = run.cancelBundle()
	}
	if err != nil {
		return res, err
	}
	res.Done = true
	return res, nil
}

// readMembership reads the store's membership with its version and
// checks it is this node's cluster.
func readMembership(st state.Store, id string) (cluster.Membership, string, error) {
	data, version, err := st.Read(cluster.Document)
	if err != nil {
		return cluster.Membership{}, "", fmt.Errorf("reading %s: %w", cluster.Document, err)
	}
	m, err := cluster.Parse(data)
	if err != nil {
		return m, "", err
	}
	if m.ID != id {
		return m, "", fmt.Errorf("the store's membership is cluster %s's, this node's copy says %s", m.ID, id)
	}
	return m, version, nil
}

// next says the next step of the plan as it starts: "[2/6] ...".
func (r *changeRun) next(title string) {
	r.step++
	r.sys.Log.Step(fmt.Sprintf("[%d/%d] %s", r.step, len(r.plan.Steps), title))
}

func (r *changeRun) note(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	r.res.Notes = append(r.res.Notes, msg)
	r.sys.Log.Warnf("%s", msg)
}

func (r *changeRun) open(n cluster.Node, addr string) (*ch.Client, error) {
	if n.Name == r.loc.This && addr == n.Addr {
		return r.client, nil
	}
	if r.opt.Open != nil {
		return r.opt.Open(n, addr)
	}
	return DataNodeClientAt(r.p, n, addr)
}

func (r *changeRun) keeper(ctx context.Context, host, query string) (string, error) {
	if r.opt.Keeper != nil {
		return r.opt.Keeper(ctx, host, query)
	}
	return keeperClient(ctx, r.sys, r.p, host, query)
}

func (r *changeRun) probe(ctx context.Context, addr string) (cluster.KeeperInfo, error) {
	if r.opt.Probe != nil {
		return r.opt.Probe(ctx, addr)
	}
	return ProbeKeeperAt(ctx, r.p, addr)
}

func (r *changeRun) dial(ctx context.Context, addr string) error {
	if r.opt.Dial != nil {
		return r.opt.Dial(ctx, addr)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// waitFor calls check until it says done or the wait is over; the last
// error says why it was not.
func (r *changeRun) waitFor(what string, check func() (bool, error)) error {
	deadline := r.opt.Now().Add(r.opt.Wait)
	var last error
	for {
		done, err := check()
		if done {
			return nil
		}
		last = err
		if r.opt.Now().After(deadline) {
			if last == nil {
				last = errors.New("not yet")
			}
			return fmt.Errorf("%s: not within %s: %w", what, r.opt.Wait, last)
		}
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-time.After(r.opt.Poll):
		}
	}
}

// gather finds what the plan needs: each Keeper's state, each node's
// ClickHouse (a data node's events replica), the leader, the upgrade
// round, the rebalance journal and when each engine last recorded
// itself. Everything is asked at once; what does not answer costs its
// timeout alone.
func (r *changeRun) gather(m cluster.Membership) cluster.ChangeFacts {
	f := cluster.ChangeFacts{Membership: m, This: r.loc.This, Keepers: map[int]cluster.KeeperFact{}, Replicas: map[string]cluster.ReplicaFact{}, Now: r.opt.Now(), Force: r.opt.Force, Seen: map[string]time.Time{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, k := range m.Keepers() {
		wg.Add(1)
		go func(k cluster.Node) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			defer cancel()
			info, err := r.probe(ctx, r.loc.KeeperClientAddr(k))
			fact := cluster.KeeperFact{State: info.State, Answering: err == nil && info.InQuorum()}
			if err != nil {
				fact.Error = err.Error()
			}
			mu.Lock()
			f.Keepers[k.KeeperID] = fact
			mu.Unlock()
		}(k)
	}
	for _, n := range m.With(cluster.RoleEngine) {
		wg.Add(1)
		go func(n cluster.Node) {
			defer wg.Done()
			fact := r.replicaFact(n)
			mu.Lock()
			f.Replicas[n.Name] = fact
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	if node, valid, err := (&cluster.Lease{Store: r.st}).Holder(); err == nil && valid {
		f.Leader = node
	}
	if round, _, err := cluster.ReadUpgradeRound(r.st); err == nil {
		f.Round = round
	}
	if j, _, err := readJournal(r.st); err == nil {
		f.RebalanceFrom = map[string]int{}
		for h, e := range j {
			f.Rebalancing = append(f.Rebalancing, h)
			f.RebalanceFrom[h] = e.From
		}
		sort.Strings(f.Rebalancing)
	}
	for name, v := range ClusterVersions(r.ctx, r.client, r.st) {
		if !v.Seen.IsZero() {
			f.Seen[name] = v.Seen
		}
	}
	return f
}

// replicaFact asks one node's ClickHouse how it is: a data node's events
// replica, any other node's answer.
func (r *changeRun) replicaFact(n cluster.Node) cluster.ReplicaFact {
	// A ClickHouse that is busy for the moment (its concurrent queries
	// at the profile's cap, as a small one is after a restart) is asked
	// twice more before it counts as not answering.
	var fact cluster.ReplicaFact
	for attempt := 0; attempt < 3; attempt++ {
		if fact = r.replicaFactOnce(n); fact.Answering || !strings.Contains(fact.Error, "TOO_MANY_SIMULTANEOUS_QUERIES") {
			return fact
		}
		select {
		case <-r.ctx.Done():
			return fact
		case <-time.After(time.Second):
		}
	}
	return fact
}

func (r *changeRun) replicaFactOnce(n cluster.Node) cluster.ReplicaFact {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	c, err := r.open(n, n.Addr)
	if err != nil {
		return cluster.ReplicaFact{Error: err.Error()}
	}
	if !n.Has(cluster.RoleData) {
		if _, err := c.Ping(ctx); err != nil {
			return cluster.ReplicaFact{Error: shortErr(err)}
		}
		return cluster.ReplicaFact{Answering: true}
	}
	rs, ok, err := ReadReplica(ctx, c, ClickHouseDatabase, "events")
	switch {
	case err != nil:
		return cluster.ReplicaFact{Error: shortErr(err)}
	case !ok:
		return cluster.ReplicaFact{Answering: true, ReadOnly: true, Error: "the events table is not replicated"}
	}
	return cluster.ReplicaFact{Answering: true, ReadOnly: rs.ReadOnly, Delay: int(rs.Delay)}
}

// shortErr is an error's first line, for a fact shown on the page.
func shortErr(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// update reads, changes and writes the membership with the store's
// version check, tries again on a conflict, and brings this node's files
// to it at once (its reconciler would within ten seconds).
func (r *changeRun) update(fn func(m *cluster.Membership) error) (cluster.Membership, error) {
	for attempt := 0; ; attempt++ {
		m, version, err := readMembership(r.st, r.loc.ID)
		if err != nil {
			return m, err
		}
		if err := fn(&m); err != nil {
			return m, err
		}
		data, err := m.Marshal()
		if err != nil {
			return m, err
		}
		if _, err := r.st.Write(cluster.Document, data, version); errors.Is(err, state.ErrConflict) && attempt < 5 {
			continue
		} else if err != nil {
			return m, fmt.Errorf("writing %s: %w", cluster.Document, err)
		}
		if m.Node(r.loc.This) != nil && !r.noApply {
			r.applyHere(m)
		}
		return m, nil
	}
}

// applyHere brings this node's files to m and has ClickHouse reload
// them; a failure is said and left to the reconciler, which tries again.
func (r *changeRun) applyHere(m cluster.Membership) {
	// The files' own lines (each write, the copy in Keeper) stay out of
	// the change's output; what changed is said in one line.
	quiet := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: r.sys.Rehearsal}
	changed, err := ApplyMembership(r.p, quiet, m)
	if err != nil {
		r.note("this node's files not brought to the membership yet (its engine tries again within ten seconds): %v", err)
		return
	}
	if len(changed) > 0 {
		r.sys.Log.Infof("this node: %s", strings.Join(changed, "; "))
	}
	if r.sys.Rehearsal {
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	if err := r.client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
		r.note("SYSTEM RELOAD CONFIG on this node: %v (ClickHouse reloads its files on its own within a minute)", err)
	}
}

// target is the node changed, as the membership has it now.
func (r *changeRun) target() (cluster.Node, error) {
	m, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return cluster.Node{}, err
	}
	n := m.Node(r.opt.Node)
	if n == nil {
		return cluster.Node{}, fmt.Errorf("node %s left the membership meanwhile", r.opt.Node)
	}
	return *n, nil
}

// engineNodes are the nodes with a ClickHouse to look at (data and
// ingest), with clients, skipping the ones that do not answer.
func (r *changeRun) engineNodes(m cluster.Membership) map[string]*ch.Client {
	out := map[string]*ch.Client{}
	for _, n := range m.With(cluster.RoleEngine) {
		if fact, ok := r.facts.Replicas[n.Name]; ok && !fact.Answering {
			continue
		}
		c, err := r.open(n, n.Addr)
		if err != nil {
			continue
		}
		out[n.Name] = c
	}
	return out
}

// waitListed waits until every node that answers lists addr among the
// cluster's replicas in system.clusters (want true) or no longer does.
func (r *changeRun) waitListed(m cluster.Membership, addr string, want bool) {
	clients := r.engineNodes(m)
	names := make([]string, 0, len(clients))
	for n := range clients {
		names = append(names, n)
	}
	sort.Strings(names)
	var behind []string
	err := r.waitFor("every node's cluster.xml", func() (bool, error) {
		behind = behind[:0]
		for _, name := range names {
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
			res, err := clients[name].Query(ctx, fmt.Sprintf("SELECT count() FROM system.clusters WHERE cluster = '%s' AND host_name = '%s'", ClusterName, addr))
			cancel()
			if err != nil {
				behind = append(behind, name+" (not answering)")
				continue
			}
			listed := len(res.Rows) > 0 && toInt(res.Rows[0][0]) > 0
			if listed != want {
				behind = append(behind, name)
			}
		}
		if len(behind) == 0 {
			return true, nil
		}
		return false, fmt.Errorf("still behind: %s", strings.Join(behind, ", "))
	})
	if err != nil {
		r.note("%v; those nodes take the membership when their engines next look", err)
		return
	}
	r.sys.Log.Infof("every node that answers (%s) has the new list", strings.Join(names, ", "))
}

// sharedTables are the replicated tables on c whose replicas include
// node: the ones another replica must hold everything of before node
// goes.
func sharedTables(ctx context.Context, c *ch.Client, node string) ([][2]string, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT database, table FROM system.replicas WHERE has(mapKeys(replica_is_active), '%s') ORDER BY database, table", node))
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, row := range res.Rows {
		out = append(out, [2]string{fmt.Sprint(row[0]), fmt.Sprint(row[1])})
	}
	return out, nil
}

// syncTwins waits until the target's shard's other replicas in service
// hold everything the target holds: SYSTEM SYNC REPLICA on each for every
// table they share with it, then, when the target answers, its events
// counted against theirs (they hold at least as many: since the drain
// every insert reaches them first).
func (r *changeRun) syncTwins(t cluster.Node, m cluster.Membership) error {
	var tc *ch.Client
	if r.facts.Replicas[t.Name].Answering {
		if c, err := r.open(t, t.Addr); err == nil {
			tc = c
		}
	}
	for _, y := range m.ShardNodes(t.Shard) {
		if y.Name == t.Name || y.IsDrained() || !r.facts.Replicas[y.Name].Fit() {
			continue
		}
		yc, err := r.open(y, y.Addr)
		if err != nil {
			return fmt.Errorf("node %s: %w", y.Name, err)
		}
		ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
		tables, err := sharedTables(ctx, yc, t.Name)
		cancel()
		if err != nil {
			return fmt.Errorf("node %s's replicated tables: %w", y.Name, err)
		}
		for _, tb := range tables {
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Minute)
			start := time.Now()
			err := yc.Exec(ctx, fmt.Sprintf("SYSTEM SYNC REPLICA `%s`.`%s`", tb[0], tb[1]))
			cancel()
			if err != nil {
				return fmt.Errorf("SYSTEM SYNC REPLICA %s.%s on %s: %w", tb[0], tb[1], y.Name, err)
			}
			r.sys.Log.Infof("%s: %s.%s in step (%s)", y.Name, tb[0], tb[1], time.Since(start).Round(time.Millisecond))
		}
		if tc == nil {
			continue
		}
		count := func(c *ch.Client) (int64, error) {
			ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
			defer cancel()
			res, err := c.Query(ctx, fmt.Sprintf("SELECT count() FROM `%s`.`events`", ClickHouseDatabase))
			if err != nil {
				return 0, err
			}
			if len(res.Rows) == 0 {
				return 0, errors.New("no count")
			}
			return toInt(res.Rows[0][0]), nil
		}
		var have, theirs int64
		err = r.waitFor(fmt.Sprintf("%s holding %s's events", y.Name, t.Name), func() (bool, error) {
			var err error
			if have, err = count(tc); err != nil {
				return false, fmt.Errorf("counting on %s: %w", t.Name, err)
			}
			if theirs, err = count(yc); err != nil {
				return false, fmt.Errorf("counting on %s: %w", y.Name, err)
			}
			if theirs >= have {
				return true, nil
			}
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Minute)
			_ = yc.Exec(ctx, fmt.Sprintf("SYSTEM SYNC REPLICA `%s`.`events`", ClickHouseDatabase)) // best effort: the next count says whether it caught up
			cancel()
			return false, fmt.Errorf("%s holds %d events, %s %d", y.Name, theirs, t.Name, have)
		})
		if err != nil {
			return fmt.Errorf("%w; nothing was removed: look at system.replication_queue on %s", err, y.Name)
		}
		r.sys.Log.Infof("%s holds %d events, %s %d: nothing is left on %s alone", y.Name, theirs, t.Name, have, t.Name)
	}
	return nil
}

// replicaPaths are the Keeper paths of the replicated tables c holds.
func replicaPaths(ctx context.Context, c *ch.Client) ([]string, error) {
	res, err := c.Query(ctx, "SELECT DISTINCT zookeeper_path FROM system.replicas ORDER BY zookeeper_path")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, row := range res.Rows {
		out = append(out, fmt.Sprint(row[0]))
	}
	return out, nil
}

// retireReplicas takes the node's replicas out of Keeper: when it
// answers, its replicated tables are detached on it first (their parts
// stay on its disk), so no replica of it is active; then, from this
// node, SYSTEM DROP REPLICA for every path it is registered under.
func (r *changeRun) retireReplicas(t cluster.Node) error {
	paths := map[string]bool{}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	if here, err := replicaPaths(ctx, r.client); err == nil {
		for _, s := range here {
			paths[s] = true
		}
	} else {
		return fmt.Errorf("this node's replicated tables: %w", err)
	}
	if t.Has(cluster.RoleData) {
		paths[fmt.Sprintf("/clickhouse/tables/%d/%s/events", t.Shard, ClickHouseDatabase)] = true
	}
	if r.facts.Replicas[t.Name].Answering {
		tc, err := r.open(t, t.Addr)
		if err != nil {
			return fmt.Errorf("node %s: %w", t.Name, err)
		}
		res, err := tc.Query(ctx, "SELECT database, table, zookeeper_path FROM system.replicas ORDER BY database, table")
		if err != nil {
			return fmt.Errorf("node %s's replicated tables: %w", t.Name, err)
		}
		for _, row := range res.Rows {
			db, table, path := fmt.Sprint(row[0]), fmt.Sprint(row[1]), fmt.Sprint(row[2])
			paths[path] = true
			dctx, dcancel := context.WithTimeout(r.ctx, 2*time.Minute)
			err := tc.Exec(dctx, fmt.Sprintf("DETACH TABLE `%s`.`%s` PERMANENTLY", db, table))
			dcancel()
			if err != nil {
				return fmt.Errorf("DETACH TABLE %s.%s on %s: %w", db, table, t.Name, err)
			}
			r.sys.Log.Infof("%s: %s.%s detached (its parts stay on the node's disk)", t.Name, db, table)
		}
	}
	list := make([]string, 0, len(paths))
	for s := range paths {
		list = append(list, s)
	}
	sort.Strings(list)
	dropped := 0
	for _, path := range list {
		res, err := r.client.Query(ctx, fmt.Sprintf("SELECT count() FROM system.zookeeper WHERE path = '%s/replicas' AND name = '%s'", path, t.Name))
		if err != nil {
			if strings.Contains(err.Error(), "No node") || strings.Contains(err.Error(), "NO_NODE") {
				continue
			}
			return fmt.Errorf("reading %s in Keeper: %w", path, err)
		}
		if len(res.Rows) == 0 || toInt(res.Rows[0][0]) == 0 {
			continue
		}
		err = r.waitFor(fmt.Sprintf("dropping %s's replica of %s", t.Name, path), func() (bool, error) {
			dctx, dcancel := context.WithTimeout(r.ctx, time.Minute)
			defer dcancel()
			err := r.client.Exec(dctx, fmt.Sprintf("SYSTEM DROP REPLICA '%s' FROM ZKPATH '%s'", t.Name, path))
			return err == nil, err
		})
		if err != nil {
			if strings.Contains(err.Error(), "active") {
				return fmt.Errorf("%w: %s's replica is still active, so its ClickHouse still runs and was not reached; stop it there (`sudo systemctl stop logline-clickhouse` on %s) and run the removal again", err, t.Name, t.Name)
			}
			return err
		}
		dropped++
		r.sys.Log.Infof("%s: %s's replica record dropped", path, t.Name)
	}
	r.sys.Log.Infof("%d replica record(s) of %s dropped from Keeper", dropped, t.Name)
	return nil
}

// quorumHost is a Keeper in the quorum other than the one named, the
// leader first.
func (r *changeRun) quorumHost(not int) (string, error) {
	m, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return "", err
	}
	var hosts []string
	for _, k := range m.Keepers() {
		if k.KeeperID == not {
			continue
		}
		fact := r.facts.Keepers[k.KeeperID]
		if !fact.Answering {
			continue
		}
		if fact.State == "leader" {
			hosts = append([]string{k.Addr}, hosts...)
		} else {
			hosts = append(hosts, k.Addr)
		}
	}
	if len(hosts) == 0 {
		return "", fmt.Errorf("no Keeper but %d answers", not)
	}
	return hosts[0], nil
}

// keeperConfig is the Raft configuration a Keeper reports.
func (r *changeRun) keeperConfig(host string) (string, error) {
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	out, err := r.keeper(ctx, host, "get /keeper/config")
	if err != nil {
		return "", err
	}
	return out, nil
}

// serverLine finds Keeper id's line in a configuration: its endpoint,
// "" when the id is not there.
func serverLine(config string, id int) string {
	prefix := "server." + strconv.Itoa(id) + "="
	for _, line := range strings.Split(config, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, prefix) {
			endpoint, _, _ := strings.Cut(strings.TrimPrefix(line, prefix), ";")
			return endpoint
		}
	}
	return ""
}

// keeperRemove takes Keeper id out of the quorum through another Keeper
// and waits until every Keeper that stays reports a configuration
// without it.
func (r *changeRun) keeperRemove(t cluster.Node) error {
	host, err := r.quorumHost(t.KeeperID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
	out, err := r.keeper(ctx, host, fmt.Sprintf("reconfig remove \"%d\"", t.KeeperID))
	cancel()
	if err != nil {
		return fmt.Errorf("reconfig remove %d through the Keeper at %s: %w", t.KeeperID, host, err)
	}
	if strings.Contains(strings.ToLower(out), "error") {
		return fmt.Errorf("reconfig remove %d through the Keeper at %s: %s", t.KeeperID, host, strings.TrimSpace(out))
	}
	r.sys.Log.Infof("Keeper %d taken out of the quorum through the Keeper at %s", t.KeeperID, host)
	return r.waitKeepers(t.KeeperID, "")
}

// waitKeepers waits until every Keeper but id that answers reports id at
// endpoint in its configuration ("" for not at all).
func (r *changeRun) waitKeepers(id int, endpoint string) error {
	m, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return err
	}
	var hosts []string
	for _, k := range m.Keepers() {
		if k.KeeperID != id && r.facts.Keepers[k.KeeperID].Answering {
			hosts = append(hosts, fmt.Sprintf("%d=%s", k.KeeperID, k.Addr))
		}
	}
	return r.waitFor("the Keepers' configuration", func() (bool, error) {
		for _, h := range hosts {
			kid, addr, _ := strings.Cut(h, "=")
			conf, err := r.keeperConfig(addr)
			if err != nil {
				return false, fmt.Errorf("Keeper %s: %w", kid, err)
			}
			if got := serverLine(conf, id); got != endpoint {
				if endpoint == "" {
					return false, fmt.Errorf("Keeper %s still lists %d at %s", kid, id, got)
				}
				return false, fmt.Errorf("Keeper %s lists %d at %q", kid, id, got)
			}
		}
		r.sys.Log.Infof("Keepers %s agree", strings.Join(hosts, ", "))
		return true, nil
	})
}

// recordsGone removes the node's version records: the store's and, for
// a witness, the one in Keeper the engines copy in.
func (r *changeRun) recordsGone(t cluster.Node) {
	if err := r.st.Remove(cluster.NodeDocument(t.Name)); err != nil && !errors.Is(err, state.ErrNotFound) {
		r.note("%s not removed: %v", cluster.NodeDocument(t.Name), err)
	}
	if t.Has(cluster.RoleWitness) {
		if host, err := r.quorumHost(t.KeeperID); err == nil {
			ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
			defer cancel()
			if _, err := r.keeper(ctx, host, "rm "+KeeperNodesPath+"/"+t.Name); err != nil && !errors.Is(err, errKeeperNoNode) {
				r.note("%s/%s not removed from Keeper: %v", KeeperNodesPath, t.Name, err)
			}
		}
	}
}

// drain marks the target drained (unless it is), waits until every node
// has the shard's list without it and its twins hold what it holds.
// alone says the drain is the whole change (its steps are the plan's).
func (r *changeRun) drain(alone bool) error {
	t, err := r.target()
	if err != nil {
		return err
	}
	if t.IsDrained() {
		if !alone {
			r.next("Drained already")
			r.sys.Log.Infof("%s is drained since %s", t.Name, t.Drained.UTC().Format("2006-01-02 15:04 UTC"))
			r.next("The shard's other replicas take everything it holds")
			m, _, err := readMembership(r.st, r.loc.ID)
			if err != nil {
				return err
			}
			return r.syncTwins(t, m)
		}
		return nil
	}
	r.next("Drain " + t.Name)
	m, err := r.update(func(m *cluster.Membership) error {
		n := m.Node(t.Name)
		if n == nil {
			return fmt.Errorf("node %s left the membership meanwhile", t.Name)
		}
		n.Drained = r.opt.Now().UTC()
		return nil
	})
	if err != nil {
		return err
	}
	r.sys.Log.Infof("%s is drained in the membership; every node's engine takes it within %s", t.Name, cluster.ReconcileEvery)
	r.next("Every node's cluster.xml without " + t.Name)
	r.waitListed(m, t.Addr, false)
	r.next("The shard's other replicas take everything it holds")
	if !r.facts.Replicas[t.Name].Answering {
		r.sys.Log.Infof("%s does not answer: nothing to compare", t.Name)
	} else if err := r.syncTwins(t, m); err != nil {
		return err
	}
	if alone {
		r.next("It stays a replica")
		r.sys.Log.Infof("%s keeps replicating and its Keeper keeps its vote; `logline cluster remove %s` or `logline cluster undrain %s` next", t.Name, t.Name, t.Name)
		r.next("Recorded")
	}
	return nil
}

func (r *changeRun) undrain() error {
	t, err := r.target()
	if err != nil {
		return err
	}
	r.next("Return " + t.Name + " to service")
	m, err := r.update(func(m *cluster.Membership) error {
		n := m.Node(t.Name)
		if n == nil {
			return fmt.Errorf("node %s left the membership meanwhile", t.Name)
		}
		n.Drained = time.Time{}
		return nil
	})
	if err != nil {
		return err
	}
	r.waitListed(m, t.Addr, true)
	r.next("Recorded")
	return nil
}

func (r *changeRun) remove() error {
	t, err := r.target()
	if err != nil {
		return err
	}
	if t.Has(cluster.RoleData) {
		if err := r.drain(false); err != nil {
			return err
		}
	}
	if !t.Has(cluster.RoleWitness) {
		r.next("Retire " + t.Name + "'s replicas")
		if err := r.retireReplicas(t); err != nil {
			return err
		}
	}
	if t.KeeperID != 0 {
		r.next(fmt.Sprintf("Keeper %d out of the quorum", t.KeeperID))
		if err := r.keeperRemove(t); err != nil {
			return err
		}
	}
	r.next("Remove " + t.Name + " from the membership")
	m, err := r.update(func(m *cluster.Membership) error { return m.Remove(t.Name) })
	if err != nil {
		return err
	}
	r.recordsGone(t)
	r.sys.Log.Infof("%s is out of the membership: %d node(s) left, %d Keeper(s); every node's engine takes it within %s", t.Name, len(m.Nodes), len(m.Keepers()), cluster.ReconcileEvery)
	r.next("Recorded")
	return nil
}

// localFirst is the start of a set-address run on the node itself: when
// its ClickHouse does not answer (the old address is gone, so it cannot
// listen there), the node's own files are written for the new address
// beside the old one and ClickHouse is restarted on them.
func (r *changeRun) localFirst() error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	_, err := r.client.Ping(ctx)
	cancel()
	if err == nil || r.sys.Rehearsal {
		return nil
	}
	ip := net.ParseIP(strings.TrimSpace(r.opt.Addr))
	if ip == nil {
		return fmt.Errorf("%q is not an IP address", r.opt.Addr)
	}
	r.sys.Log.Step("This node's ClickHouse does not answer: its files first")
	m := r.loc.Membership
	self := m.Node(r.loc.This)
	self.Moving = ip.String()
	if _, err := ApplyMembership(r.p, r.sys, m); err != nil {
		return fmt.Errorf("this node's files for %s: %w", ip, err)
	}
	r.loc.Membership = m
	rctx, rcancel := context.WithTimeout(r.ctx, 3*time.Minute)
	defer rcancel()
	if err := restartLocalClickHouse(rctx, r.sys); err != nil {
		return err
	}
	r.sys.Log.Infof("ClickHouse runs on the files for %s; the change goes on through the store", ip)
	return nil
}

// checkAt waits until the node answers at addr as itself: its ClickHouse
// over TLS with the cluster's CA (the certificate must name addr) naming
// its own replica, and a Keeper's Raft port.
func (r *changeRun) checkAt(t cluster.Node, addr string) error {
	return r.waitFor(fmt.Sprintf("%s at %s", t.Name, addr), func() (bool, error) {
		c, err := r.open(t, addr)
		if err != nil {
			return false, err
		}
		ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		defer cancel()
		res, err := c.Query(ctx, "SELECT getMacro('replica')")
		if err != nil {
			return false, fmt.Errorf("ClickHouse over TLS: %s", shortErr(err))
		}
		if len(res.Rows) == 0 || fmt.Sprint(res.Rows[0][0]) != t.Name {
			got := ""
			if len(res.Rows) > 0 {
				got = fmt.Sprint(res.Rows[0][0])
			}
			return false, fmt.Errorf("the ClickHouse at %s is node %q, not %s", addr, got, t.Name)
		}
		if t.KeeperID != 0 {
			if err := r.dial(ctx, net.JoinHostPort(addr, strconv.Itoa(cluster.KeeperRaftPort))); err != nil {
				return false, fmt.Errorf("Keeper's Raft port: %w", err)
			}
		}
		return true, nil
	})
}

// registeredAt waits until the node's replicas say addr in Keeper.
func (r *changeRun) registeredAt(t cluster.Node, addr string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	paths, err := replicaPaths(ctx, r.client)
	cancel()
	if err != nil {
		return err
	}
	if t.Has(cluster.RoleData) {
		paths = append(paths, fmt.Sprintf("/clickhouse/tables/%d/%s/events", t.Shard, ClickHouseDatabase))
	}
	return r.waitFor(fmt.Sprintf("%s's replicas at %s in Keeper", t.Name, addr), func() (bool, error) {
		seen := 0
		for _, path := range paths {
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
			res, err := r.client.Query(ctx, fmt.Sprintf("SELECT value FROM system.zookeeper WHERE path = '%s/replicas/%s' AND name = 'host'", path, t.Name))
			cancel()
			if err != nil || len(res.Rows) == 0 {
				continue
			}
			seen++
			if !strings.Contains(fmt.Sprint(res.Rows[0][0]), "host: "+addr+"\n") {
				return false, fmt.Errorf("%s/replicas/%s still says %s", path, t.Name, firstLine(fmt.Sprint(res.Rows[0][0])))
			}
		}
		if seen == 0 {
			return false, errors.New("no replica of it found in Keeper")
		}
		return true, nil
	})
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func (r *changeRun) setAddress() error {
	t, err := r.target()
	if err != nil {
		return err
	}
	newAddr := r.plan.NewAddr
	if t.Moving != newAddr {
		r.next(fmt.Sprintf("Mark %s as moving to %s", t.Name, newAddr))
		if _, err := r.update(func(m *cluster.Membership) error {
			n := m.Node(t.Name)
			if n == nil {
				return fmt.Errorf("node %s left the membership meanwhile", t.Name)
			}
			n.Moving = newAddr
			return nil
		}); err != nil {
			return err
		}
	} else {
		r.next(fmt.Sprintf("%s is moving to %s already", t.Name, newAddr))
	}
	r.next(fmt.Sprintf("%s answers at %s", t.Name, newAddr))
	if err := r.checkAt(t, newAddr); err != nil {
		// Taken back: the node keeps its address and nothing else moved.
		if _, uerr := r.update(func(m *cluster.Membership) error {
			if n := m.Node(t.Name); n != nil {
				n.Moving = ""
			}
			return nil
		}); uerr != nil {
			return fmt.Errorf("%w; and taking the mark back: %v", err, uerr)
		}
		return fmt.Errorf("%w; the mark is taken back and %s keeps %s. Give %s the address %s first (and keep its engine running), or run `sudo logline cluster set-address %s %s` on %s itself", err, t.Name, t.Addr, t.Name, newAddr, t.Name, newAddr, t.Name)
	}
	r.sys.Log.Infof("%s answers at %s over TLS as itself", t.Name, newAddr)
	if t.KeeperID != 0 {
		r.next(fmt.Sprintf("Keeper %d to %s", t.KeeperID, newAddr))
		if err := r.keeperMove(t, newAddr); err != nil {
			return err
		}
	}
	r.next(fmt.Sprintf("%s's address is %s in the membership", t.Name, newAddr))
	if _, err := r.update(func(m *cluster.Membership) error {
		n := m.Node(t.Name)
		if n == nil {
			return fmt.Errorf("node %s left the membership meanwhile", t.Name)
		}
		n.Addr, n.Moving = newAddr, ""
		return nil
	}); err != nil {
		return err
	}
	r.next(fmt.Sprintf("%s's ClickHouse restarts on %s", t.Name, newAddr))
	if t.Name != r.loc.This {
		r.sys.Log.Infof("%s's engine rewrites its files and restarts its ClickHouse within %s", t.Name, cluster.ReconcileEvery)
	}
	r.next(fmt.Sprintf("%s's replicas registered at %s", t.Name, newAddr))
	if err := r.registeredAt(t, newAddr); err != nil {
		r.note("%v: the membership says %s; when %s's engine has not restarted its ClickHouse, `sudo systemctl restart logline-clickhouse` there", err, newAddr, t.Name)
	} else {
		r.sys.Log.Infof("%s's replicas are registered at %s", t.Name, newAddr)
	}
	r.next("Recorded")
	return nil
}

// keeperMove puts Keeper id at the new address: reconfig remove, then
// reconfig add with the same id, through another Keeper, waiting until
// the configuration says so and the Keeper follows again.
func (r *changeRun) keeperMove(t cluster.Node, newAddr string) error {
	host, err := r.quorumHost(t.KeeperID)
	if err != nil {
		return err
	}
	spec := fmt.Sprintf("server.%d=%s:%d", t.KeeperID, newAddr, cluster.KeeperRaftPort)
	conf, err := r.keeperConfig(host)
	if err != nil {
		return err
	}
	if serverLine(conf, t.KeeperID) != net.JoinHostPort(newAddr, strconv.Itoa(cluster.KeeperRaftPort)) {
		for _, q := range []string{fmt.Sprintf("reconfig remove \"%d\"", t.KeeperID), "reconfig add \"" + spec + "\""} {
			if strings.HasPrefix(q, "reconfig remove") && serverLine(conf, t.KeeperID) == "" {
				continue // a run that stopped between the two
			}
			ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
			out, err := r.keeper(ctx, host, q)
			cancel()
			if err != nil {
				return fmt.Errorf("%s through the Keeper at %s: %w", q, host, err)
			}
			if strings.Contains(strings.ToLower(out), "error") {
				return fmt.Errorf("%s through the Keeper at %s: %s", q, host, strings.TrimSpace(out))
			}
			r.sys.Log.Infof("%s through the Keeper at %s", q, host)
		}
	}
	if err := r.waitKeepers(t.KeeperID, net.JoinHostPort(newAddr, strconv.Itoa(cluster.KeeperRaftPort))); err != nil {
		return err
	}
	// The leader counts it among its followers again.
	keepers := len(r.facts.Membership.Keepers())
	return r.waitFor(fmt.Sprintf("Keeper %d following", t.KeeperID), func() (bool, error) {
		for _, k := range r.facts.Membership.Keepers() {
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			info, err := r.probe(ctx, r.loc.KeeperClientAddr(k))
			cancel()
			if err != nil || info.State != "leader" {
				continue
			}
			if info.SyncedFollowers >= keepers-1 {
				r.sys.Log.Infof("Keeper %d follows at %s: %d of %d followers in sync", t.KeeperID, newAddr, info.SyncedFollowers, info.Followers)
				return true, nil
			}
			return false, fmt.Errorf("the leader has %d of %d followers in sync", info.SyncedFollowers, keepers-1)
		}
		return false, errors.New("no leader answers")
	})
}

// DataNodeClientAt is DataNodeClient at another address than the node's
// own: a set-address checks the node answers at its new one.
func DataNodeClientAt(p Paths, n cluster.Node, addr string) (*ch.Client, error) {
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return nil, err
	}
	if err := openPasswords(p, MasterKey(p), &st); err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(p.CACert())
	if err != nil {
		return nil, fmt.Errorf("CA certificate: %w", err)
	}
	u := url.URL{Scheme: "https", User: url.UserPassword(ClickHouseDBUser, st.CHPassword), Host: net.JoinHostPort(addr, strconv.Itoa(cluster.HTTPSPort))}
	c, err := ch.Open(u.String(), "")
	if err != nil {
		return nil, err
	}
	if c, err = c.WithCA(ca); err != nil {
		return nil, err
	}
	return c.WithClientCert(RootClientCert(p)), nil
}
