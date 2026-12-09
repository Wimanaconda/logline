// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
)

// An upgrade on a cluster node (docs/CLUSTER.md, "Upgrading a cluster";
// docs/decisions/CLUSTER-UPGRADE.md, D234-5 to D234-8) looks at the other
// nodes before it touches this one: every Keeper in the quorum and every
// other replica fit, another fit replica in this node's shard, two
// versions in the cluster at most and one minor apart, the order (the
// witness first, the leader last among the data nodes, the ingest nodes
// after them), no join reserved and no rebalance running. The first
// upgrade of a round records it in cluster/upgrade.json; each node
// records itself there when it is done, and the shard's pre-upgrade
// backup of the events table is taken once, by the first node of the
// shard to upgrade; the last node closes the round.

// clusterFacts is what the refusals are judged on, gathered on the node
// (gatherClusterFacts) or made up by a test.
type clusterFacts struct {
	Loc      cluster.Local
	Versions map[string]cluster.NodeVersions // by node name; a node without a record is absent
	// Keepers is each Keeper node's state: "" in the quorum, else why not.
	Keepers map[string]string
	// Replicas is each data node's events replica: "" fit, else why not.
	Replicas  map[string]string
	Leader    string   // the engine that holds the lease, "" when none
	Rebalance []string // the hosts a rebalance is moving
	Round     *cluster.UpgradeRound
	Now       time.Time
}

// clusterRefusals is the cluster part of the compatibility report for an
// upgrade of this node from the installed version to target: each check
// says what it saw; a Fail is a refusal, with the way round in its fix.
// --force turns the refusals it may pass (a shard with one replica, the
// order) into warnings, as it passes a downgrade.
func clusterRefusals(f clusterFacts, from, target string, force bool) health.Report {
	var r health.Report
	self := f.Loc.Self()
	if self == nil {
		r.Add("cluster", health.Fail, "cluster.json does not say which node this host is", "check /etc/logline/cluster.json")
		return r
	}
	refuse := func(name, msg, fix string, passable bool) {
		if passable && force {
			r.Add(name, health.Warn, msg+"; going ahead with --force", "")
			return
		}
		r.Add(name, health.Fail, msg, fix)
	}
	versionsOf := func(name string) (cluster.NodeVersions, bool) {
		v, ok := f.Versions[name]
		return v, ok && v.Engine != ""
	}
	// older says whether a node runs something older than target; a node
	// without a record is older (an engine before 1.3.0 writes none).
	older := func(name string) (bool, string) {
		v, ok := versionsOf(name)
		if !ok {
			if n := f.Loc.Node(name); n != nil && n.Has(cluster.RoleWitness) {
				return true, "has no version record (not yet upgraded by a 1.3.0 binary)"
			}
			return true, "has no version record (its engine is before 1.3.0, or not running)"
		}
		c, ok := CompareVersions(v.Engine, target)
		return ok && c < 0, "runs " + v.Engine
	}

	// Whole: every Keeper vote present, every other replica fit.
	var unfit []string
	for _, k := range f.Loc.Keepers() {
		if why := f.Keepers[k.Name]; why != "" {
			unfit = append(unfit, fmt.Sprintf("keeper %d (%s): %s", k.KeeperID, k.Name, why))
		}
	}
	for _, n := range f.Loc.With(cluster.RoleData) {
		if n.Name == self.Name {
			continue
		}
		if why := f.Replicas[n.Name]; why != "" {
			unfit = append(unfit, fmt.Sprintf("node %s: %s", n.Name, why))
		}
	}
	if len(unfit) > 0 {
		refuse("cluster nodes", "the cluster is not whole: "+strings.Join(unfit, "; ")+"; this node's restart would take the shard or the quorum below what survives a failure", "wait, or fix that node; logline cluster status", false)
	} else {
		r.Add("cluster nodes", health.OK, fmt.Sprintf("%d Keepers in the quorum, every other replica fit", len(f.Loc.Keepers())), "")
	}

	// This node's shard keeps a fit replica while this one restarts.
	if self.Has(cluster.RoleData) {
		var others, fit []string
		for _, n := range f.Loc.ShardNodes(self.Shard) {
			if n.Name == self.Name {
				continue
			}
			others = append(others, n.Name)
			if f.Replicas[n.Name] == "" {
				fit = append(fit, n.Name)
			}
		}
		switch {
		case len(others) == 0:
			refuse("cluster shard", fmt.Sprintf("shard %d has no other replica: every search fails and its events wait in the senders' buffers while this node restarts", self.Shard), fmt.Sprintf("give the shard a second replica first (logline cluster bundle --shard %d on a data node, cluster join on a new host), or --force to go ahead with the pause", self.Shard), true)
		case len(fit) == 0:
			refuse("cluster shard", fmt.Sprintf("shard %d's other replica (%s) is not fit: the shard would stop", self.Shard, strings.Join(others, ", ")), "wait, or fix that node; logline cluster status", false)
		default:
			r.Add("cluster shard", health.OK, fmt.Sprintf("shard %d keeps %s while this node restarts", self.Shard, strings.Join(fit, ", ")), "")
		}
	}

	// Two versions at most, one minor apart (D234-4).
	less := func(a, b string) bool {
		c, ok := CompareVersions(a, b)
		if !ok {
			return a < b
		}
		return c < 0
	}
	present := map[string]bool{}
	oldest := from
	for _, n := range f.Loc.Nodes {
		if v, ok := versionsOf(n.Name); ok {
			present[v.Engine] = true
			if less(v.Engine, oldest) {
				oldest = v.Engine
			}
		}
	}
	delete(present, target)
	others := make([]string, 0, len(present))
	for v := range present {
		others = append(others, v)
	}
	sort.Slice(others, func(i, j int) bool { return less(others[i], others[j]) })
	summary := cluster.EngineVersions(f.Loc.Membership, f.Versions, less)
	switch gap := minorGap(oldest, target); {
	case len(others) >= 2:
		msg := fmt.Sprintf("three versions: %s; this binary is %s", summary, target)
		fix := fmt.Sprintf("a cluster holds two versions at most; finish the round to %s first, or roll it back", others[len(others)-1])
		if doubt := unconfirmedRecords(f.Loc, f.Versions, self.Name, f.Now); len(doubt) > 0 {
			msg += "; the count may be stale: " + strings.Join(doubt, "; ")
			fix = "ask again in a minute, once those nodes have reported; if it still counts three versions, " + fix
		}
		refuse("cluster versions", msg, fix, false)
	case gap > 1:
		refuse("cluster versions", fmt.Sprintf("%s to %s skips a minor release; a cluster goes through each minor (%s)", oldest, target, summary), "upgrade every node to the minor release between first", false)
	default:
		r.Add("cluster versions", health.OK, summary+"; this binary is "+target, "")
	}

	// The order: the witness first, the leader last, the ingest nodes
	// after the data nodes (D234-2). One check names every node that
	// should go before this one.
	var before []string
	first := ""
	note := func(name, msg string) {
		before = append(before, msg)
		if first == "" {
			first = name
		}
	}
	switch {
	case self.Has(cluster.RoleData):
		for _, w := range f.Loc.With(cluster.RoleWitness) {
			if is, why := older(w.Name); is {
				note(w.Name, fmt.Sprintf("the witness %s %s: the witness goes first", w.Name, why))
			}
		}
		if f.Leader == self.Name {
			for _, n := range f.Loc.With(cluster.RoleData) {
				if n.Name == self.Name {
					continue
				}
				if is, why := older(n.Name); is {
					note(n.Name, fmt.Sprintf("data node %s %s: this engine leads the cluster and the leader goes last", n.Name, why))
				}
			}
		}
	case self.Has(cluster.RoleIngest):
		for _, n := range f.Loc.With(cluster.RoleData) {
			if is, why := older(n.Name); is {
				note(n.Name, fmt.Sprintf("data node %s %s: the data nodes go before the ingest nodes", n.Name, why))
			}
		}
	}
	if len(before) > 0 {
		refuse("cluster order", "out of order: "+strings.Join(before, "; "), fmt.Sprintf("sudo logline upgrade on %s first; --force when that node is gone for good", first), true)
	} else {
		place := "a data node"
		switch {
		case self.Has(cluster.RoleIngest) && !self.Has(cluster.RoleData):
			place = "an ingest node, after the data nodes"
		case f.Leader == self.Name:
			place = "the leader, last among the data nodes"
		case f.Leader != "":
			place = "a data node; " + f.Leader + " leads and goes last"
		}
		r.Add("cluster order", health.OK, "in order: this is "+place, "")
	}

	// Nothing about to change the membership (D234-3).
	var changes []string
	for _, j := range f.Loc.Joins {
		what := fmt.Sprintf("a bundle for %s (shard %d)", j.Addr, j.Shard)
		if j.Ingest {
			what = fmt.Sprintf("a bundle for %s (an ingest node)", j.Addr)
		}
		changes = append(changes, what+" reserved and not used")
	}
	if len(f.Rebalance) > 0 {
		changes = append(changes, fmt.Sprintf("a rebalance moving %d host(s)", len(f.Rebalance)))
	}
	if len(changes) > 0 {
		refuse("cluster changes", strings.Join(changes, "; ")+": the membership is about to change under the upgrade", "finish or cancel it; logline cluster status lists them", false)
	} else {
		r.Add("cluster changes", health.OK, "no join reserved, no rebalance running", "")
	}

	// The encryption of the cluster's own traffic (D414-27): no restart in
	// the middle of a TLS step, and no engine before the one that knows
	// the TLS fields on a cluster that uses them, since it would render
	// the plain configuration and drop the fields from the membership.
	tlsOn := f.Loc.TLSClients()
	for _, n := range f.Loc.Nodes {
		tlsOn = tlsOn || n.TLS > cluster.TLSPlain
	}
	switch st := f.Loc.TLSStepUnderWay(); {
	case st != nil && f.Now.Sub(st.Started) < cluster.TLSStepStale:
		refuse("cluster tls", fmt.Sprintf("the TLS step %q is under way on %s", st.Name, st.By), "wait for it to finish (logline cluster tls status)", false)
	case tlsOn && !versionAtLeast(target, cluster.MinTLSVersion):
		refuse("cluster tls", fmt.Sprintf("the cluster's own traffic is on TLS (%s), and %s does not know it: it would write the plain configuration back", f.Loc.TLSSummary().Stage, target), "sudo logline cluster tls disable --all on a data node first", false)
	}

	// The round.
	switch {
	case f.Round == nil:
		r.Add("cluster round", health.OK, "no upgrade under way; this node starts the round to "+target, "")
	case f.Round.Target != target && roundRolledBack(f.Round, f.Versions):
		r.Add("cluster round", health.OK, fmt.Sprintf("the upgrade to %s started on %s at %s was rolled back on every node that took it (%s); this node starts the round to %s", f.Round.Target, f.Round.StartedBy, f.Round.Started.Format("2006-01-02 15:04 UTC"), orNone(f.Round.DoneNames()), target), "")
	case f.Round.Target == target:
		r.Add("cluster round", health.OK, fmt.Sprintf("an upgrade to %s under way since %s, started on %s; done: %s", f.Round.Target, f.Round.Started.Format("2006-01-02 15:04 UTC"), f.Round.StartedBy, orNone(f.Round.DoneNames())), "")
	default:
		refuse("cluster round", fmt.Sprintf("an upgrade to %s started on %s at %s is unfinished (done: %s)", f.Round.Target, f.Round.StartedBy, f.Round.Started.Format("2006-01-02 15:04 UTC"), orNone(f.Round.DoneNames())), fmt.Sprintf("finish that round with the %s binary, or roll its nodes back", f.Round.Target), false)
	}
	return r
}

// versionAtLeast says whether v is min or later; a pre-release of min
// ("1.6.0-dev") counts as min. A version that does not compare is taken
// to be later (a build from a branch).
func versionAtLeast(v, min string) bool {
	c, ok := CompareVersions(v, min)
	return !ok || c >= 0
}

// minorGap is how many minor releases b is past a: 0 within a minor, 1
// for the next, more for a skip; a different major counts as many. Two
// versions that do not compare are 0.
func minorGap(a, b string) int {
	pa, oka := versionParts(a)
	pb, okb := versionParts(b)
	if !oka || !okb || len(pa) == 0 || len(pb) == 0 {
		return 0
	}
	for len(pa) < 2 {
		pa = append(pa, 0)
	}
	for len(pb) < 2 {
		pb = append(pb, 0)
	}
	if pa[0] != pb[0] {
		if pb[0] > pa[0] {
			return 99
		}
		return 0
	}
	return pb[1] - pa[1]
}

// gatherClusterFacts asks the cluster what the refusals need: the Keepers
// with mntr, the other data nodes' replicas over TLS, the records and
// the lease from the state store. What cannot be asked reads as not fit
// or absent, and the checks say so.
func gatherClusterFacts(ctx context.Context, p Paths, loc cluster.Local, client *ch.Client, st state.Store, now time.Time) clusterFacts {
	f := clusterFacts{Loc: loc, Keepers: map[string]string{}, Replicas: map[string]string{}, Now: now}
	f.Versions = ClusterVersions(ctx, client, st)
	for _, k := range loc.Keepers() {
		kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := ProbeKeeperAt(kctx, p, loc.KeeperClientAddr(k))
		cancel()
		switch {
		case err != nil:
			f.Keepers[k.Name] = "not answering: " + brief(err)
		case !info.InQuorum():
			f.Keepers[k.Name] = "not in the quorum (" + orDash(info.State) + ")"
		default:
			f.Keepers[k.Name] = ""
		}
	}
	for _, n := range loc.With(cluster.RoleData) {
		c := client
		if n.Name != loc.This {
			var err error
			if c, err = DataNodeClient(p, n); err != nil {
				f.Replicas[n.Name] = brief(err)
				continue
			}
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		rs, replicated, err := ReadReplica(rctx, c, ClickHouseDatabase, "events")
		cancel()
		switch {
		case err != nil:
			f.Replicas[n.Name] = "ClickHouse not answering: " + brief(err)
		case !replicated:
			f.Replicas[n.Name] = "the events table is not replicated"
		case rs.ReadOnly:
			f.Replicas[n.Name] = "replica read-only" + zkNote(rs)
		case !rs.InStep():
			f.Replicas[n.Name] = fmt.Sprintf("replica %d s behind", rs.Delay)
		default:
			f.Replicas[n.Name] = ""
		}
	}
	if node, valid, err := (&cluster.Lease{Store: st}).Holder(); err == nil && valid {
		f.Leader = node
	}
	if j, _, err := readJournal(st); err == nil {
		for host := range j {
			f.Rebalance = append(f.Rebalance, host)
		}
		sort.Strings(f.Rebalance)
	}
	f.Round, _, _ = cluster.ReadUpgradeRound(st) // best effort: an unreadable round reads as none; the write says what is wrong
	return f
}

// roundRolledBack says whether every node the round counts as done now
// records another version than the round's target: each was rolled back,
// so the round has nothing left in it. A rollback before #368 left its
// node in the round, which then refused every later upgrade; this reads
// such a round as over. A round with no node done yet is not over: its
// first node may be upgrading now.
func roundRolledBack(r *cluster.UpgradeRound, versions map[string]cluster.NodeVersions) bool {
	if r == nil || len(r.Nodes) == 0 {
		return false
	}
	for _, n := range r.Nodes {
		v, ok := versions[n.Node]
		if !ok || v.Engine == r.Target {
			return false
		}
	}
	return true
}

// leaveRound takes a rolled-back node out of the round to target: the
// node is no longer on it, so the round counts it as not done, and a
// round with no node left on its target is closed. A round to another
// version, or none, is left alone. Best effort: the rollback has
// happened whatever the store says, and the check reads a round whose
// nodes are all back as over (roundRolledBack).
func leaveRound(st state.Store, node, target string, log *Log) {
	r, _, err := cluster.ReadUpgradeRound(st)
	if err != nil {
		log.Warnf("the cluster's upgrade round not read: %v", err)
		return
	}
	if r == nil || r.Target != target || !r.Done(node) {
		return
	}
	if len(r.Nodes) == 1 {
		if err := cluster.RemoveUpgradeRound(st); err != nil {
			log.Warnf("the upgrade round to %s not closed: %v", target, err)
			return
		}
		log.Infof("the upgrade round to %s is closed: no node is on it any more", target)
		return
	}
	if err := cluster.UpdateUpgradeRound(st, func(r *cluster.UpgradeRound) {
		kept := r.Nodes[:0]
		for _, n := range r.Nodes {
			if n.Node != node {
				kept = append(kept, n)
			}
		}
		r.Nodes = kept
	}); err != nil {
		log.Warnf("this node not taken out of the upgrade round to %s: %v", target, err)
		return
	}
	log.Infof("the upgrade round to %s counts this node as not done", target)
}

// clusterUpgrade is the round's bookkeeping for one node's upgrade.
type clusterUpgrade struct {
	loc  cluster.Local
	st   state.Store
	self cluster.Node
}

// start records the round when this node is its first, and says what it
// found.
func (u *clusterUpgrade) start(target, from, by string, now time.Time) (string, error) {
	r, version, err := cluster.ReadUpgradeRound(u.st)
	if err != nil {
		return "", err
	}
	if r != nil && r.Target == target {
		return fmt.Sprintf("the round to %s started on %s at %s; done: %s", r.Target, r.StartedBy, r.Started.Format("2006-01-02 15:04 UTC"), orNone(r.DoneNames())), nil
	}
	// A round to another version that the checks let through is one
	// every node finished without closing; this one replaces it.
	round := cluster.UpgradeRound{Target: target, From: from, StartedBy: by, Started: now.UTC()}
	if _, err := cluster.WriteUpgradeRound(u.st, round, version); err != nil {
		if r == nil {
			// Another node started the round between the read and the write.
			if again, _, rerr := cluster.ReadUpgradeRound(u.st); rerr == nil && again != nil && again.Target == target {
				return fmt.Sprintf("the round to %s started on %s meanwhile", target, again.StartedBy), nil
			}
		}
		return "", fmt.Errorf("recording the round in %s: %w", cluster.UpgradeDocument, err)
	}
	return fmt.Sprintf("this node starts the round to %s (%s)", target, cluster.UpgradeDocument), nil
}

// covered says whether this node's shard already has its pre-upgrade
// backup in the round, by another node. A nil u (not a cluster node) is
// never covered.
func (u *clusterUpgrade) covered() (cluster.RoundBackup, bool) {
	if u == nil || !u.self.Has(cluster.RoleData) {
		return cluster.RoundBackup{}, false
	}
	r, _, err := cluster.ReadUpgradeRound(u.st)
	if err != nil || r == nil {
		return cluster.RoundBackup{}, false
	}
	b, ok := r.Backup(u.self.Shard)
	return b, ok && b.Node != u.self.Name
}

// recordBackup puts this node's backup of the events table in the round
// as its shard's.
func (u *clusterUpgrade) recordBackup(name string, now time.Time) error {
	return cluster.UpdateUpgradeRound(u.st, func(r *cluster.UpgradeRound) {
		r.SetBackup(u.self.Shard, cluster.RoundBackup{Node: u.self.Name, Name: name, At: now.UTC()})
	})
}

// finish records this node as done and on the target, and closes the
// round when every node is; the message says which.
func (u *clusterUpgrade) finish(ctx context.Context, client *ch.Client, target, from string, now time.Time) (string, error) {
	v := cluster.NodeVersions{Node: u.self.Name, Engine: target, ClickHouse: ClickHouseVersion, Vector: VectorVersion, Roles: u.self.Roles, Seen: now.UTC(), Via: "upgrade"}
	if !u.self.Has(cluster.RoleIngest) {
		v.Vector = ""
	}
	// The install restarted the engine, which records itself when it
	// starts; when it has said target already its own word stays.
	if have, err := cluster.ReadNodeVersions(u.st); err == nil && have[u.self.Name].Via == "engine" && have[u.self.Name].Engine == target {
		v = have[u.self.Name]
	} else if _, err := cluster.WriteNodeVersions(u.st, v); err != nil {
		return "", fmt.Errorf("recording this node's version: %w", err)
	}
	if err := cluster.UpdateUpgradeRound(u.st, func(r *cluster.UpgradeRound) {
		if !r.Done(u.self.Name) {
			r.Nodes = append(r.Nodes, cluster.UpgradedNode{Node: u.self.Name, From: from, At: now.UTC()})
		}
	}); err != nil {
		return "", err
	}
	vs := ClusterVersions(ctx, client, u.st)
	var behind []string
	for _, n := range u.loc.Nodes {
		if have, ok := vs[n.Name]; !ok || have.Engine != target {
			behind = append(behind, n.Name)
		}
	}
	if len(behind) > 0 {
		return fmt.Sprintf("recorded in %s; still to upgrade: %s", cluster.UpgradeDocument, strings.Join(behind, ", ")), nil
	}
	if err := cluster.RemoveUpgradeRound(u.st); err != nil {
		return "", err
	}
	return fmt.Sprintf("every node is on %s; the round is closed", target), nil
}

// rollbackTLSRefusal is the rollback's side of D414-27: going back to an
// engine before the one that knows the TLS fields, on a cluster whose
// own traffic uses them, would write the plain Keeper and ClickHouse
// configuration back on this node and cut it off from the other
// Keepers; and no node restarts in the middle of a TLS step. It names
// the check, what is wrong and the fix, or "" when nothing is.
func rollbackTLSRefusal(loc cluster.Local, to string, now time.Time) (name, msg, fix string) {
	if st := loc.TLSStepUnderWay(); st != nil && now.Sub(st.Started) < cluster.TLSStepStale {
		return "cluster tls", fmt.Sprintf("the TLS step %q is under way on %s", st.Name, st.By), "wait for it to finish (logline cluster tls status)"
	}
	tlsOn := loc.TLSClients()
	for _, n := range loc.Nodes {
		tlsOn = tlsOn || n.TLS > cluster.TLSPlain
	}
	if tlsOn && to != "" && !versionAtLeast(to, cluster.MinTLSVersion) {
		return "cluster tls", fmt.Sprintf("the cluster's own traffic is on TLS (%s), and %s does not know it: the rollback would write the plain configuration back and cut this node off from the other Keepers", loc.TLSSummary().Stage, to), "sudo logline cluster tls disable --all on a data node first, then roll back"
	}
	return "", "", ""
}
