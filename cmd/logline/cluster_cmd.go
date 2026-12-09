// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

// clusterCmd is `logline cluster` (docs/CLUSTER.md): init makes an
// installed single host the first node; bundle writes the file a second
// host joins with; join makes a fresh host a node or a witness; status
// shows the membership and this node's place in it; remove, drain,
// undrain and set-address change a node (cluster_change_cmd.go).
func clusterCmd(args []string) (err error) {
	if len(args) == 0 {
		return usageErr("cluster needs a subcommand: init, bundle, join, add-shard, status, rebalance, remove, remove-shard, drain, undrain, set-address, tls, witness-sync")
	}
	if args[0] == "tls" {
		return clusterTLSCmd(args[1:])
	}
	fs := flag.NewFlagSet("cluster "+args[0], flag.ContinueOnError)
	root := fs.String("root", "/", "install root (a rehearsal writes the files and runs nothing)")
	addr := fs.String("addr", "", "init: this host's private address, the one the other nodes reach it on (join: must agree with the bundle's)")
	forAddr := fs.String("for", "", "bundle: the new host's private address")
	name := fs.String("name", "", "init, join: this node's name (default: the host name's first label)")
	clusterName := fs.String("cluster", "", "init: the cluster's name (default logline)")
	noBackup := fs.Bool("no-backup", false, "init: skip the pre-cluster backup")
	out := fs.String("out", "", "bundle: the file to write (root's, 0600)")
	bundlePath := fs.String("bundle", "", "join: the bundle a data node wrote with `cluster bundle`")
	witness := fs.Bool("witness", false, "join: a Keeper only, the third vote")
	newShard := fs.Bool("new-shard", false, "bundle: reserve the next shard number; the bundle is used with `cluster add-shard`")
	shard := fs.Int("shard", 0, "bundle: the shard the new host joins as a replica (default: this node's)")
	ingest := fs.Bool("ingest", false, "bundle: the new host is an ingest node, which takes events, sends them to the shards and holds none")
	requestID := fs.String("request", "", "witness-upgrade, witness-run: the Cluster page's request id")
	node := fs.String("node", "", "witness-upgrade: the witness")
	step := fs.String("step", "", "witness-upgrade: check, upgrade, rollback-check or rollback")
	relVersion := fs.String("version", "", "witness-upgrade: the release (staged on this node for a check)")
	cancelFor := fs.String("cancel", "", "bundle: cancel the bundle made for this address and not used: its reservation, its admission on every node, its file")
	dryRun := fs.Bool("dry-run", false, "rebalance: list the hosts the hash puts on another shard and move nothing; remove, remove-shard, drain, undrain, set-address, bundle --cancel: print the preview (the steps, the refusals, what to do first) and change nothing")
	jsonOut := fs.Bool("json", false, "remove, remove-shard, drain, undrain, set-address, bundle --cancel: print the preview and the outcome as JSON on standard output")
	force := fs.Bool("force", false, "remove, remove-shard, drain, set-address: go ahead during an upgrade round, or for a node whose engine is gone for good")
	onlyHost := fs.String("host", "", "rebalance: move this host alone")
	profile := fs.String("profile", "auto", "join: the sizing profile, as for install (auto, small, medium, large)")
	yes := fs.Bool("yes", false, "init, join: do not ask before going on")
	acceptLicense := fs.Bool("accept-license", false, "join, add-shard: ignored, there is no agreement to accept since 1.9.0 (goes away in 2.0)")
	positional, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	sys := &install.Sys{Log: stepLog(), Rehearsal: *root != "/"}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	needRoot := func(what string) error {
		if !sys.Rehearsal && os.Geteuid() != 0 {
			return fmt.Errorf("cluster %s %s: run it as root", args[0], what)
		}
		return nil
	}
	switch args[0] {
	case "remove", "drain", "undrain", "set-address", "remove-shard":
		return clusterChangeCmd(ctx, p, sys, args[0], positional, clusterChangeFlags{dryRun: *dryRun, json: *jsonOut, yes: *yes, force: *force}, needRoot)
	case "init":
		if *addr == "" {
			return usageErr("cluster init needs --addr, this host's private address")
		}
		if err := needRoot("changes ClickHouse's configuration and restarts it"); err != nil {
			return err
		}
		if !*yes && !sys.Rehearsal {
			fmt.Fprintf(os.Stderr, "This host becomes the first node of a cluster at %s: a backup is taken first%s, ClickHouse restarts once\n", *addr, map[bool]string{true: " (skipped: --no-backup)", false: ""}[*noBackup])
			fmt.Fprintf(os.Stderr, "and the engine is stopped while the events and state tables are converted to their replicated engines (the data stays).\n")
			if !confirmStderr("Searches pause meanwhile; ingestion buffers. Proceed? [y/N] ") {
				return fmt.Errorf("cancelled")
			}
		}
		sys.Log = &install.Log{Out: os.Stderr}
		sys.Log.Open(p.InstallLog(), "cluster init")
		defer func() { sys.Log.Finish(err) }()
		res, err := install.ClusterInit(ctx, p, sys, install.ClusterInitOptions{Addr: *addr, Name: *name, ClusterName: *clusterName, NoBackup: *noBackup, Actor: actor()})
		if err != nil {
			return err
		}
		fmt.Printf("\nNode %s (%s) is the first node of cluster %s (%s).\n", res.Local.This, *addr, res.Local.Name, res.Local.ID)
		if res.Backup != "" {
			fmt.Printf("  backup first:   %s\n", p.Host(res.Backup))
		}
		if len(res.Converted) > 0 {
			fmt.Printf("  replicated:     %s\n", strings.Join(res.Converted, ", "))
		}
		if res.Migrated {
			fmt.Printf("  state:          moved into ClickHouse, so the next engine shares it\n")
		}
		if sys.Rehearsal {
			fmt.Printf("  (rehearsal under %s: the files are written; nothing was restarted or converted)\n", *root)
		}
		fmt.Printf("\nNext: `logline cluster bundle --for ITS-IP --out FILE` here, then `logline cluster join --bundle FILE` on that fresh second host;\n")
		fmt.Printf("then a witness (`--witness`) on a third, so a node can be down without the other losing its quorum.\n")
		return nil
	case "bundle":
		if *cancelFor != "" {
			if *out != "" || *forAddr != "" || *newShard || *ingest || *shard != 0 {
				return usageErr("cluster bundle --cancel ADDRESS takes no other bundle flag: logline cluster bundle --cancel ADDRESS [--dry-run] [--json] [--yes]")
			}
			return clusterChangeCmd(ctx, p, sys, string(cluster.ActionCancelBundle), []string{*cancelFor}, clusterChangeFlags{dryRun: *dryRun, json: *jsonOut, yes: *yes}, needRoot)
		}
		if *out == "" || *forAddr == "" {
			return usageErr("cluster bundle needs --for, the new host's private address, and --out, the file to write")
		}
		if err := needRoot("reads the master key and the CA key"); err != nil {
			return err
		}
		sys.Log = &install.Log{Out: os.Stderr}
		sys.Log.Open(p.InstallLog(), "cluster bundle")
		defer func() { sys.Log.Finish(err) }()
		b, err := install.ClusterBundle(ctx, p, sys, install.ClusterBundleOptions{Out: *out, Addr: *forAddr, Shard: *shard, NewShard: *newShard, Ingest: *ingest, Actor: actor()})
		if err != nil {
			return err
		}
		exp := b.Made.Add(cluster.JoinTTL)
		if b.Ingest {
			fmt.Printf("\nBundle for cluster %s (%s) written to %s: one join from %s, as an ingest node, good until %s.\n", b.Membership.Name, b.Membership.ID, *out, b.Addr, exp.Format("2006-01-02 15:04 UTC"))
			fmt.Printf("It holds the cluster's master key and CA key. On the new host, as root:\n\n")
			fmt.Printf("  scp %s root@%s:/root/\n", *out, b.Addr)
			fmt.Printf("  logline cluster join --bundle /root/%s   # takes events, holds none, runs no Keeper\n\n", filepathBase(*out))
			fmt.Printf("The join deletes its copy; this node deletes this one once the join is done, cancelled or expired.\n")
			return nil
		}
		if *newShard {
			fmt.Printf("\nBundle for cluster %s (%s) written to %s: one join from %s, as Keeper %d, opening shard %d, good until %s.\n", b.Membership.Name, b.Membership.ID, *out, b.Addr, b.KeeperID, b.Shard, exp.Format("2006-01-02 15:04 UTC"))
			fmt.Printf("It holds the cluster's master key and CA key. On the new host, as root:\n\n")
			fmt.Printf("  scp %s root@%s:/root/\n", *out, b.Addr)
			fmt.Printf("  logline cluster add-shard --bundle /root/%s   # the first replica of shard %d\n\n", filepathBase(*out), b.Shard)
			fmt.Printf("`cluster join` refuses this bundle, since it opens a shard. The join deletes its copy; this node deletes this one once the join is done, cancelled or expired.\n")
			return nil
		}
		fmt.Printf("\nBundle for cluster %s (%s) written to %s: one join from %s, as Keeper %d, a replica of shard %d, good until %s.\n", b.Membership.Name, b.Membership.ID, *out, b.Addr, b.KeeperID, b.Shard, exp.Format("2006-01-02 15:04 UTC"))
		fmt.Printf("It holds the cluster's master key and CA key. On the new host, as root:\n\n")
		fmt.Printf("  scp %s root@%s:/root/\n", *out, b.Addr)
		fmt.Printf("  logline cluster join --bundle /root/%s             # a full node\n", filepathBase(*out))
		fmt.Printf("  logline cluster join --bundle /root/%s --witness   # or a witness\n\n", filepathBase(*out))
		fmt.Printf("The join deletes its copy; this node deletes this one once the join is done, cancelled or expired.\n")
		return nil
	case "join", "add-shard":
		adding := args[0] == "add-shard"
		if *bundlePath == "" {
			if adding {
				return usageErr("cluster add-shard needs --bundle FILE, the file a data node wrote with `cluster bundle --new-shard`")
			}
			return usageErr("cluster join needs --bundle FILE, the file a data node wrote with `cluster bundle`")
		}
		if adding && *witness {
			return usageErr("cluster add-shard makes a data node; a witness joins with `cluster join --witness`")
		}
		data, err := os.ReadFile(*bundlePath)
		if err != nil {
			return err
		}
		b, err := cluster.ParseBundle(data)
		if err != nil {
			return err
		}
		if err := needRoot("installs the node"); err != nil {
			return err
		}
		if !*yes && !sys.Rehearsal {
			switch {
			case *witness:
				fmt.Fprintf(os.Stderr, "This host becomes a witness of cluster %s (%s): the ClickHouse binary is installed and a Keeper runs here, nothing else.\n", b.Membership.Name, b.Membership.ID)
			case b.Ingest:
				fmt.Fprintf(os.Stderr, "This host becomes an ingest node of cluster %s (%s) at %s: Logline is installed here with the cluster's keys and passwords,\n", b.Membership.Name, b.Membership.ID, b.Addr)
				fmt.Fprintf(os.Stderr, "its events table is Distributed over the shards, so what Vector takes in goes to them; it holds no events, runs no Keeper and never leads.\n")
			case adding:
				fmt.Fprintf(os.Stderr, "This host becomes the first node of shard %d of cluster %s (%s) at %s: Logline is installed here with the cluster's keys and passwords,\n", b.Shard, b.Membership.Name, b.Membership.ID, b.Addr)
				fmt.Fprintf(os.Stderr, "its ClickHouse joins the quorum with an events table that starts empty, every node's Distributed table routes a share of the hosts to it\n")
				fmt.Fprintf(os.Stderr, "from then on, and its engine shares the tenant's state. Searches read every shard.\n")
			default:
				fmt.Fprintf(os.Stderr, "This host becomes a node of cluster %s (%s) at %s, a replica of shard %d: Logline is installed here with the cluster's keys and passwords,\n", b.Membership.Name, b.Membership.ID, b.Addr, b.Shard)
				fmt.Fprintf(os.Stderr, "its ClickHouse joins the quorum and replicates the shard's tables, and its engine shares the tenant's state.\n")
			}
			if !confirmStderr("Proceed? [y/N] ") {
				return fmt.Errorf("cancelled")
			}
		}
		sys.Log = &install.Log{Out: os.Stderr}
		if *witness {
			// A full node's install logs its own run; a witness has no
			// other record.
			sys.Log.Open(p.InstallLog(), "cluster join --witness")
			defer func() { sys.Log.Finish(err) }()
		}
		res, err := install.ClusterJoin(ctx, p, sys, install.ClusterJoinOptions{Bundle: b, Addr: *addr, Name: *name, Witness: *witness, NewShard: adding, Profile: *profile, Version: version, Out: os.Stderr, Actor: actor(), AcceptLicense: *acceptLicense})
		if err != nil {
			return err
		}
		removed := false
		if !sys.Rehearsal {
			removed = os.Remove(*bundlePath) == nil
		}
		kind := fmt.Sprintf("a full node, a replica of shard %d, Keeper %d", res.Shard, res.KeeperID)
		switch {
		case *witness:
			kind = fmt.Sprintf("a witness, Keeper %d", res.KeeperID)
		case b.Ingest:
			kind = "an ingest node: its events table routes to the shards"
		case res.NewShard:
			kind = fmt.Sprintf("a full node, the first replica of shard %d, Keeper %d", res.Shard, res.KeeperID)
		}
		fmt.Printf("\nNode %s (%s) is in cluster %s (%s) as %s.\n", res.Local.This, b.Addr, res.Local.Name, res.Local.ID, kind)
		if res.NewShard {
			fmt.Printf("  shards:         %d; every node's %s.%s routes the hosts whose hash picks shard %d here from now, and searches read every shard\n", len(res.Local.Shards()), install.ClickHouseDatabase, schema.DistributedTable, res.Shard)
		}
		if len(res.Tables) > 0 {
			fmt.Printf("  tables:         %s (a replica's parts arrive in the background; `logline cluster status` shows the queue)\n", strings.Join(res.Tables, ", "))
		}
		if removed {
			fmt.Printf("  bundle:         %s deleted; the node that made it deletes its copy (since 1.4.0)\n", *bundlePath)
		}
		if sys.Rehearsal {
			fmt.Printf("  (rehearsal under %s: the files are written; nothing was started)\n", *root)
		}
		if n := len(res.Local.Keepers()); res.Local.Quorum() && n%2 == 0 {
			fmt.Printf("\nThe cluster has %d Keepers, an even count, which tolerates no more failures than %d; a witness on another host makes it odd.\n", n, n-1)
		} else if res.Local.Quorum() {
			fmt.Printf("\nThe cluster has %d Keepers: one may be down and the others keep their quorum.\n", n)
		} else {
			fmt.Printf("\nNext: a witness on a third host (`logline cluster bundle --for ITS-IP` on a data node, then `cluster join --witness` there),\n")
			fmt.Printf("so a node can be down without the other losing its quorum.\n")
		}
		return nil
	case "witness-sync":
		// A witness has no engine: this brings its cluster.json and
		// keeper.xml to the membership the data nodes keep in Keeper
		// (docs/CLUSTER.md, "The witness"); a timer runs it every minute.
		if err := needRoot("writes the witness's files"); err != nil {
			return err
		}
		changed, err := install.WitnessSync(ctx, p, sys)
		for _, c := range changed {
			fmt.Printf("rewritten: %s\n", c)
		}
		if err != nil {
			return err
		}
		if len(changed) == 0 {
			fmt.Println("in step: the files match the membership in Keeper")
		}
		// A request from the Cluster page (#330): its upgrade's check, the
		// upgrade, the rollback, run in a unit of their own.
		if loc, ok, lerr := install.LoadCluster(p); lerr == nil && ok && !sys.Rehearsal {
			if wrote, rerr := install.RecordWitnessSelf(ctx, p, sys, loc, version); rerr != nil {
				fmt.Fprintf(os.Stderr, "warning: this witness's version not recorded in Keeper: %v\n", rerr)
			} else if wrote {
				fmt.Printf("recorded: logline %s in Keeper\n", version)
			}
			took, terr := install.WitnessTakeRequest(ctx, p, sys, loc, version, func(id string) error { return install.StartWitnessRun(p, id) })
			if took != "" {
				fmt.Println(took)
			}
			if terr != nil {
				return fmt.Errorf("the Cluster page's request: %w", terr)
			}
		}
		return nil
	case "bundle-sweep":
		// The bundles this node made that are done with (used, cancelled,
		// expired), deleted (D328-2); the helper starts this in a unit of
		// its own, since it cannot see root's home.
		if err := needRoot("deletes the bundles made here"); err != nil {
			return err
		}
		loc, ok, err := install.LoadCluster(p)
		if err != nil || !ok {
			return fmt.Errorf("this host is not in a cluster (%v)", err)
		}
		done, err := install.SweepBundles(p, sys, loc.Membership, time.Now())
		for _, d := range done {
			fmt.Println(d)
		}
		return err
	case "witness-run":
		// The witness's side of a request from the Cluster page, started
		// by witness-sync in a unit of its own.
		if err := needRoot("upgrades the witness"); err != nil {
			return err
		}
		return install.WitnessRun(ctx, p, sys, install.WitnessRunOptions{Request: *requestID, Version: version})
	case "witness-upgrade":
		// The relay of a witness's upgrade from the Cluster page, on the
		// page's node through its helper (docs/CLUSTER.md, "Upgrading the
		// witness from the page").
		if err := needRoot("reads the staged release and makes the witness's one-time account"); err != nil {
			return err
		}
		sys.Log = &install.Log{Out: os.Stderr}
		return install.WitnessRelay(ctx, p, sys, install.WitnessRelayOptions{Witness: *node, Step: *step, Version: *relVersion, Force: *force, AcceptLicense: *acceptLicense, Request: *requestID, Actor: actor(), Stdout: os.Stdout})
	case "status":
		loc, ok, err := install.LoadCluster(p)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Printf("this host is not in a cluster (%s is absent); `logline cluster init --addr IP` makes it the first node\n", p.Host(p.ClusterState()))
			return nil
		}
		// A witness's file follows the membership through its timer; the
		// copy in its own Keeper is current, so that is what is shown,
		// with a word when the file is behind it.
		if self := loc.Self(); self != nil && self.Has(cluster.RoleWitness) && !sys.Rehearsal {
			kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			m, _, err := install.ReadKeeperMembership(kctx, sys, p, "127.0.0.1")
			cancel()
			if err == nil && m.ID == loc.ID && m.Node(loc.This) != nil {
				have, _ := json.Marshal(loc.Membership) // cannot fail: plain values
				want, _ := json.Marshal(m)              // cannot fail: as above
				if !bytes.Equal(have, want) {
					fmt.Printf("note:      %s is behind the membership in Keeper (%d nodes against %d); `sudo logline cluster witness-sync`, or %s runs within a minute. Shown below: the membership in Keeper.\n", p.Host(p.ClusterState()), len(loc.Nodes), len(m.Nodes), install.WitnessSyncTimer)
					loc.Membership = m
				}
			}
		}
		fmt.Printf("cluster:   %s (%s), created %s\n", loc.Name, loc.ID, loc.Created.Format("2006-01-02 15:04 UTC"))
		fmt.Printf("this node: %s\n", loc.This)
		var shards []string
		for _, s := range loc.Shards() {
			var names []string
			for _, n := range loc.ShardNodes(s) {
				names = append(names, n.Name)
			}
			shards = append(shards, fmt.Sprintf("shard %d: %s", s, strings.Join(names, ", ")))
		}
		fmt.Printf("shards:    %d (%s)\n", len(loc.Shards()), strings.Join(shards, "; "))
		switch n := len(loc.Keepers()); {
		case !loc.Quorum():
			fmt.Printf("quorum:    %d Keeper(s): no failover while one is down\n", n)
		case n%2 == 0:
			fmt.Printf("quorum:    %d Keepers, an even count: no more failures tolerated than with %d; a witness makes it odd\n", n, n-1)
		default:
			fmt.Printf("quorum:    %d Keepers, one may be down\n", n)
		}
		if n := len(loc.Joins); n > 0 {
			fmt.Printf("pending:   %d bundle(s) not yet used, for %s; `logline cluster bundle --cancel ADDRESS` takes one back\n", n, strings.Join(loc.Expected(), ", "))
		}
		for _, r := range loc.Retiring {
			state := "out of the routing, its events moving"
			if r.Emptied {
				state = "its events moved, its nodes next"
			}
			fmt.Printf("removing:  shard %d since %s (on %s): %s; `logline cluster remove-shard %d` goes on with it\n", r.Shard, r.Started.UTC().Format("2006-01-02 15:04 UTC"), r.By, state, r.Shard)
		}
		fmt.Printf("nodes:\n%s", loc.Summary())
		if sys.Rehearsal {
			return nil
		}
		for _, k := range loc.Keepers() {
			kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			info, err := install.ProbeKeeperAt(kctx, p, loc.KeeperClientAddr(k))
			cancel()
			switch {
			case err != nil:
				fmt.Printf("keeper %d (%s): not answering: %v\n", k.KeeperID, k.Name, err)
			case info.State == "leader":
				fmt.Printf("keeper %d (%s): leader, %d of %d followers in sync\n", k.KeeperID, k.Name, info.SyncedFollowers, info.Followers)
			default:
				fmt.Printf("keeper %d (%s): %s\n", k.KeeperID, k.Name, info.State)
			}
		}
		self := loc.Self()
		if self == nil || !(self.Has(cluster.RoleData) || self.Has(cluster.RoleIngest)) || !p.Installed() {
			fmt.Printf("this node runs a Keeper only; the replicas and the leader show on a data node\n")
			return nil
		}
		for _, n := range loc.With(cluster.RoleData) {
			if n.Name == loc.This {
				continue
			}
			c, err := install.DataNodeClient(p, n)
			if err != nil {
				fmt.Printf("node %s (%s): %v\n", n.Name, n.Addr, err)
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			v, err := c.Ping(pctx)
			cancel()
			if err != nil {
				fmt.Printf("node %s (%s): ClickHouse not answering over TLS: %v\n", n.Name, n.Addr, err)
			} else {
				fmt.Printf("node %s (%s): ClickHouse %s answers over TLS\n", n.Name, n.Addr, v)
			}
		}
		client, err := ch.Open(defaultDSN(), "")
		if err != nil {
			return err
		}
		replicas := [][2]string{{install.ClickHouseDatabase, "events"}, {state.MetaDatabase, "documents"}}
		if !self.Has(cluster.RoleData) {
			fmt.Printf("this node is an ingest node: its events table routes to the shards, which hold the events\n")
			replicas = replicas[1:]
		}
		for _, t := range replicas {
			rs, replicated, err := install.ReadReplica(ctx, client, t[0], t[1])
			switch {
			case err != nil:
				fmt.Printf("replica %s.%s: cannot read system.replicas: %v\n", t[0], t[1], err)
			case !replicated:
				fmt.Printf("replica %s.%s: not replicated\n", t[0], t[1])
			default:
				fmt.Printf("replica %s.%s: %d of %d active, %d s behind, %d in the queue%s%s\n", t[0], t[1], rs.ActiveReplicas, rs.TotalReplicas, rs.Delay, rs.Queue,
					map[bool]string{true: ", READ-ONLY", false: ""}[rs.ReadOnly], map[bool]string{true: "; " + rs.ZooKeeperError, false: ""}[rs.ZooKeeperError != ""])
			}
		}
		// Each shard from one replica in step, and what this node's
		// Distributed table holds for other shards.
		for _, sh := range install.ReadShards(ctx, loc, client, func(n cluster.Node) (*ch.Client, error) { return install.DataNodeClient(p, n) }) {
			if sh.Error != "" {
				fmt.Printf("shard %d (%s): %s\n", sh.Shard, strings.Join(sh.Nodes, ", "), sh.Error)
				continue
			}
			fmt.Printf("shard %d (%s): read on %s, %d of %d active, %d s behind; %d events, %s, %d parts\n", sh.Shard, strings.Join(sh.Nodes, ", "), sh.Node, sh.ActiveReplicas, sh.TotalReplicas, sh.Delay, sh.Rows, install.Human(sh.Bytes), sh.Parts)
		}
		switch q, err := install.ReadDistQueue(ctx, client); {
		case err != nil:
			fmt.Printf("insert queue: cannot read system.distribution_queue: %v\n", err)
		case q.Files == 0 && q.Broken == 0:
			fmt.Printf("insert queue: empty\n")
		default:
			last := ""
			if q.LastError != "" {
				last = "; last error: " + q.LastError
			}
			fmt.Printf("insert queue: %d waiting for a shard (%s), %d refused for good%s\n", q.Files, install.Human(q.Bytes), q.Broken, last)
		}
		st, _, err := install.OpenState(ctx, p, client)
		if err != nil {
			fmt.Printf("leader:    unknown (%v)\n", err)
			return nil
		}
		defer st.Close()
		printClusterVersions(ctx, client, st, loc)
		node, valid, err := (&cluster.Lease{Store: st}).Holder()
		switch {
		case err != nil:
			fmt.Printf("leader:    unknown (%v)\n", err)
		case !valid:
			fmt.Printf("leader:    none holds the lease\n")
		default:
			fmt.Printf("leader:    %s\n", node)
		}
		if err == nil && valid && loc.Sharded() {
			// Who takes each shard's nightly backup, and its last one.
			last := map[int]cluster.ShardBackup{}
			if got, err := cluster.ReadShardBackups(st, loc.Shards()); err == nil {
				for _, b := range got {
					last[b.Shard] = b
				}
			}
			for _, s := range loc.Shards() {
				bn, _ := cluster.BackupNode(st, loc.Membership, node, s, time.Now()) // best effort: on a read error it names the shard's first node
				b, ok := last[s]
				switch {
				case !ok:
					fmt.Printf("backup shard %d: %s takes it; none recorded yet\n", s, bn)
				case !b.OK:
					fmt.Printf("backup shard %d: %s takes it; the last, %s on %s, failed: %s\n", s, bn, b.Time.Format("2006-01-02 15:04 UTC"), b.Node, b.Error)
				default:
					fmt.Printf("backup shard %d: %s takes it; the last, %s on %s, %s\n", s, bn, b.Name, b.Node, b.Time.Format("2006-01-02 15:04 UTC"))
				}
			}
		}
		return nil
	case "rebalance":
		if err := needRoot("reads every shard and moves events between them"); err != nil {
			return err
		}
		sys.Log = &install.Log{Out: os.Stderr}
		if !*dryRun {
			sys.Log.Open(p.InstallLog(), "cluster rebalance")
			defer func() { sys.Log.Finish(err) }()
		}
		res, err := install.ClusterRebalance(ctx, p, sys, install.RebalanceOptions{DryRun: *dryRun, Host: *onlyHost, Actor: actor()})
		moved := 0
		for _, m := range res.Moves {
			if m.Moved {
				moved++
			}
		}
		switch {
		case err != nil:
			fmt.Printf("\n%d of %d host(s) moved before the stop.\n", moved, len(res.Moves))
			return err
		case len(res.Moves) == 0:
			fmt.Printf("\nEvery host's events are on the shard the hash picks (%d shards).\n", res.Shards)
		case *dryRun:
			fmt.Printf("\n%d host(s) sit on a shard the hash no longer picks; `logline cluster rebalance` moves them, one at a time.\n", len(res.Moves))
		default:
			fmt.Printf("\n%d host(s) moved to the shard the hash picks; searches found them throughout.\n", moved)
		}
		return nil
	}
	return usageErr("cluster: unknown subcommand %q (init, bundle, join, add-shard, status, rebalance, remove, remove-shard, drain, undrain, set-address, witness-sync)", args[0])
}

// confirmStderr asks on stderr and reads one word; no answer is a no.
// printClusterVersions prints what each node runs, from the records in
// the store and in Keeper, and the upgrade round under way
// (docs/decisions/CLUSTER-UPGRADE.md, D234-5).
func printClusterVersions(ctx context.Context, client *ch.Client, st state.Store, loc cluster.Local) {
	vs := install.ClusterVersions(ctx, client, st)
	now := time.Now()
	fmt.Printf("versions:\n")
	for _, n := range loc.Nodes {
		v, ok := vs[n.Name]
		if !ok || v.Engine == "" {
			fmt.Printf("  %-16s no record (an engine before 1.3.0, or a witness not yet upgraded by this version)\n", n.Name)
			continue
		}
		line := "engine " + v.Engine
		if v.ClickHouse != "" {
			line += ", ClickHouse " + v.ClickHouse
		}
		if v.Vector != "" {
			line += ", Vector " + v.Vector
		}
		if v.Stale(now) {
			line += ", last seen " + v.Seen.Format("2006-01-02 15:04 UTC")
		}
		fmt.Printf("  %-16s %s\n", n.Name, line)
	}
	if r, _, err := cluster.ReadUpgradeRound(st); err == nil && r != nil {
		done := strings.Join(r.DoneNames(), ", ")
		if done == "" {
			done = "none"
		}
		fmt.Printf("upgrade:   to %s, started on %s at %s; done: %s\n", r.Target, r.StartedBy, r.Started.Format("2006-01-02 15:04 UTC"), done)
	}
}

func confirmStderr(prompt string) bool {
	fmt.Fprint(os.Stderr, prompt)
	var ans string
	fmt.Scanln(&ans) // best effort: no answer is a no
	a := strings.ToLower(strings.TrimSpace(ans))
	return a == "y" || a == "yes"
}

// filepathBase is the last element of a path, for the scp hint.
func filepathBase(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}
