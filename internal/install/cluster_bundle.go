// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/state"
)

// ClusterBundleOptions drive `logline cluster bundle`.
type ClusterBundleOptions struct {
	Out  string // the file to write; refused when it exists
	Addr string // the new host's private address
	// Shard is the shard the new node joins as a replica, 0 for this
	// node's; NewShard reserves the next shard number instead, for
	// `cluster add-shard` (docs/CLUSTER.md, "Shards").
	Shard    int
	NewShard bool
	// Ingest makes the bundle for an ingest node: it takes events and
	// holds none, with no Keeper and no shard (docs/CLUSTER.md, "Ingest
	// nodes").
	Ingest bool
	Client *ch.Client // this node's ClickHouse; nil opens it from engine.env
	Actor  string
	Now    func() time.Time
}

// ClusterBundle writes the file one `cluster join` needs, on a data node
// as root: the membership with a join reserved in it (the token's hash
// and the Keeper id the new node takes), the master key, the CA, the
// ClickHouse passwords as install.json holds them (no license: 1.9.0
// needs none, and Bundle.License stays empty). The
// file holds the cluster's keys, so it is root's alone and the join
// deletes it.
func ClusterBundle(ctx context.Context, p Paths, sys *Sys, opt ClusterBundleOptions) (b cluster.Bundle, err error) {
	log := sys.Log
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	defer func() {
		if sys.Rehearsal {
			return
		}
		auditRoot(p, sys, auth.AuditEvent{Event: "cluster.bundle", Actor: opt.Actor, Via: "cli", Target: b.From, OK: err == nil, Error: errString(err),
			Details: map[string]any{"cluster": b.Membership.ID, "addr": b.Addr, "keeper_id": b.KeeperID, "shard": b.Shard, "new_shard": opt.NewShard, "ingest": opt.Ingest, "out": opt.Out}})
	}()

	log.Step("Preflight")
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return b, err
	}
	if !ok {
		return b, errors.New("this host is not in a cluster; `logline cluster init --addr IP` makes it the first node")
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleData) {
		return b, fmt.Errorf("a bundle is made on a data node; %s is not one", loc.This)
	}
	if opt.Out == "" {
		return b, errors.New("--out names the file to write")
	}
	addr := net.ParseIP(strings.TrimSpace(opt.Addr))
	if addr == nil || addr.IsLoopback() || addr.IsUnspecified() {
		return b, fmt.Errorf("--for %q is not the new host's private address; the bundle is made for one host, which joins from it", opt.Addr)
	}
	for _, n := range loc.Nodes {
		if n.Addr == addr.String() {
			return b, fmt.Errorf("%s is already node %s's address", addr, n.Name)
		}
	}
	if opt.NewShard && opt.Shard != 0 {
		return b, errors.New("--new-shard opens the next shard and --shard names one that exists; give one of them")
	}
	if opt.Ingest && (opt.NewShard || opt.Shard != 0) {
		return b, errors.New("an ingest node holds no events, so it takes no shard; --ingest goes without --shard and --new-shard")
	}
	if opt.Shard < 0 {
		return b, fmt.Errorf("--shard %d: a shard is numbered from 1", opt.Shard)
	}
	client := opt.Client
	if client == nil && !sys.Rehearsal {
		if client, err = installedClient(p); err != nil {
			return b, err
		}
	}
	if exists(opt.Out) {
		return b, fmt.Errorf("%s exists; a bundle is written once (delete it, or name another file)", opt.Out)
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return b, err
	}
	keyText, err := os.ReadFile(p.MasterKey())
	if err != nil {
		return b, fmt.Errorf("master key: %w", err)
	}
	caCert, err := os.ReadFile(p.CACert())
	if err != nil {
		return b, fmt.Errorf("CA certificate: %w", err)
	}
	caKey, err := os.ReadFile(p.CAKey())
	if err != nil {
		return b, fmt.Errorf("CA key: %w", err)
	}

	log.Step("Reserving the node's place")
	store, _, err := OpenState(ctx, p, client)
	if err != nil {
		return b, fmt.Errorf("state store: %w", err)
	}
	defer store.Close()
	var token string
	var join cluster.Join
	var m cluster.Membership
	for attempt := 0; ; attempt++ {
		data, version, err := store.Read(cluster.Document)
		if err != nil {
			return b, fmt.Errorf("reading %s: %w", cluster.Document, err)
		}
		if m, err = cluster.Parse(data); err != nil {
			return b, err
		}
		if m.ID != loc.ID {
			return b, fmt.Errorf("the store's membership is cluster %s's, this node's copy says %s", m.ID, loc.ID)
		}
		m.Prune(now())
		// A node joins at the cluster's TLS stage, encrypted from its first
		// start (docs/CLUSTER.md, "Encrypting the cluster's own traffic");
		// during a step there is no one stage to join at.
		if _, ok := m.JoinLevel(); !ok {
			return b, errors.New("a TLS step is under way, or stopped part way: a node joining now would take the wrong configuration; finish it first (sudo logline cluster tls status)")
		}
		for _, j := range m.Joins {
			if j.Addr == addr.String() {
				return b, fmt.Errorf("a bundle for %s was made by %s at %s and not used yet; it is good until %s", addr, j.Node, j.Made.Format("2006-01-02 15:04 UTC"), j.Expires.Format("2006-01-02 15:04 UTC"))
			}
		}
		// The shard: this node's, the one named, or the next number.
		shard := self.Shard
		switch {
		case opt.NewShard:
			shard = m.NextShard()
		case opt.Shard != 0:
			if len(m.ShardNodes(opt.Shard)) == 0 {
				return b, fmt.Errorf("the cluster has no shard %d (shards: %s); `--new-shard` opens the next one", opt.Shard, shardList(m.Shards()))
			}
			shard = opt.Shard
		}
		if opt.Ingest {
			token, join = m.NewIngestJoin(loc.This, addr.String(), now())
		} else {
			token, join = m.NewJoin(loc.This, addr.String(), shard, now())
		}
		// Where the file goes, so a cancel can say so and this node's
		// helper can remove it once the join is no longer waiting.
		join.File = absPath(opt.Out)
		m.Joins[len(m.Joins)-1].File = join.File
		out, err := m.Marshal()
		if err != nil {
			return b, err
		}
		if _, err := store.Write(cluster.Document, out, version); errors.Is(err, state.ErrConflict) && attempt < 5 {
			continue
		} else if err != nil {
			return b, fmt.Errorf("writing %s: %w", cluster.Document, err)
		}
		break
	}
	// This node's files admit the new host now; the other nodes' engines
	// follow from the document.
	if _, err := ApplyMembership(p, sys, m); err != nil {
		return b, err
	}
	if !sys.Rehearsal {
		if err := client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
			return b, fmt.Errorf("reloading ClickHouse's configuration: %w", err)
		}
	}
	switch {
	case opt.Ingest:
		log.Infof("a place as an ingest node reserved for %s, which ClickHouse admits from now; the join is good until %s", addr, join.Expires.Format("2006-01-02 15:04 UTC"))
	case opt.NewShard:
		log.Infof("Keeper id %d and shard %d, a new one, reserved for %s, which ClickHouse admits from now; the join is good until %s", join.KeeperID, join.Shard, addr, join.Expires.Format("2006-01-02 15:04 UTC"))
	default:
		log.Infof("Keeper id %d reserved for %s as a replica of shard %d, which ClickHouse admits from now; the join is good until %s", join.KeeperID, addr, join.Shard, join.Expires.Format("2006-01-02 15:04 UTC"))
	}

	log.Step("Writing the bundle")
	b = cluster.Bundle{Membership: m, From: loc.This, Made: now().UTC(), Token: token, Addr: addr.String(), KeeperID: join.KeeperID, Shard: join.Shard, Ingest: join.Ingest,
		MasterKey: strings.TrimSpace(string(keyText)), CACert: string(caCert), CAKey: string(caKey),
		CHPassword: st.CHPassword, CHSearchPassword: st.CHSearchPassword, EngineVersion: st.EngineVersion}
	data, err := b.Marshal()
	if err != nil {
		return b, err
	}
	if err := sys.WriteFile(opt.Out, append(data, '\n'), 0o600, "", ""); err != nil {
		return b, err
	}
	if err := recordBundle(p, sys, bundleRecord{File: join.File, Hash: join.Hash, Addr: join.Addr, Made: join.Made, Expires: join.Expires}); err != nil {
		log.Warnf("the bundle is written, but not recorded for its removal once used or cancelled (%v): delete %s yourself when it is over", err, opt.Out)
	}
	log.Infof("%s (root, 0600) holds the master key and the CA key: move it with scp, use it once, delete it", opt.Out)
	if opt.NewShard {
		log.Infof("the join that uses it is `logline cluster add-shard --bundle`, which opens shard %d; `cluster join` refuses it", join.Shard)
	}
	return b, nil
}

// shardList prints shard numbers for a message: "1, 2".
func shardList(shards []int) string {
	parts := make([]string, len(shards))
	for i, s := range shards {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ", ")
}
