// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// Replica is a data node's ClickHouse as an engine reaches it: the
// engine's own account and the search account, over loopback for the
// local node and HTTPS with the tenant's CA for the others.
type Replica struct {
	Node  string
	Local bool
	Shard int // the node's shard, from the membership
	// Addr is the address the clients were opened for; Drained says the
	// node is drained (D318-2): it is probed and shown, never picked.
	Addr    string
	Drained bool
	Client  *ch.Client
	Search  *ch.Client
}

// ReplicaHealth is what the last probe of a replica found.
type ReplicaHealth struct {
	Node     string    `json:"node"`
	Local    bool      `json:"local,omitempty"`
	Shard    int       `json:"shard,omitempty"`
	OK       bool      `json:"ok"`
	ReadOnly bool      `json:"read_only,omitempty"`
	Delay    int       `json:"delay_s"`
	Queue    int       `json:"queue"`
	Error    string    `json:"error,omitempty"`
	Checked  time.Time `json:"checked,omitempty"`
	// Drained says the node is drained: probed, never picked (D318-2).
	Drained bool `json:"drained,omitempty"`
}

// Fit says whether a replica in this state takes searches: answering,
// writable and no more than LagMax behind.
func (h ReplicaHealth) Fit() bool { return h.OK && !h.ReadOnly && h.Delay <= LagMax }

const (
	// ProbeEvery is how often the picker asks each replica how it is.
	ProbeEvery = 5 * time.Second
	// LagMax is how many seconds behind a replica may be and still take
	// searches.
	LagMax = 30
)

// Picker binds a search to a replica (docs/CLUSTER.md): the local one
// while it answers, is writable and is no more than LagMax behind, else
// the fittest other data node, round-robin among equals, and with none
// fit the local one, so the error a search gets is ClickHouse's own.
// Local first keeps a healthy node's behaviour that of one host and the
// network free of result sets.
type Picker struct {
	Local    Replica
	Database string
	// Open makes the clients for another data node; nil keeps searches
	// local.
	Open   func(n Node) (Replica, error)
	Logger *slog.Logger
	Every  time.Duration
	// Probe asks one replica how it is; nil queries system.replicas.
	Probe func(ctx context.Context, r Replica) ReplicaHealth

	mu      sync.Mutex
	remotes map[string]Replica
	health  map[string]ReplicaHealth
	rr      int
	shards  []int // of the last membership
}

// SetMembership brings the remote replicas in line with the data nodes
// of m: new ones are opened, gone ones dropped.
func (p *Picker) SetMembership(m Membership) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.remotes == nil {
		p.remotes = map[string]Replica{}
	}
	if p.health == nil {
		p.health = map[string]ReplicaHealth{}
	}
	p.shards = m.Shards()
	want := map[string]bool{}
	for _, n := range m.With(RoleData) {
		if n.Name == p.Local.Node {
			p.Local.Shard, p.Local.Drained = n.Shard, n.IsDrained()
			continue
		}
		want[n.Name] = true
		// A node whose address changed (cluster set-address) gets new
		// clients; one in place keeps them.
		if r, ok := p.remotes[n.Name]; ok && (r.Addr == "" || r.Addr == n.Addr) {
			r.Shard, r.Drained, r.Addr = n.Shard, n.IsDrained(), n.Addr
			p.remotes[n.Name] = r
			continue
		}
		if p.Open == nil {
			continue
		}
		r, err := p.Open(n)
		if err != nil {
			p.log().Warn("replica not opened for searches; they stay on this node", "node", n.Name, "err", err.Error())
			continue
		}
		r.Node, r.Local, r.Shard, r.Addr, r.Drained = n.Name, false, n.Shard, n.Addr, n.IsDrained()
		p.remotes[n.Name] = r
	}
	for name := range p.remotes {
		if !want[name] {
			delete(p.remotes, name)
			delete(p.health, name)
		}
	}
}

// Sharded says whether the last membership split the events table
// across shards, so a search must read every shard (search.Options.
// Cluster) rather than the one replica it is bound to.
func (p *Picker) Sharded() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.shards) > 1
}

// ReadsShards says whether a search must read every shard (search.
// Options.Cluster) rather than the one replica it is bound to: the
// events table is split across shards, or this node holds no events (an
// ingest node, whose events table routes to the shards).
func (p *Picker) ReadsShards() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.shards) > 1 || (len(p.shards) > 0 && p.Local.Shard == 0)
}

// ShardPick is the replica of a shard that work for the whole shard goes
// to (the retention ALTER, the shard's figures): OK false when none is
// fit.
type ShardPick struct {
	Shard   int
	Replica Replica
	OK      bool
}

// ShardPicks is one pick per shard of the last membership, in shard
// order: this node's replica for its own shard while it is fit (or not
// probed yet), else the fit replica of the shard furthest ahead, by name
// among equals.
func (p *Picker) ShardPicks() []ShardPick {
	p.mu.Lock()
	defer p.mu.Unlock()
	names := make([]string, 0, len(p.remotes))
	for name := range p.remotes {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ShardPick, 0, len(p.shards))
	for _, s := range p.shards {
		pick := ShardPick{Shard: s}
		if lh, probed := p.health[p.Local.Node]; p.Local.Shard == s && !p.Local.Drained && (!probed || lh.Fit()) {
			pick.Replica, pick.OK = p.Local, true
			out = append(out, pick)
			continue
		}
		bestDelay := 0
		for _, name := range names {
			r := p.remotes[name]
			h, ok := p.health[name]
			if r.Shard != s || r.Drained || !ok || !h.Fit() {
				continue
			}
			if !pick.OK || h.Delay < bestDelay {
				pick.Replica, pick.OK, bestDelay = r, true, h.Delay
			}
		}
		out = append(out, pick)
	}
	return out
}

// Run probes every replica every Every until ctx ends.
func (p *Picker) Run(ctx context.Context) {
	every := p.Every
	if every <= 0 {
		every = ProbeEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		p.ProbeAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ProbeAll asks every replica once and logs the ones whose fitness
// changed.
func (p *Picker) ProbeAll(ctx context.Context) {
	p.mu.Lock()
	list := []Replica{p.Local}
	for _, r := range p.remotes {
		list = append(list, r)
	}
	p.mu.Unlock()
	probe := p.Probe
	if probe == nil {
		probe = p.probeReplica
	}
	for _, r := range list {
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		h := probe(pctx, r)
		cancel()
		h.Node, h.Local, h.Shard, h.Checked = r.Node, r.Local, r.Shard, time.Now()
		p.mu.Lock()
		if p.health == nil {
			p.health = map[string]ReplicaHealth{}
		}
		prev, had := p.health[r.Node]
		p.health[r.Node] = h
		p.mu.Unlock()
		switch {
		case h.Fit() && (!had || !prev.Fit()):
			p.log().Info("replica takes searches", "node", r.Node, "delay_s", h.Delay)
		case !h.Fit() && had && prev.Fit():
			p.log().Warn("replica no longer takes searches", "node", r.Node, "read_only", h.ReadOnly, "delay_s", h.Delay, "err", h.Error)
		}
	}
}

func (p *Picker) probeReplica(ctx context.Context, r Replica) ReplicaHealth {
	if r.Client == nil {
		return ReplicaHealth{Error: "no client"}
	}
	db := p.Database
	if db == "" {
		db = "logline"
	}
	res, err := r.Client.Query(ctx, fmt.Sprintf("SELECT is_readonly, absolute_delay, queue_size FROM system.replicas WHERE database = '%s' AND table = 'events'", db))
	if err != nil {
		return ReplicaHealth{Error: err.Error()}
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 3 {
		return ReplicaHealth{Error: "the events table is not replicated"}
	}
	row := res.Rows[0]
	return ReplicaHealth{OK: true, ReadOnly: fmt.Sprint(row[0]) != "0", Delay: int(asInt(row[1])), Queue: int(asInt(row[2]))}
}

// Pick is the replica a search runs on.
func (p *Picker) Pick() Replica {
	p.mu.Lock()
	defer p.mu.Unlock()
	lh, probed := p.health[p.Local.Node]
	if !p.Local.Drained && (!probed || lh.Fit()) {
		return p.Local
	}
	names := make([]string, 0, len(p.remotes))
	for name := range p.remotes {
		names = append(names, name)
	}
	sort.Strings(names)
	var best []Replica
	bestDelay := 0
	for _, name := range names {
		h, ok := p.health[name]
		if !ok || !h.Fit() || p.remotes[name].Drained {
			continue
		}
		switch {
		case len(best) == 0 || h.Delay < bestDelay:
			best, bestDelay = []Replica{p.remotes[name]}, h.Delay
		case h.Delay == bestDelay:
			best = append(best, p.remotes[name])
		}
	}
	if len(best) == 0 {
		return p.Local
	}
	r := best[p.rr%len(best)]
	p.rr++
	return r
}

// DataReplicas are the replicas of every shard: this node's when it holds
// events, then the others by name. A search that reads the shards runs
// on each of them, so what it joins (a lookup's table) must be on each.
func (p *Picker) DataReplicas() []Replica {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []Replica
	if p.Local.Shard != 0 || len(p.shards) == 0 {
		out = append(out, p.Local)
	}
	names := make([]string, 0, len(p.remotes))
	for name := range p.remotes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out = append(out, p.remotes[name])
	}
	return out
}

// Find is the replica named, for a search bound to it earlier.
func (p *Picker) Find(node string) (Replica, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if node == p.Local.Node {
		return p.Local, true
	}
	r, ok := p.remotes[node]
	return r, ok
}

// Health is every replica's last probe, the local one first and the
// others by name. A replica not probed yet has OK false and no error.
func (p *Picker) Health() []ReplicaHealth {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []ReplicaHealth{p.healthOf(p.Local)}
	names := make([]string, 0, len(p.remotes))
	for name := range p.remotes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out = append(out, p.healthOf(p.remotes[name]))
	}
	return out
}

func (p *Picker) healthOf(r Replica) ReplicaHealth {
	if h, ok := p.health[r.Node]; ok {
		h.Shard, h.Drained = r.Shard, r.Drained
		return h
	}
	return ReplicaHealth{Node: r.Node, Local: r.Local, Shard: r.Shard, Drained: r.Drained}
}

func (p *Picker) log() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.New(slog.NewTextHandler(os.Stderr, nil))
}

// asInt reads a number however the ClickHouse client decoded it.
func asInt(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case uint64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64() // best effort: a number that does not fit reads as 0
		return n
	case string:
		n, _ := strconv.ParseInt(x, 10, 64) // best effort: text that is not a number reads as 0
		return n
	}
	return 0
}
