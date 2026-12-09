// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/state"
)

// ApplyTimeout bounds one ALTER. ClickHouse materializes a changed TTL
// by rewriting the parts that hold expired rows and the ALTER can wait
// on merges and earlier mutations, so on a large table it takes
// minutes; the engine and `retention apply` wait that long, the API
// and the page do not wait at all.
const ApplyTimeout = time.Hour

// PollEvery is how often the engine looks at the policy file for a
// change made from the command line or by hand.
const PollEvery = 10 * time.Second

// RetryEvery is how soon the engine tries again after an apply failed
// (ClickHouse down, a shard with no replica in step yet: right after an
// engine starts, the other shards' replicas are not probed yet).
const RetryEvery = time.Minute

// State is what was last applied to the events table, kept beside the
// policy so the engine and the command line share it and an ALTER only
// runs when something changed.
type State struct {
	// Hash is the policy's hash as applied.
	Hash string `json:"hash"`
	// TTL is the table's TTL as ClickHouse reports it after the apply
	// ("" for none); a table whose TTL no longer reads so was changed by
	// hand and is put back.
	TTL string `json:"ttl"`
	// DropParts says the table drops only whole parts, as a policy with
	// one retention for everything has it (D133-2).
	DropParts bool      `json:"drop_parts,omitempty"`
	AppliedAt time.Time `json:"applied_at"`
	// Applying says an ALTER is running since StartedAt.
	Applying  bool      `json:"applying,omitempty"`
	StartedAt time.Time `json:"started_at,omitempty"`
	// Error is why the last attempt failed, "" when it did not.
	Error   string    `json:"error,omitempty"`
	ErrorAt time.Time `json:"error_at,omitempty"`
}

// ReadState reads the state; none yet reads as the zero State.
func ReadState(store state.Store) (State, error) {
	var st State
	err := state.Get(store, StateFile, &st)
	return st, err
}

func writeState(store state.Store, st State) error {
	return state.Put(store, StateFile, st)
}

// Status is the whole picture for the API, the Indexes page and doctor.
type Status struct {
	Policy Policy `json:"policy"`
	State  State  `json:"state"`
	// TableTTL is the events table's TTL now, as ClickHouse prints it.
	TableTTL string `json:"table_ttl"`
	// InSync says the table carries the policy as it stands.
	InSync bool `json:"in_sync"`
	// Applying says the engine is putting the policy on the table, or is
	// about to.
	Applying bool `json:"applying"`
	// Mutations is how many TTL mutations are still running on the
	// table: a changed TTL is materialized in the background.
	Mutations int `json:"mutations_running"`
	// ColdVolume is the storage volume the hot window moves events to,
	// "" when the host has no cold tier (then the window changes
	// nothing).
	ColdVolume string `json:"cold_volume,omitempty"`
	// Shards is each shard's TTL on a cluster of shards, read from the
	// replica the leader applies on; InSync needs every one to carry the
	// policy.
	Shards []ShardTTL `json:"shards,omitempty"`
	// OverMax names what the stored policy sets past MaxDays (Default,
	// or an index), which is read as forever until the policy is saved
	// again (Policy.Bounded).
	OverMax []string `json:"over_max,omitempty"`
	// Error is a status read that failed partway (ClickHouse down).
	Error string `json:"error,omitempty"`
}

// Reconciler applies the policy to the events table.
type Reconciler struct {
	Store  *Store
	Client *ch.Client
	DB     string
	Logger *slog.Logger
	// ColdVolume names the storage volume a cold tier gave the events
	// table, "" for none: the move clause's target. The engine and the
	// command line read it from the host's storage state; nil is none.
	ColdVolume func() string
	// Leader says whether this engine leads its cluster: the ALTERs run
	// on the leader alone, since the table is one and replicated
	// (docs/CLUSTER.md). nil is a single host. An engine that becomes
	// the leader applies at once.
	Leader func() bool
	// Shards, on a cluster of shards, is one in-step replica of every
	// shard to apply on; nil, or none returned, applies on Client alone
	// (one host, one shard).
	Shards func() []Target
	kick   chan struct{}
	// pending is set by Kick and cleared when an Apply returns, so a
	// status read between the two says "applying" (the state file says
	// so itself once the ALTER has started).
	pending atomic.Bool
}

// New makes a reconciler.
func New(store *Store, client *ch.Client, db string, logger *slog.Logger) *Reconciler {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Reconciler{Store: store, Client: client, DB: db, Logger: logger, kick: make(chan struct{}, 1)}
}

// Kick asks Run to apply now.
func (r *Reconciler) Kick() {
	r.pending.Store(true)
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Run applies at start, every interval, when the policy file changes
// (the command line, a hand edit) and on Kick, until ctx ends.
func (r *Reconciler) Run(ctx context.Context, every time.Duration) {
	poll := time.NewTicker(PollEvery)
	defer poll.Stop()
	var last time.Time
	stamp := r.stamp()
	due := true
	failed := false
	led := r.leads()
	for {
		if due {
			failed = false
			if r.leads() {
				actx, cancel := context.WithTimeout(ctx, ApplyTimeout)
				if _, err := r.Apply(actx); err != nil && ctx.Err() == nil {
					failed = true
					r.Logger.Warn("retention not applied", "err", err.Error(), "fix", "logline retention apply, or wait: the engine retries in "+RetryEvery.String())
				}
				cancel()
			} else {
				r.pending.Store(false)
				r.Logger.Debug("retention: the leader applies the policy; this engine does not")
			}
			last = time.Now()
			stamp = r.stamp()
		}
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			now, leads := r.stamp(), r.leads()
			due = now != stamp || time.Since(last) >= every || r.pending.Load() || (leads && !led) || (failed && time.Since(last) >= RetryEvery)
			led = leads
		case <-r.kick:
			due = true
		}
	}
}

// leads says whether this engine applies: always on a single host.
func (r *Reconciler) leads() bool { return r.Leader == nil || r.Leader() }

// stamp is the policy document's version and the cold volume, so a
// change from outside the engine (the CLI, another engine, a tier
// added) is noticed without reading the policy.
func (r *Reconciler) stamp() string { return r.Store.Version() + "|" + r.coldVolume() }

func (r *Reconciler) coldVolume() string {
	if r.ColdVolume == nil {
		return ""
	}
	return r.ColdVolume()
}

// TableTTL reads the events table's TTL as ClickHouse prints it in
// system.tables ("" when the table has none).
func TableTTL(ctx context.Context, client *ch.Client, db string) (string, error) {
	ttl, _, err := tableTTL(ctx, client, db)
	return ttl, err
}

// tableTTL is TableTTL and whether the table drops only whole parts
// (ttl_only_drop_parts = 1 among its settings).
func tableTTL(ctx context.Context, client *ch.Client, db string) (string, bool, error) {
	res, err := client.Query(ctx, fmt.Sprintf("SELECT engine_full FROM system.tables WHERE database = %s AND name = 'events'", quote(db)))
	if err != nil {
		return "", false, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) == 0 {
		return "", false, errors.New("the events table does not exist")
	}
	full, _ := res.Rows[0][0].(string)
	return ttlOf(full), dropsParts(full), nil
}

// dropsParts reads ttl_only_drop_parts from engine_full's SETTINGS.
func dropsParts(engineFull string) bool {
	_, settings, ok := strings.Cut(engineFull, " SETTINGS ")
	if !ok {
		return false
	}
	for _, kv := range strings.Split(settings, ",") {
		k, v, _ := strings.Cut(kv, "=")
		if strings.TrimSpace(k) == "ttl_only_drop_parts" {
			return strings.TrimSpace(v) == "1"
		}
	}
	return false
}

// ttlOf picks the TTL clause out of engine_full: after " TTL " up to
// " SETTINGS " or the end.
func ttlOf(engineFull string) string {
	_, after, ok := strings.Cut(engineFull, " TTL ")
	if !ok {
		return ""
	}
	if i := strings.Index(after, " SETTINGS "); i >= 0 {
		after = after[:i]
	}
	return strings.TrimSpace(after)
}

// Apply puts the policy on the events table when the policy changed
// since the last apply, or a table's TTL is not what was applied, and
// waits for the ALTER: on this node's table, or on a cluster of shards
// on one in-step replica of every shard (Shards), each of which
// replicates it within its shard. The state file records the outcome
// either way, and says "applying" while an ALTER runs.
func (r *Reconciler) Apply(ctx context.Context) (State, error) {
	defer r.pending.Store(false)
	p, err := r.Store.Policy()
	if err != nil {
		return State{}, err
	}
	store := r.Store.st
	st, err := ReadState(store)
	if err != nil {
		return st, err
	}
	targets := r.targets()
	ttls := make([]string, len(targets))
	drops := make([]bool, len(targets))
	for i, t := range targets {
		if t.Err != "" {
			return r.fail(store, st, fmt.Errorf("%s: %s", t.where(), t.Err))
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		ttls[i], drops[i], err = tableTTL(rctx, t.Client, r.DB)
		cancel()
		if err != nil {
			return r.fail(store, st, fmt.Errorf("reading the table's TTL%s: %w", t.on(), err))
		}
	}
	vol := r.coldVolume()
	hash := p.hashFor(vol)
	wantDrop := p.DropsWholeParts()
	same := true
	for i, ttl := range ttls {
		same = same && ttl == st.TTL && drops[i] == wantDrop
	}
	if st.Hash == hash && same && st.Error == "" && !st.Applying {
		return st, nil
	}
	// Whether the table drops only whole parts follows the policy
	// (D133-2): a quick change of the table's settings, made first, so a
	// TTL rewrite that follows runs under it.
	for i, t := range targets {
		if drops[i] == wantDrop {
			continue
		}
		stmt := fmt.Sprintf("ALTER TABLE `%s`.`events` MODIFY SETTING ttl_only_drop_parts = 1", r.DB)
		if !wantDrop {
			stmt = fmt.Sprintf("ALTER TABLE `%s`.`events` RESET SETTING ttl_only_drop_parts", r.DB)
		}
		if err := t.Client.Exec(ctx, stmt); err != nil {
			return r.fail(store, st, fmt.Errorf("%s%w", t.prefix(), err))
		}
		r.Logger.Info("retention: whole parts only", "on", wantDrop, "shard", t.Shard, "node", t.Node)
	}
	want := p.Clause(vol)
	started := false
	for i, t := range targets {
		stmt := ""
		switch {
		case want == "" && ttls[i] != "":
			stmt = fmt.Sprintf("ALTER TABLE `%s`.`events` REMOVE TTL", r.DB)
		case want != "" && (st.Hash != hash || ttls[i] != st.TTL || st.TTL == ""):
			stmt = fmt.Sprintf("ALTER TABLE `%s`.`events` MODIFY TTL %s", r.DB, want)
		}
		if stmt == "" {
			continue
		}
		if !started {
			started = true
			st.Applying, st.StartedAt, st.Error = true, time.Now().UTC(), ""
			if err := writeState(store, st); err != nil {
				return st, err
			}
		}
		r.Logger.Info("retention: applying", "policy", p.Describe(), "shard", t.Shard, "node", t.Node)
		if err := t.Client.Exec(ctx, stmt); err != nil {
			return r.fail(store, st, fmt.Errorf("%s%w", t.prefix(), err))
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		ttls[i], err = TableTTL(rctx, t.Client, r.DB)
		cancel()
		if err != nil {
			return r.fail(store, st, fmt.Errorf("reading the table's TTL back%s: %w", t.on(), err))
		}
	}
	for i := range ttls {
		if ttls[i] != ttls[0] {
			return r.fail(store, st, fmt.Errorf("the TTL reads %q%s and %q%s", ttls[0], targets[0].on(), ttls[i], targets[i].on()))
		}
	}
	if started {
		r.Logger.Info("retention applied", "policy", p.Describe(), "ttl", ttls[0], "shards", len(targets), "took", time.Since(st.StartedAt).Round(time.Second).String())
	}
	st = State{Hash: hash, TTL: ttls[0], DropParts: wantDrop, AppliedAt: time.Now().UTC()}
	if err := writeState(store, st); err != nil {
		return st, err
	}
	return st, nil
}

// Target is a replica the leader applies the policy on: on a cluster of
// shards, one in-step replica of each shard (docs/CLUSTER.md, "Shards").
type Target struct {
	Shard  int
	Node   string
	Client *ch.Client
	// Err says why the shard has no replica to apply on (none is in
	// step); the apply fails, says so and is retried.
	Err string
}

func (t Target) where() string {
	if t.Shard == 0 {
		return "this node"
	}
	return fmt.Sprintf("shard %d", t.Shard)
}

// on is " on shard N (node X)" for a shard, "" for this node alone.
func (t Target) on() string {
	if t.Shard == 0 {
		return ""
	}
	if t.Node == "" {
		return " on shard " + strconv.Itoa(t.Shard)
	}
	return fmt.Sprintf(" on shard %d (node %s)", t.Shard, t.Node)
}

// prefix is "shard N (node X): " for a shard, "" for this node alone.
func (t Target) prefix() string {
	if t.Shard == 0 {
		return ""
	}
	return strings.TrimPrefix(t.on(), " on ") + ": "
}

// targets are the tables to apply on: the Shards when set and not empty,
// else this node's.
func (r *Reconciler) targets() []Target {
	if r.Shards != nil {
		if ts := r.Shards(); len(ts) > 0 {
			return ts
		}
	}
	return []Target{{Client: r.Client}}
}

func (r *Reconciler) fail(store state.Store, st State, err error) (State, error) {
	st.Applying = false
	st.Error, st.ErrorAt = err.Error(), time.Now().UTC()
	if werr := writeState(store, st); werr != nil {
		return st, fmt.Errorf("%w (and the state could not be written: %v)", err, werr)
	}
	return st, err
}

// Status gathers the policy, the state, the table's TTL now and the
// running TTL mutations, and on a cluster of shards each shard's TTL.
func (r *Reconciler) Status(ctx context.Context) Status {
	out := readStatus(ctx, r.Store.st, r.Client, r.DB, r.coldVolume())
	if r.Shards != nil {
		if ts := r.Shards(); len(ts) > 0 {
			// The shards' tables carry the policy (this node's may hold no
			// events at all, on an ingest node): in sync when every one
			// reads as applied.
			out.InSync = out.Error == "" && !out.State.Applying && out.State.Error == "" && out.State.Hash == out.Policy.hashFor(r.coldVolume())
			for _, t := range ts {
				sh := ShardTTL{Shard: t.Shard, Node: t.Node, Error: t.Err}
				if t.Err == "" {
					cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
					ttl, err := TableTTL(cctx, t.Client, r.DB)
					cancel()
					if err != nil {
						sh.Error = err.Error()
					}
					sh.TTL = ttl
				}
				if sh.Error != "" || sh.TTL != out.State.TTL {
					out.InSync = false
				}
				out.Shards = append(out.Shards, sh)
			}
		}
	}
	if r.pending.Load() {
		out.Applying, out.InSync = true, false
	}
	return out
}

// ShardTTL is one shard's TTL as the replica the leader applies on has
// it.
type ShardTTL struct {
	Shard int    `json:"shard"`
	Node  string `json:"node,omitempty"`
	TTL   string `json:"ttl"`
	Error string `json:"error,omitempty"`
}

// ReadStatus is Status for a caller with only the files and a client
// (doctor); coldVolume is the cold tier's volume, "" for none. A
// ClickHouse failure fills Error and leaves the rest as read from the
// files; while an ALTER runs the table may not answer, and that is not
// an error.
func ReadStatus(ctx context.Context, dir string, client *ch.Client, db, coldVolume string) Status {
	// Read only, each document inside an os.Root of dir: root runs
	// doctor, and the engine's user writes dir (F-417-8).
	return readStatus(ctx, state.OpenFilesReadOnly(dir), client, db, coldVolume)
}

// readStatus is ReadStatus on a store.
func readStatus(ctx context.Context, store state.Store, client *ch.Client, db, coldVolume string) Status {
	out := Status{ColdVolume: coldVolume}
	p, _, err := Read(store)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Policy = p
	out.OverMax = OverMax(store)
	st, err := ReadState(store)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.State = st
	out.Applying = st.Applying
	if client == nil {
		return out
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	table, err := TableTTL(cctx, client, db)
	if err != nil {
		if !st.Applying {
			out.Error = err.Error()
		}
		return out
	}
	out.TableTTL = table
	out.InSync = !st.Applying && st.Error == "" && st.Hash == p.hashFor(coldVolume) && st.TTL == table
	res, err := client.Query(cctx, fmt.Sprintf("SELECT count() FROM system.mutations WHERE database = %s AND table = 'events' AND NOT is_done AND command LIKE '%%TTL%%'", quote(db)))
	if err != nil {
		if !st.Applying {
			out.Error = err.Error()
		}
		return out
	}
	if len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
		out.Mutations = int(toInt(res.Rows[0][0]))
	}
	return out
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case string:
		var n int64
		fmt.Sscanf(x, "%d", &n) // best effort: a count that does not parse reads as 0
		return n
	}
	return 0
}
