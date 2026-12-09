// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

// RebalanceOptions drive `logline cluster rebalance` (docs/CLUSTER.md,
// "Rebalance").
type RebalanceOptions struct {
	DryRun bool
	Host   string // only this host; "" for every misplaced one
	Actor  string
	// Client is this node's ClickHouse and Open another data node's; nil
	// opens them from the install (tests set both).
	Client *ch.Client
	Open   func(cluster.Node) (*ch.Client, error)
}

// RebalanceMove is one host whose events sit on a shard the hash no
// longer picks.
type RebalanceMove struct {
	Host     string `json:"host"`
	From     int    `json:"from"`
	To       int    `json:"to"`
	Rows     int64  `json:"rows"`
	RawBytes int64  `json:"raw_bytes"`
	// Moved says the host's events were copied to To and deleted on From;
	// Copied that the copy was there from an earlier run.
	Moved  bool   `json:"moved,omitempty"`
	Copied bool   `json:"copied_before,omitempty"`
	Error  string `json:"error,omitempty"`
	// ToPlace is To's place in remote_servers, the _shard_num the
	// Distributed table gives its rows; 0 reads as To.
	ToPlace int `json:"-"`
}

// RebalanceResult is what a rebalance found and did.
type RebalanceResult struct {
	Shards int             `json:"shards"`
	Moves  []RebalanceMove `json:"moves"`
}

// ClusterRebalance moves, one host at a time, the events of the hosts
// that sit on a shard other than the one the Distributed table's hash
// picks now (D129-9): on a replica of the old shard, `INSERT INTO
// events_all SELECT ... FROM events WHERE host = ...`, which routes the
// rows to the new shard; a count there; then `ALTER TABLE events DELETE`
// on the old shard. Only the rows the old shard had when the host was
// looked at move (up to its newest _indextime), so a straggler is left
// for the next run rather than deleted uncopied. What the new shard held
// up to that bound before the copy is written to a journal in the state
// store first, so the count after it is exact and a run that stopped
// knows on the next whether its copy landed. It stops on the first
// error.
func ClusterRebalance(ctx context.Context, p Paths, sys *Sys, opt RebalanceOptions) (res RebalanceResult, err error) {
	log := sys.Log
	defer func() {
		if sys.Rehearsal || opt.DryRun {
			return
		}
		moved := 0
		for _, m := range res.Moves {
			if m.Moved {
				moved++
			}
		}
		auditRoot(p, sys, auth.AuditEvent{Event: "cluster.rebalance", Actor: opt.Actor, Via: "cli", OK: err == nil, Error: errString(err),
			Details: map[string]any{"shards": res.Shards, "misplaced": len(res.Moves), "moved": moved, "host": opt.Host}})
	}()

	log.Step("Preflight")
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return res, err
	}
	if !ok {
		return res, errors.New("this host is not in a cluster")
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleData) {
		return res, fmt.Errorf("a rebalance runs on a data node; %s is not one", loc.This)
	}
	if len(loc.Retiring) > 0 {
		r := loc.Retiring[0]
		return res, fmt.Errorf("shard %d is being removed (started on %s): its removal moves its events itself; let it finish (`logline cluster remove-shard %d`), then rebalance", r.Shard, r.By, r.Shard)
	}
	// The Distributed table numbers shards by their place in
	// remote_servers (_shard_num), which is the membership's order of
	// them; a removed shard leaves a gap in the numbers and none in the
	// places (D327-2), so a place is mapped to its number.
	shards := loc.ListedShards()
	res.Shards = len(shards)
	if len(shards) < 2 {
		return res, errors.New("the cluster has one shard: every host's events are where the hash puts them")
	}
	client := opt.Client
	if client == nil {
		if client, err = installedClient(p); err != nil {
			return res, err
		}
	}
	open := opt.Open
	if open == nil {
		open = func(n cluster.Node) (*ch.Client, error) { return DataNodeClient(p, n) }
	}
	exists, n, err := distributedShards(ctx, client)
	switch {
	case err != nil:
		return res, err
	case !exists:
		return res, fmt.Errorf("%s.%s does not exist on this node; the engine creates it when it starts", ClickHouseDatabase, schema.DistributedTable)
	case int(n) != len(shards):
		return res, fmt.Errorf("this node's cluster.xml lists %d shard(s) and the membership %d; wait for the reconciler (ten seconds) and run again", n, len(shards))
	}
	replicas := map[int]*ch.Client{}
	for _, s := range ReadShards(ctx, loc, client, open) {
		if s.Error != "" {
			return res, fmt.Errorf("shard %d: %s; a rebalance needs a replica of every shard in step", s.Shard, s.Error)
		}
		if s.Node == loc.This {
			replicas[s.Shard] = client
			continue
		}
		c, err := open(*loc.Node(s.Node))
		if err != nil {
			return res, fmt.Errorf("shard %d (node %s): %w", s.Shard, s.Node, err)
		}
		replicas[s.Shard] = c
		log.Infof("shard %d is read and changed on node %s", s.Shard, s.Node)
	}

	log.Step("Finding the hosts the hash puts elsewhere")
	where := ""
	if opt.Host != "" {
		where = " WHERE host = " + chString(opt.Host)
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	numbers := "[" + shardList(shards) + "]"
	rows, err := client.Query(qctx, fmt.Sprintf("SELECT %s[_shard_num] AS from_shard, host, %s[cityHash64(host) %% %d + 1] AS target, count(), sum(length(_raw)) FROM `%s`.`%s`%s GROUP BY from_shard, host HAVING from_shard != target ORDER BY host, from_shard",
		numbers, numbers, len(shards), ClickHouseDatabase, schema.DistributedTable, where))
	cancel()
	if err != nil {
		return res, fmt.Errorf("reading the hosts per shard: %w", err)
	}
	for _, r := range rows.Rows {
		if len(r) < 5 {
			continue
		}
		to := int(toInt(r[2]))
		res.Moves = append(res.Moves, RebalanceMove{From: int(toInt(r[0])), Host: fmt.Sprint(r[1]), To: to, ToPlace: loc.PlaceOf(to), Rows: toInt(r[3]), RawBytes: toInt(r[4])})
	}
	if len(res.Moves) == 0 {
		log.Infof("every host's events are on the shard the hash picks; nothing to move")
		return res, nil
	}
	for _, m := range res.Moves {
		log.Infof("%s: %d events (%s raw) on shard %d, the hash picks shard %d", m.Host, m.Rows, Human(m.RawBytes), m.From, m.To)
	}
	if opt.DryRun {
		log.Infof("dry run: nothing moved; without --dry-run each host is copied to its shard, counted there and deleted from the old one")
		return res, nil
	}

	log.Step("Moving")
	st, _, err := OpenState(ctx, p, client)
	if err != nil {
		return res, fmt.Errorf("state store: %w", err)
	}
	defer st.Close()
	for i := range res.Moves {
		m := &res.Moves[i]
		if err := moveHost(ctx, log, st, client, replicas[m.From], m); err != nil {
			m.Error = err.Error()
			return res, fmt.Errorf("%s from shard %d to %d: %w; run again once it is fixed: the hosts moved stay moved, and this one resumes", m.Host, m.From, m.To, err)
		}
	}
	return res, nil
}

// RebalanceDocument is the rebalance's journal in the state store: per
// host being moved, what the move found before copying, so a run that
// stopped knows on the next one whether the copy landed.
const RebalanceDocument = "cluster/rebalance.json"

// rebalanceEntry is one host's move in the journal. Bound is the old
// shard's newest _indextime for the host when the move began: the rows up
// to it move. Rows is how many those are, and Before how many rows of the
// host up to Bound the new shard held already (events that reached it
// before the old shard stopped getting them); the copy is right when the
// new shard holds Before+Rows.
type rebalanceEntry struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Bound  string `json:"bound"`
	Rows   int64  `json:"rows"`
	Before int64  `json:"before"`
}

func readJournal(st state.Store) (map[string]rebalanceEntry, string, error) {
	data, version, err := st.Read(RebalanceDocument)
	if errors.Is(err, state.ErrNotFound) {
		return map[string]rebalanceEntry{}, state.Absent, nil
	}
	if err != nil {
		return nil, "", err
	}
	j := map[string]rebalanceEntry{}
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, "", fmt.Errorf("%s: %w", RebalanceDocument, err)
	}
	return j, version, nil
}

// setJournal writes host's entry, or removes it when e is nil.
func setJournal(st state.Store, host string, e *rebalanceEntry) error {
	for attempt := 0; ; attempt++ {
		j, version, err := readJournal(st)
		if err != nil {
			return err
		}
		if e == nil {
			delete(j, host)
		} else {
			j[host] = *e
		}
		data, err := json.Marshal(j)
		if err != nil {
			return err
		}
		if _, err := st.Write(RebalanceDocument, data, version); errors.Is(err, state.ErrConflict) && attempt < 5 {
			continue
		} else if err != nil {
			return err
		}
		return nil
	}
}

// moveHost moves one host's events from its old shard (old, a replica of
// it) to the shard the hash picks, through this node's events_all, with
// its entry in the journal from before the copy until the delete.
func moveHost(ctx context.Context, log *Log, st state.Store, client, old *ch.Client, m *RebalanceMove) error {
	host := chString(m.Host)
	count := func(c *ch.Client, sql string) (int64, error) {
		qctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		r, err := c.Query(qctx, sql)
		if err != nil {
			return 0, err
		}
		if len(r.Rows) == 0 || len(r.Rows[0]) == 0 {
			return 0, errors.New("no answer")
		}
		return toInt(r.Rows[0][0]), nil
	}
	onNew := func(bound string) (int64, error) {
		place := m.ToPlace
		if place == 0 {
			place = m.To
		}
		return count(client, fmt.Sprintf("SELECT count() FROM `%s`.`%s` WHERE _shard_num = %d AND host = %s AND _indextime <= toDateTime64(%s, 3, 'UTC')", ClickHouseDatabase, schema.DistributedTable, place, host, chString(bound)))
	}
	journal, _, err := readJournal(st)
	if err != nil {
		return err
	}
	e, resumed := journal[m.Host]
	if resumed && (e.From != m.From || e.To != m.To) {
		return fmt.Errorf("the journal (%s) has this host moving from shard %d to %d; the shards changed since", RebalanceDocument, e.From, e.To)
	}
	copyNeeded := true
	if !resumed {
		qctx, cancel := context.WithTimeout(ctx, time.Minute)
		res, err := old.Query(qctx, fmt.Sprintf("SELECT count(), toString(max(_indextime)) FROM `%s`.`events` WHERE host = %s", ClickHouseDatabase, host))
		cancel()
		if err != nil || len(res.Rows) == 0 || len(res.Rows[0]) < 2 {
			return fmt.Errorf("counting on the old shard: %v", err)
		}
		e = rebalanceEntry{From: m.From, To: m.To, Rows: toInt(res.Rows[0][0]), Bound: fmt.Sprint(res.Rows[0][1])}
		if e.Rows == 0 {
			log.Infof("%s: nothing left on shard %d", m.Host, m.From)
			m.Moved = true
			return nil
		}
		if e.Before, err = onNew(e.Bound); err != nil {
			return fmt.Errorf("counting on the new shard: %w", err)
		}
		if err := setJournal(st, m.Host, &e); err != nil {
			return fmt.Errorf("the journal: %w", err)
		}
	} else {
		got, err := onNew(e.Bound)
		if err != nil {
			return fmt.Errorf("counting on the new shard: %w", err)
		}
		switch got {
		case e.Before + e.Rows:
			copyNeeded, m.Copied = false, true
			log.Infof("%s: the copy to shard %d landed in an earlier run", m.Host, m.To)
		case e.Before:
			log.Infof("%s: an earlier run stopped before its copy landed; copying again", m.Host)
		default:
			return fmt.Errorf("shard %d holds %d of the host's events up to %s, neither %d (before the copy) nor %d (after it); a copy was cut short, and this needs a look by hand (the journal is %s)", m.To, got, e.Bound, e.Before, e.Before+e.Rows, RebalanceDocument)
		}
	}
	upTo := fmt.Sprintf("_indextime <= toDateTime64(%s, 3, 'UTC')", chString(e.Bound))
	if copyNeeded {
		start := time.Now()
		cols := "`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`, `fields`"
		ictx, cancel := context.WithTimeout(ctx, time.Hour)
		err := old.Exec(ictx, fmt.Sprintf("INSERT INTO `%s`.`%s` (%s) SETTINGS async_insert = 0, distributed_foreground_insert = 1 SELECT %s FROM `%s`.`events` WHERE host = %s AND %s",
			ClickHouseDatabase, schema.DistributedTable, cols, cols, ClickHouseDatabase, host, upTo))
		cancel()
		if err != nil {
			return fmt.Errorf("copying: %w", err)
		}
		got, err := onNew(e.Bound)
		if err != nil {
			return fmt.Errorf("counting on the new shard: %w", err)
		}
		if got != e.Before+e.Rows {
			return fmt.Errorf("shard %d holds %d of the host's events up to %s, not %d+%d; the old shard keeps them", m.To, got, e.Bound, e.Before, e.Rows)
		}
		log.Infof("%s: %d events copied to shard %d in %s", m.Host, e.Rows, m.To, time.Since(start).Round(time.Millisecond))
	}
	dctx, cancel := context.WithTimeout(ctx, time.Hour)
	err = old.Exec(dctx, fmt.Sprintf("ALTER TABLE `%s`.`events` DELETE WHERE host = %s AND %s SETTINGS mutations_sync = 2", ClickHouseDatabase, host, upTo))
	cancel()
	if err != nil {
		return fmt.Errorf("deleting from the old shard (the copy stands): %w", err)
	}
	if err := setJournal(st, m.Host, nil); err != nil {
		return fmt.Errorf("the journal: %w", err)
	}
	m.Moved = true
	log.Infof("%s: deleted from shard %d", m.Host, m.From)
	return nil
}

// chString is a ClickHouse string literal.
func chString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}
