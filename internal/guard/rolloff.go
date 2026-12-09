// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

// A roll-off frees a filesystem that holds events by taking whole days
// off the events table, oldest first: the table is partitioned by day
// (schema.PartitionBy), and dropping a partition is the one deletion
// that frees space at once without needing free space first (a
// mutation rewrites the parts it changes, and ClickHouse reserves room
// for the new ones before it starts). A day's partition holds every
// index, so the events of the indexes that must stay (protected, the
// platform's own on the first pass, an exported index, and any index
// younger than its minimum days) are copied to a side table and the day
// is replaced by them in one statement (REPLACE PARTITION ... FROM): the
// day leaves for the other indexes and stays for these, at the cost of
// writing them once, and the events table is never without them, so two
// replicas of a shard doing it at once lose nothing (D448-4, D448-19).
//
// With a cold tier that is not on the same filesystem, a day is moved
// to the tier first (ALTER TABLE ... MOVE PARTITION), which frees the
// host's disk and keeps the events (D448-5).

// SideTable is the table a roll-off copies a day's kept events to, and
// replaces the day from.
const SideTable = "events_rolloff"

// Step actions.
const (
	StepDrop = "drop"
	StepMove = "move"
)

// IndexRows is one index of a day: its events, an estimate of their
// size on disk, and whether the step keeps them (and why).
type IndexRows struct {
	Index string `json:"index"`
	Rows  int64  `json:"rows"`
	Bytes int64  `json:"bytes"`
	Keep  bool   `json:"keep,omitempty"`
	Why   string `json:"why,omitempty"`
}

// Step is one day a roll-off takes.
type Step struct {
	Partition string `json:"partition"`
	Day       string `json:"day"`
	Action    string `json:"action"`
	// Bytes is what the step frees on the filesystem; Rows the events it
	// deletes (none for a move).
	Bytes     int64       `json:"bytes"`
	Rows      int64       `json:"rows"`
	KeptRows  int64       `json:"kept_rows,omitempty"`
	KeptBytes int64       `json:"kept_bytes,omitempty"`
	Indexes   []IndexRows `json:"indexes,omitempty"`
	// Pass is 1 for the ordinary indexes, 2 when the platform's own that
	// are not protected go too.
	Pass int `json:"pass,omitempty"`
}

// Plan is what a roll-off would do to bring a filesystem to a target.
type Plan struct {
	FS     string `json:"fs"`
	Mount  string `json:"mount"`
	Today  string `json:"today"`
	Used   int64  `json:"used"`
	Avail  int64  `json:"avail"`
	Target int64  `json:"target"`
	// TargetPct is the share the plan aims at (the resume point unless
	// asked otherwise), Need what it must free to reach it.
	TargetPct float64 `json:"target_pct"`
	Need      int64   `json:"need"`
	// Pending is what ClickHouse frees on its own within minutes (the
	// parts a merge replaced), counted before any day is deleted.
	Pending int64  `json:"pending,omitempty"`
	Steps   []Step `json:"steps"`
	Frees   int64  `json:"frees"`
	// Enough says the steps reach the target.
	Enough bool `json:"enough"`
	// Blocked are the days that may not go, with why.
	Blocked []string `json:"blocked,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// Summary is the plan in a sentence.
func (p Plan) Summary() string {
	if len(p.Steps) == 0 {
		if p.Note != "" {
			return p.Note
		}
		return "nothing may be rolled off"
	}
	var drops, moves int
	for _, s := range p.Steps {
		if s.Action == StepMove {
			moves++
		} else {
			drops++
		}
	}
	var parts []string
	if moves > 0 {
		parts = append(parts, fmt.Sprintf("move %d day(s) to the cold tier", moves))
	}
	if drops > 0 {
		parts = append(parts, fmt.Sprintf("delete %d day(s)", drops))
	}
	s := strings.Join(parts, " and ") + fmt.Sprintf(" (%s to %s), freeing about %s of the %s needed", p.Steps[0].Day, p.Steps[len(p.Steps)-1].Day, Human(p.Frees), Human(p.Need))
	if !p.Enough {
		s += "; that is not enough to reach the target, and ingestion stays halted until there is room"
	}
	return s
}

// Planner reads the events table's days and plans and runs roll-offs.
type Planner struct {
	Client *ch.Client
	DB     string
	// ColdVolume is the cold tier's volume, "" for none.
	ColdVolume string
	// Exported are the indexes the retention policy exports as their
	// days expire: a roll-off keeps them, since a day it deletes would
	// never be exported.
	Exported []string
	// State and Node keep the note of a roll-off step in flight, so an
	// engine that stops part way clears its side table when it starts.
	State state.Store
	Node  string
}

var partitionRe = regexp.MustCompile(`^[0-9]{8}$`)

// partInfo is one day of the table: its bytes on the filesystem being
// freed, on hot disks there (a move frees them), in all, and its rows.
type partInfo struct {
	id                  string
	onFS, hotOnFS, size int64
	rows                int64
	counts              map[string]int64
}

func dayOf(id string) string { return id[:4] + "-" + id[4:6] + "-" + id[6:] }

// ageDays is how many days before today a partition is (yesterday is 1).
func ageDays(id, today string) int {
	a, err1 := time.Parse("20060102", id)
	b, err2 := time.Parse("20060102", today)
	if err1 != nil || err2 != nil {
		return 0
	}
	return int(b.Sub(a).Hours() / 24)
}

func (p *Planner) q(ctx context.Context, sql string) ([][]any, error) {
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := p.Client.Query(qctx, sql)
	if err != nil {
		return nil, err
	}
	return res.Rows, nil
}

func (p *Planner) table(name string) string {
	return "`" + strings.ReplaceAll(p.DB, "`", "``") + "`.`" + name + "`"
}

// Plan works out the days to take off to bring fs to targetPct: moves
// to a cold tier first when it helps, then whole days, oldest first, in
// two passes (the platform's own unprotected indexes kept in the
// first). It changes nothing.
func (p *Planner) Plan(ctx context.Context, fs FS, s Settings, targetPct float64) (Plan, error) {
	pl := Plan{FS: fs.Key, Mount: fs.Mount, Used: fs.Used, Avail: fs.Avail, TargetPct: targetPct, Steps: []Step{}}
	capacity := fs.Used + fs.Avail
	pl.Target = int64(float64(capacity) * targetPct / 100)
	// What ClickHouse is about to free on its own is not bought with
	// events (D448-17): a day is deleted only for the rest.
	pl.Pending = fs.Pending
	pl.Need = max(fs.Used-fs.Pending-pl.Target, 0)
	if p.Client == nil {
		pl.Note = "ClickHouse is not reachable from this engine"
		return pl, errors.New(pl.Note)
	}
	rows, err := p.q(ctx, "SELECT toYYYYMMDD(now(), 'UTC')")
	if err != nil {
		return pl, err
	}
	if len(rows) == 1 {
		pl.Today = str(rows[0], 0)
	}
	if !partitionRe.MatchString(pl.Today) {
		return pl, fmt.Errorf("ClickHouse's date %q is not a day", pl.Today)
	}
	if len(fs.Disks) == 0 {
		pl.Note = fmt.Sprintf("the filesystem at %s holds no ClickHouse disk, so deleting events frees nothing on it; free space there by hand", fs.Mount)
		return pl, nil
	}
	if pl.Need == 0 {
		pl.Enough = true
		pl.Note = fmt.Sprintf("the filesystem at %s is already at or below %g%%", fs.Mount, targetPct)
		if fs.Pending > 0 && fs.Used > pl.Target {
			pl.Note = fmt.Sprintf("nothing needs to go: ClickHouse frees %s on the filesystem at %s within minutes (parts a merge replaced), which brings it to %g%%", Human(fs.Pending), fs.Mount, targetPct)
		}
		return pl, nil
	}
	hot, coldOnFS, err := p.volumes(ctx, fs)
	if err != nil {
		return pl, err
	}
	parts, err := p.parts(ctx, fs, hot, pl.Today)
	if err != nil {
		return pl, err
	}
	if len(parts) == 0 {
		pl.Note = fmt.Sprintf("the events table has no day before today on %s", fs.Mount)
		return pl, nil
	}
	if err := p.counts(ctx, parts); err != nil {
		return pl, err
	}
	need := pl.Need
	// Moves first: the events stay, on the tier.
	if p.ColdVolume != "" && !coldOnFS {
		for _, pi := range parts {
			if need <= 0 {
				break
			}
			if pi.hotOnFS == 0 {
				continue
			}
			pl.Steps = append(pl.Steps, Step{Partition: pi.id, Day: dayOf(pi.id), Action: StepMove, Bytes: pi.hotOnFS})
			pl.Frees += pi.hotOnFS
			need -= pi.hotOnFS
			pi.onFS -= pi.hotOnFS
		}
	}
	blocked := map[string]string{}
	// A day with a step is not "kept" when the second pass finds only
	// what the first kept: it is listed once, as a step.
	stepped := map[string]bool{}
	for pass := 1; pass <= 2 && need > 0; pass++ {
		for _, pi := range parts {
			if need <= 0 {
				break
			}
			if pi.onFS <= 0 || pi.rows == 0 {
				continue
			}
			st, why := p.dropStep(pi, s, pl.Today, pass)
			if st == nil {
				if !stepped[pi.id] {
					blocked[pi.id] = why
				}
				continue
			}
			if st.KeptBytes > 0 && float64(st.KeptBytes)*1.2 > float64(fs.Avail) {
				if !stepped[pi.id] {
					blocked[pi.id] = fmt.Sprintf("its kept events (about %s) do not fit in the free space to be put aside", Human(st.KeptBytes))
				}
				continue
			}
			delete(blocked, pi.id)
			stepped[pi.id] = true
			pl.Steps = append(pl.Steps, *st)
			pl.Frees += st.Bytes
			need -= st.Bytes
			// What the day keeps stays for the second pass.
			kept := map[string]int64{}
			for _, ix := range st.Indexes {
				if ix.Keep {
					kept[ix.Index] = ix.Rows
				}
			}
			frac := float64(st.KeptRows) / float64(max(pi.rows, 1))
			pi.counts, pi.rows = kept, st.KeptRows
			pi.onFS = int64(float64(pi.onFS) * frac)
			pi.size = int64(float64(pi.size) * frac)
		}
	}
	ids := make([]string, 0, len(blocked))
	for id := range blocked {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		pl.Blocked = append(pl.Blocked, dayOf(id)+": "+blocked[id])
	}
	pl.Enough = need <= 0
	if len(pl.Steps) == 0 {
		pl.Note = "no day may go: today is never rolled off, and every older day holds only events the settings keep"
	}
	return pl, nil
}

// dropStep is a day's drop on a pass: which indexes go and which stay;
// nil, with why, when nothing may go.
func (p *Planner) dropStep(pi *partInfo, s Settings, today string, pass int) (*Step, string) {
	age := ageDays(pi.id, today)
	st := &Step{Partition: pi.id, Day: dayOf(pi.id), Action: StepDrop, Pass: pass}
	names := make([]string, 0, len(pi.counts))
	for ix := range pi.counts {
		names = append(names, ix)
	}
	sort.Strings(names)
	var keepWhy []string
	for _, ix := range names {
		n := pi.counts[ix]
		if n == 0 {
			continue
		}
		r := IndexRows{Index: ix, Rows: n}
		switch {
		case s.IsProtected(ix):
			r.Keep, r.Why = true, "protected"
		case slices.Contains(p.Exported, ix):
			r.Keep, r.Why = true, "exported as its days expire"
		case age < s.MinDaysOf(ix):
			r.Keep, r.Why = true, fmt.Sprintf("keeps %d day(s)", s.MinDaysOf(ix))
		case pass == 1 && slices.Contains(PlatformIndexes, ix):
			r.Keep, r.Why = true, "the platform's own, which go last"
		}
		share := float64(n) / float64(max(pi.rows, 1))
		r.Bytes = int64(float64(pi.size) * share)
		if r.Keep {
			st.KeptRows += n
			st.KeptBytes += r.Bytes
			keepWhy = append(keepWhy, ix+" "+r.Why)
		} else {
			st.Rows += n
			st.Bytes += int64(float64(pi.onFS) * share)
		}
		st.Indexes = append(st.Indexes, r)
	}
	if st.Rows == 0 {
		return nil, "every index of the day is kept (" + strings.Join(keepWhy, "; ") + ")"
	}
	return st, ""
}

// volumes says which of fs's ClickHouse disks are on the events table's
// hot volumes, and whether the cold volume has a disk on fs itself (a
// move would then free nothing).
func (p *Planner) volumes(ctx context.Context, fs FS) (map[string]bool, bool, error) {
	hot := map[string]bool{}
	for _, d := range fs.Disks {
		hot[d] = true
	}
	if p.ColdVolume == "" {
		return hot, false, nil
	}
	rows, err := p.q(ctx, fmt.Sprintf("SELECT volume_name, disks FROM system.storage_policies WHERE policy_name = (SELECT storage_policy FROM system.tables WHERE database = %s AND name = 'events')", quote(p.DB)))
	if err != nil {
		return nil, false, err
	}
	coldOnFS := false
	for _, r := range rows {
		if str(r, 0) != p.ColdVolume {
			continue
		}
		disks, _ := r[1].([]any)
		for _, d := range disks {
			name := fmt.Sprint(d)
			if slices.Contains(fs.Disks, name) {
				coldOnFS = true
			}
			delete(hot, name)
		}
	}
	return hot, coldOnFS, nil
}

// parts are the days before today with bytes on fs, oldest first, at
// most 120 of them.
func (p *Planner) parts(ctx context.Context, fs FS, hot map[string]bool, today string) ([]*partInfo, error) {
	rows, err := p.q(ctx, fmt.Sprintf("SELECT partition_id, disk_name, sum(bytes_on_disk), sum(rows) FROM system.parts WHERE active AND database = %s AND table = 'events' GROUP BY partition_id, disk_name", quote(p.DB)))
	if err != nil {
		return nil, err
	}
	by := map[string]*partInfo{}
	for _, r := range rows {
		id, disk, b, n := str(r, 0), str(r, 1), num(r, 2), num(r, 3)
		if !partitionRe.MatchString(id) || id >= today {
			continue
		}
		pi := by[id]
		if pi == nil {
			pi = &partInfo{id: id}
			by[id] = pi
		}
		pi.size += b
		pi.rows += n
		if slices.Contains(fs.Disks, disk) {
			pi.onFS += b
			if hot[disk] {
				pi.hotOnFS += b
			}
		}
	}
	var out []*partInfo
	for _, pi := range by {
		if pi.onFS > 0 {
			out = append(out, pi)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	if len(out) > 120 {
		out = out[:120]
	}
	return out, nil
}

// counts reads each day's events by index: the index column alone, per
// partition, which ClickHouse answers from the parts' primary key
// without reading the events.
func (p *Planner) counts(ctx context.Context, parts []*partInfo) error {
	ids := make([]string, len(parts))
	by := map[string]*partInfo{}
	for i, pi := range parts {
		ids[i] = quote(pi.id)
		pi.counts = map[string]int64{}
		by[pi.id] = pi
	}
	rows, err := p.q(ctx, fmt.Sprintf("SELECT _partition_id, `index`, count() FROM %s WHERE _partition_id IN (%s) GROUP BY 1, 2", p.table("events"), strings.Join(ids, ", ")))
	if err != nil {
		return err
	}
	for _, r := range rows {
		if pi := by[str(r, 0)]; pi != nil {
			pi.counts[str(r, 1)] += num(r, 2)
		}
	}
	for _, pi := range parts {
		var n int64
		for _, c := range pi.counts {
			n += c
		}
		pi.rows = n
	}
	return nil
}

// Journal is a roll-off step in flight: the day and the indexes kept.
// With the day replaced in one statement (D448-19) it only says a side
// table may be left to clear; the events table is never without the
// kept events.
type Journal struct {
	Partition string    `json:"partition"`
	Keep      []string  `json:"keep"`
	Rows      int64     `json:"rows"`
	Phase     string    `json:"phase"` // aside
	At        time.Time `json:"at"`
}

func (p *Planner) journalDoc() string {
	n := p.Node
	if n == "" {
		n = "local"
	}
	return "guard/journal/" + n + ".json"
}

func (p *Planner) writeJournal(j *Journal) error {
	if p.State == nil {
		return nil
	}
	if j == nil {
		return p.State.Remove(p.journalDoc())
	}
	j.At = time.Now().UTC()
	return state.Put(p.State, p.journalDoc(), j)
}

func (p *Planner) readJournal() (*Journal, error) {
	if p.State == nil {
		return nil, nil
	}
	var j Journal
	if err := state.Get(p.State, p.journalDoc(), &j); err != nil {
		return nil, err
	}
	if j.Partition == "" {
		return nil, nil
	}
	return &j, nil
}

func indexList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = quote(n)
	}
	return strings.Join(q, ", ")
}

// Run carries out one step and returns the events it deleted, counted
// as the step ran (another replica of the shard may have taken some of
// the day already). A day with no index kept is dropped. A day with
// kept indexes has their events copied to the side table, counted, and
// the day replaced by them in one statement (REPLACE PARTITION ... FROM):
// at no moment is the events table without them, so two replicas of a
// shard rolling off the same day at once both leave the kept events
// there, and a stop at any point leaves at most a side table to clear
// (D448-4, D448-19).
func (p *Planner) Run(ctx context.Context, st Step) (int64, error) {
	if !partitionRe.MatchString(st.Partition) {
		return 0, fmt.Errorf("%q is not a day's partition", st.Partition)
	}
	if st.Action == StepMove {
		if p.ColdVolume == "" {
			return 0, errors.New("no cold tier to move to")
		}
		return 0, p.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s MOVE PARTITION ID %s TO VOLUME %s", p.table("events"), quote(st.Partition), quote(p.ColdVolume)))
	}
	var keep []string
	for _, ix := range st.Indexes {
		if ix.Keep {
			if !ValidIndex(ix.Index) {
				return 0, fmt.Errorf("%q is not an index name", ix.Index)
			}
			keep = append(keep, ix.Index)
		}
	}
	gone, err := p.countDay(ctx, st.Partition, keep, false)
	if err != nil {
		return 0, err
	}
	if len(keep) == 0 {
		return gone, p.drop(ctx, st.Partition)
	}
	// The journal before the side table is made: a stop at any point from
	// here leaves at most a side table the journal names, which the next
	// start clears (Recover).
	if err := p.writeJournal(&Journal{Partition: st.Partition, Keep: keep, Phase: "aside"}); err != nil {
		return 0, fmt.Errorf("the roll-off's journal: %w", err)
	}
	clear := func() {
		p.dropSide(ctx)
		p.writeJournal(nil) // best effort: Recover clears what is left
	}
	n, err := p.aside(ctx, st.Partition, keep)
	if err != nil {
		clear()
		return 0, err
	}
	// An event of a kept index that arrived for this day while it was put
	// aside (Vector's buffer draining) would go with the replace: put the
	// day aside again until the count holds still, so the window is the
	// moment between this count and the replace (D448-20).
	for try := 0; try < 3 && n > 0; try++ {
		cur, err := p.countDay(ctx, st.Partition, keep, true)
		if err != nil {
			clear()
			return 0, err
		}
		if cur <= n {
			break
		}
		if n, err = p.aside(ctx, st.Partition, keep); err != nil {
			clear()
			return 0, err
		}
	}
	if n == 0 {
		// The kept indexes have no events left in the day (another
		// replica's step took the day as this one planned it): a drop.
		clear()
		return gone, p.drop(ctx, st.Partition)
	}
	if err := p.writeJournal(&Journal{Partition: st.Partition, Keep: keep, Rows: n, Phase: "aside"}); err != nil {
		clear()
		return 0, fmt.Errorf("the roll-off's journal: %w", err)
	}
	if err := p.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s REPLACE PARTITION ID %s FROM %s SETTINGS max_partition_size_to_drop = 0", p.table("events"), quote(st.Partition), p.table(SideTable))); err != nil {
		clear()
		return 0, fmt.Errorf("replacing the day with its kept events (nothing was deleted): %w", err)
	}
	// Checked, not assumed: the day holds the kept events, as many as
	// were put aside.
	have, err := p.countDay(ctx, st.Partition, keep, true)
	if err == nil && have < n {
		err = fmt.Errorf("the day holds %d of the %d kept events after the replace", have, n)
	}
	p.dropSide(ctx)
	if jerr := p.writeJournal(nil); jerr != nil && err == nil {
		err = jerr
	}
	return gone, err
}

// countDay counts a day's events of the kept indexes (in true) or of
// every other index (in false).
func (p *Planner) countDay(ctx context.Context, partition string, keep []string, in bool) (int64, error) {
	where := fmt.Sprintf("_partition_id = %s", quote(partition))
	if len(keep) > 0 {
		op := "NOT IN"
		if in {
			op = "IN"
		}
		where += fmt.Sprintf(" AND `index` %s (%s)", op, indexList(keep))
	} else if in {
		return 0, nil
	}
	rows, err := p.q(ctx, "SELECT count() FROM "+p.table("events")+" WHERE "+where)
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 {
		return 0, errors.New("no count of the day")
	}
	return num(rows[0], 0), nil
}

// sideTable makes the side table afresh as the events table is: its
// columns, codecs and skip indexes copied (AS), the same partition and
// sorting keys, and the same storage policy, which REPLACE PARTITION
// needs; on the plain engine, which may replace a replicated table's
// partition, and which no other replica shares.
func (p *Planner) sideTable(ctx context.Context) error {
	rows, err := p.q(ctx, fmt.Sprintf("SELECT storage_policy FROM system.tables WHERE database = %s AND name = 'events'", quote(p.DB)))
	if err != nil {
		return err
	}
	settings := ""
	if len(rows) == 1 {
		if pol := str(rows[0], 0); pol != "" && pol != "default" {
			if !ValidIndex(strings.ToLower(pol)) {
				return fmt.Errorf("the events table's storage policy %q is not a name the side table can take", pol)
			}
			settings = " SETTINGS storage_policy = " + quote(pol)
		}
	}
	if err := p.Client.Exec(ctx, "DROP TABLE IF EXISTS "+p.table(SideTable)+" SYNC"); err != nil {
		return err
	}
	return p.Client.Exec(ctx, fmt.Sprintf("CREATE TABLE %s AS %s ENGINE = MergeTree %s %s%s", p.table(SideTable), p.table("events"), schema.PartitionBy, schema.OrderBy, settings))
}

// aside copies a day's events of the kept indexes to a fresh side table
// and checks they all arrived; it returns how many.
func (p *Planner) aside(ctx context.Context, partition string, keep []string) (int64, error) {
	if err := p.sideTable(ctx); err != nil {
		return 0, fmt.Errorf("the side table: %w", err)
	}
	want, err := p.countDay(ctx, partition, keep, true)
	if err != nil {
		return 0, err
	}
	where := fmt.Sprintf("_partition_id = %s AND `index` IN (%s)", quote(partition), indexList(keep))
	if err := p.Client.Exec(ctx, "INSERT INTO "+p.table(SideTable)+" SELECT * FROM "+p.table("events")+" WHERE "+where); err != nil {
		p.dropSide(ctx)
		return 0, fmt.Errorf("putting the kept events aside: %w", err)
	}
	got, err := p.sideCount(ctx)
	if err != nil {
		p.dropSide(ctx)
		return 0, err
	}
	if got < want {
		p.dropSide(ctx)
		return 0, fmt.Errorf("putting the kept events aside: %d of %d arrived; the day was not touched", got, want)
	}
	return got, nil
}

func (p *Planner) sideCount(ctx context.Context) (int64, error) {
	rows, err := p.q(ctx, "SELECT count() FROM "+p.table(SideTable))
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 {
		return 0, errors.New("no count of the side table")
	}
	return num(rows[0], 0), nil
}

func (p *Planner) dropSide(ctx context.Context) {
	p.Client.Exec(ctx, "DROP TABLE IF EXISTS "+p.table(SideTable)+" SYNC") // best effort: the next step makes it afresh, and Recover clears it
}

// drop drops a day's partition. ClickHouse refuses to drop more than
// max_partition_size_to_drop (50 GB) unless told: the guard's drops are
// meant, so the query lifts it.
func (p *Planner) drop(ctx context.Context, partition string) error {
	return p.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s DROP PARTITION ID %s SETTINGS max_partition_size_to_drop = 0", p.table("events"), quote(partition)))
}

// Recover clears what a stopped step left: the side table. The events
// table is never without a day's kept events, so there is nothing to
// put back; nothing to do without a journal.
func (p *Planner) Recover(ctx context.Context) (string, error) {
	j, err := p.readJournal()
	if err != nil || j == nil {
		return "", err
	}
	p.dropSide(ctx)
	if err := p.writeJournal(nil); err != nil {
		return "", err
	}
	if !partitionRe.MatchString(j.Partition) {
		return "", nil
	}
	return "a roll-off of " + dayOf(j.Partition) + " stopped part way; its kept events were never out of the events table, and the side table is cleared", nil
}

// BackupRunning says ClickHouse is writing a backup now; a roll-off
// waits for it (the backup holds the parts, so a drop would free
// nothing until it ends, and the night's backup is kept whole).
func (p *Planner) BackupRunning(ctx context.Context) bool {
	if p.Client == nil {
		return false
	}
	rows, err := p.q(ctx, "SELECT count() FROM system.backups WHERE status = 'CREATING_BACKUP'")
	return err == nil && len(rows) == 1 && num(rows[0], 0) > 0
}
