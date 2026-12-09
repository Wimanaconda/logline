// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package summary keeps the summaries of docs/SUMMARIES.md: saved stats
// and timechart searches whose aggregate states are kept per bucket of a
// span in a ClickHouse AggregatingMergeTree table, filled as events
// arrive and backfilled for the past, which the planner reads in place
// of the events for the times they cover (plan/summary.go).
//
// The definitions and their progress are one state-store document,
// summaries.json. The tables are ClickHouse's: summary_<id> (on a
// cluster of shards one per shard, replicated within it, with
// summary_<id>_all the Distributed table over them) and, for a summary a
// materialized view fills, summary_<id>_mv.
package summary

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// Document is the state-store document that holds the summaries.
const Document = "summaries.json"

// How a summary is filled.
const (
	// ModeView: a materialized view fills the buckets from the summary's
	// boundary on as events are inserted; a backfill fills the times
	// before it.
	ModeView = "view"
	// ModeRollup: the leader inserts each bucket once it has closed (its
	// end is Settle in the past), for a search a materialized view
	// cannot run: one that uses search-time fields, a lookup or a
	// dictionary, which the inserted rows alone do not carry.
	ModeRollup = "rollup"
)

// A summary's state.
const (
	StateActive = "active"
	StatePaused = "paused"
	StateFailed = "failed"
)

// A backfill's state.
const (
	BackfillRunning   = "running"
	BackfillDone      = "done"
	BackfillFailed    = "failed"
	BackfillCancelled = "cancelled"
)

// Defaults.
const (
	// Settle is how long after a bucket ends a roll-up or a backfill
	// reads it, so events still on their way are in it; and how long an
	// event indexed at a time takes to be in ClickHouse, which the
	// index-time mark of the late events stays behind now by.
	Settle = 2 * time.Minute
	// DefaultLookBackMinutes is how far back, by default, the buckets a
	// roll-up or a backfill filled take the events that arrive late
	// (Summary.LookBackMinutes).
	DefaultLookBackMinutes = 60
	// MaxLookBackMinutes bounds the look-back: a week.
	MaxLookBackMinutes = 7 * 24 * 60
	// lateEvery is how often a summary that only takes late events steps.
	lateEvery = time.Minute
	// Chunk is the length of time one backfill step fills.
	Chunk = 24 * time.Hour
	// DefaultRetentionDays is how long a summary keeps its buckets when
	// it is made without a retention.
	DefaultRetentionDays = 400
	// MaxBackfillDays bounds a backfill.
	MaxBackfillDays = 3660
	// maxRollup bounds what one roll-up step inserts.
	maxRollup = 24 * time.Hour
)

// Summary is one summary.
type Summary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Owner       string `json:"owner"`
	// Shared lets everyone who may search, and reads all of its indexes,
	// read it (and have their searches use it); otherwise only its owner.
	Shared bool   `json:"shared"`
	Query  string `json:"query"`
	// ExpandedQuery is Query with its macros as they were when the
	// summary was made or last rebuilt: what every fill reads, so a
	// macro changed later does not change what it holds. A summary made
	// before it was kept gets one from Query at the first tick.
	ExpandedQuery string `json:"expanded_query,omitempty"`
	// Refused says why the fills stopped: the expanded search names
	// indexes outside Indexes, the ones its readers are checked for. The
	// summary is paused until a rebuild checks its owner's access again.
	Refused string `json:"refused,omitempty"`
	Span    string `json:"span"`
	// Kind is stats or timechart; By the BY fields; Indexes the indexes
	// the search names.
	Kind    string   `json:"kind"`
	By      []string `json:"by,omitempty"`
	Indexes []string `json:"indexes"`
	// Mode is ModeView or ModeRollup; ModeWhy says why a roll-up.
	Mode    string `json:"mode"`
	ModeWhy string `json:"mode_why,omitempty"`
	// RetentionDays is how long the buckets are kept; 0 keeps them.
	RetentionDays int    `json:"retention_days"`
	State         string `json:"state"`
	Error         string `json:"error,omitempty"`
	// Template, States and Keys are what the search compiled to when the
	// summary was made (plan.SummaryShape).
	Template string               `json:"template"`
	States   []chsql.SummaryState `json:"states"`
	Keys     []string             `json:"keys"`
	// Boundary is, for a view, the first time its materialized view
	// fills (the times before are the backfill's), and for a roll-up
	// the end of the last bucket rolled up.
	Boundary time.Time `json:"boundary"`
	// Covered are the times the table holds in full.
	Covered []chsql.TimeRange `json:"covered"`
	// LookBackMinutes is how far back from the index-time mark the
	// buckets a roll-up or a backfill filled take the events that arrive
	// late; nil is DefaultLookBackMinutes, 0 none (D351-2).
	LookBackMinutes *int `json:"look_back_minutes,omitempty"`
	// IndexedTo is the index-time mark: the buckets in Refill hold every
	// event of their times whose _indextime is before it. Zero until the
	// first step of a summary made before the look-back.
	IndexedTo time.Time `json:"indexed_to,omitzero"`
	// Refill are the times a roll-up or a backfill filled with the
	// events indexed before the mark, within the look-back: each step
	// adds the events of these times indexed since the last mark.
	Refill []chsql.TimeRange `json:"refill,omitempty"`
	// BackfillFrom is how far back the summary was asked to reach,
	// which a rebuild fills again.
	BackfillFrom time.Time `json:"backfill_from,omitzero"`
	Backfill     *Backfill `json:"backfill,omitempty"`
	// Hits counts the searches that read it; LastUsed is the latest.
	Hits     int64     `json:"hits"`
	LastUsed time.Time `json:"last_used,omitzero"`
	// Rebuilds counts the times its table was emptied and filled again.
	Rebuilds  int       `json:"rebuilds,omitempty"`
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"created_by"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	// From is where it was made from: a search, or a dashboard's panel
	// ("dashboard:<id>/<panel>").
	From string `json:"from,omitempty"`
}

// Backfill is a summary's fill of the past, newest day first, so the
// times next to what the summary already covers fill first and every
// step lengthens what a search can read from it.
type Backfill struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Next is the end of the next step: the step fills back from it.
	Next    time.Time  `json:"next"`
	Steps   int        `json:"steps"`
	Done    int        `json:"done"`
	State   string     `json:"state"`
	Error   string     `json:"error,omitempty"`
	Actor   string     `json:"actor"`
	Started time.Time  `json:"started"`
	Ended   *time.Time `json:"ended,omitempty"`
	// Waiting are the times whose buckets have not settled yet (the part
	// of the newest step after now less Settle): they fill once they have.
	Waiting []chsql.TimeRange `json:"waiting,omitempty"`
	// Filled is how much of [From, To) is filled, in seconds.
	Filled int64 `json:"filled_s"`
}

// Total is the length of the backfill in seconds.
func (b *Backfill) Total() int64 { return int64(b.To.Sub(b.From) / time.Second) }

// Table is the summary's table on each node.
func (s *Summary) Table() string { return "summary_" + s.ID }

// View is its materialized view's name.
func (s *Summary) View() string { return "summary_" + s.ID + "_mv" }

// AllTable is the Distributed table over the shards' tables.
func (s *Summary) AllTable() string { return "summary_" + s.ID + "_all" }

// SpanDuration is the span's length.
func (s *Summary) SpanDuration() time.Duration {
	d, _ := plan.ValidSummarySpan(s.Span) // cannot fail: checked when the summary was made
	return d
}

// LookBack is how far back the buckets a fill read take late events.
func (s *Summary) LookBack() time.Duration {
	if s.LookBackMinutes == nil {
		return DefaultLookBackMinutes * time.Minute
	}
	return time.Duration(*s.LookBackMinutes) * time.Minute
}

// lateFloor is the first bucket within the look-back of the mark: a
// fill reads the buckets from there on with the events indexed before
// the mark, and the later steps add the rest; the buckets before it it
// reads whole. Zero when the summary takes no late events.
func (s *Summary) lateFloor(mark time.Time) time.Time {
	l := s.LookBack()
	if l <= 0 || mark.IsZero() {
		return time.Time{}
	}
	return mark.Add(-l).Truncate(s.SpanDuration())
}

// markAt is the index-time mark at now: Settle back, so the events
// indexed before it are in ClickHouse, to the millisecond _indextime
// keeps.
func markAt(now time.Time) time.Time { return now.UTC().Add(-Settle).Truncate(time.Millisecond) }

func validLookBack(m *int) error {
	if m != nil && (*m < 0 || *m > MaxLookBackMinutes) {
		return fmt.Errorf("look_back_minutes is 0 (none) to %d (a week)", MaxLookBackMinutes)
	}
	return nil
}

// CoveredFrom and CoveredTo bound what the summary holds: the earliest
// covered time and the end of the latest covered range (zero when it
// runs to now).
func (s *Summary) CoveredFrom() time.Time {
	if len(s.Covered) == 0 {
		return time.Time{}
	}
	return s.Covered[0].From
}

// ReadCovered is what a search may read from it at now: the covered
// times, after its retention, and for a paused view without the times
// its materialized view no longer fills.
func (s *Summary) ReadCovered(now time.Time) []chsql.TimeRange {
	var out []chsql.TimeRange
	floor := time.Time{}
	if s.RetentionDays > 0 {
		floor = now.Add(-time.Duration(s.RetentionDays) * 24 * time.Hour).Truncate(s.SpanDuration()).Add(s.SpanDuration())
	}
	for _, r := range s.Covered {
		if !floor.IsZero() && r.From.Before(floor) {
			if !r.Open() && !r.To.After(floor) {
				continue
			}
			r.From = floor
		}
		out = append(out, r)
	}
	return out
}

// Lag is how far behind the newest events the summary is: 0 for a view
// filling live; for a roll-up, how long ago its last bucket ended.
func (s *Summary) Lag(now time.Time) time.Duration {
	if s.Mode == ModeView && s.State == StateActive {
		return 0
	}
	end := s.Boundary
	if n := len(s.Covered); n > 0 && !s.Covered[n-1].Open() {
		end = s.Covered[n-1].To
	}
	if end.IsZero() || end.After(now) {
		return 0
	}
	return now.Sub(end)
}

// Manager keeps the summaries: their definitions in the state store,
// their tables in ClickHouse, and the fills.
type Manager struct {
	State    state.Store
	Database string
	Logger   *slog.Logger
	// Client is the engine's ClickHouse account; set by the server.
	Client *ch.Client
	// Cluster names the cluster of shards the tables are made on and
	// read across, "" on one host; set by the server.
	Cluster func() string
	// Options are the planning options an account's searches compile
	// under (its search-time fields and lookups); set by the server.
	Options func(owner string) plan.Options
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// HoldBackfills, when it says so, makes the backfills wait (resource
	// protection, while ingestion is halted or memory is critical); the
	// regular fills go on. Set by the server; nil never holds.
	HoldBackfills func() bool

	// insertHook, set by tests, takes what a fill inserts in place of
	// ClickHouse.
	insertHook func(s *Summary, parts []chsql.FillPart) error

	mu       sync.Mutex // one change of the tables at a time
	hitsMu   sync.Mutex
	hits     map[string]int64
	lastUsed map[string]time.Time
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) cluster() string {
	if m.Cluster == nil {
		return ""
	}
	return m.Cluster()
}

func (m *Manager) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.Default()
	}
	return m.Logger
}

// ErrNotFound is a summary that is not there.
var ErrNotFound = errors.New("no such summary")

type document struct {
	Summaries []*Summary `json:"summaries"`
}

// List returns every summary, by name.
func (m *Manager) List() ([]*Summary, error) {
	var d document
	if err := state.Get(m.State, Document, &d); err != nil {
		return nil, err
	}
	sort.Slice(d.Summaries, func(i, j int) bool { return d.Summaries[i].Name < d.Summaries[j].Name })
	return d.Summaries, nil
}

// Get returns one summary.
func (m *Manager) Get(id string) (*Summary, error) {
	all, err := m.List()
	if err != nil {
		return nil, err
	}
	for _, s := range all {
		if s.ID == id {
			return s, nil
		}
	}
	return nil, ErrNotFound
}

// update changes one summary in the document; fn returning
// state.ErrUnchanged writes nothing.
func (m *Manager) update(id string, fn func(s *Summary) error) (*Summary, error) {
	var out *Summary
	var d document
	err := state.UpdateJSON(m.State, Document, &d, func() error {
		for _, s := range d.Summaries {
			if s.ID == id {
				if err := fn(s); err != nil {
					return err
				}
				out = s
				return nil
			}
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

var nameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)

// ValidName checks a summary's name, which `from summary=<name>` takes.
func ValidName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("a summary's name starts with a letter and has letters, digits, _, . and - (64 at most), not %q", name)
	}
	return nil
}

// Request is what makes a summary.
type Request struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	Query         string `json:"query"`
	Span          string `json:"span"`
	Shared        bool   `json:"shared"`
	BackfillDays  int    `json:"backfill_days"`
	RetentionDays int    `json:"retention_days"`
	// Mode forces a roll-up when "rollup"; "" or "auto" picks.
	Mode string `json:"mode"`
	From string `json:"from"`
	// LookBackMinutes is Summary.LookBackMinutes; nil is the default.
	LookBackMinutes *int `json:"look_back_minutes"`
	// Allow, when set, checks the indexes the search names, its macros
	// expanded once for both the check and the summary: the maker must
	// read every one.
	Allow func(indexes []string) error `json:"-"`
}

// Check compiles a request's search under owner's options and says
// what the summary would be, without making it.
func (m *Manager) Check(req Request, owner string) (*plan.SummaryShape, error) {
	if req.Span == "" {
		return nil, errors.New("a summary needs a span, such as 5m or 1h")
	}
	return plan.CompileSummary(req.Query, req.Span, m.Options(owner))
}

func newID() string {
	var b [5]byte
	_, _ = rand.Read(b[:]) // cannot fail: crypto/rand never returns an error on the supported systems
	return hex.EncodeToString(b[:])
}

// Create makes a summary: its record, its table, its materialized view
// for a view, and the backfill when one is asked for.
func (m *Manager) Create(ctx context.Context, req Request, owner, actor string) (*Summary, error) {
	if err := ValidName(req.Name); err != nil {
		return nil, err
	}
	req.Query = strings.TrimSpace(req.Query)
	if req.Span == "" {
		return nil, errors.New("a summary needs a span, such as 5m or 1h")
	}
	// The macros are expanded once: the indexes checked, the shape and
	// every later fill come from the same text.
	expanded, err := spl.Expand(req.Query)
	if err != nil {
		return nil, err
	}
	sh, err := plan.CompileSummaryExpanded(expanded, req.Span, m.Options(owner))
	if err != nil {
		return nil, err
	}
	if req.Allow != nil {
		if err := req.Allow(sh.Indexes); err != nil {
			return nil, err
		}
	}
	if req.BackfillDays < 0 || req.BackfillDays > MaxBackfillDays {
		return nil, fmt.Errorf("a backfill reaches back 0 to %d days", MaxBackfillDays)
	}
	if req.RetentionDays < 0 {
		return nil, errors.New("retention_days is 0 (keep) or more")
	}
	if err := validLookBack(req.LookBackMinutes); err != nil {
		return nil, err
	}
	all, err := m.List()
	if err != nil {
		return nil, err
	}
	for _, s := range all {
		if s.Name == req.Name {
			return nil, fmt.Errorf("there is a summary named %s already", req.Name)
		}
	}
	now := m.now().UTC()
	s := &Summary{ID: newID(), Name: req.Name, Description: strings.TrimSpace(req.Description), Owner: owner, Shared: req.Shared,
		Query: req.Query, ExpandedQuery: expanded, Span: req.Span, Kind: sh.Kind, By: sh.By, Indexes: sh.Indexes, Mode: ModeView,
		RetentionDays: req.RetentionDays, State: StateActive, Template: sh.Template, States: sh.States, Keys: sh.Keys,
		Created: now, CreatedBy: actor, Updated: now, UpdatedBy: actor, From: req.From,
		LookBackMinutes: req.LookBackMinutes, IndexedTo: markAt(now)}
	if !sh.Viewable || req.Mode == ModeRollup {
		s.Mode, s.ModeWhy = ModeRollup, sh.Why
		if sh.Viewable {
			s.ModeWhy = "asked for"
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.createTables(ctx, s); err != nil {
		m.dropTables(context.WithoutCancel(ctx), s) // best effort: what was made of it goes
		return nil, err
	}
	if err := m.startFill(ctx, s, now); err != nil {
		m.dropTables(context.WithoutCancel(ctx), s) // best effort: what was made of it goes
		return nil, err
	}
	if req.BackfillDays > 0 {
		s.BackfillFrom = now.Add(-time.Duration(req.BackfillDays) * 24 * time.Hour).Truncate(s.SpanDuration())
		s.Backfill = newBackfill(s, s.BackfillFrom, actor, now)
	}
	var d document
	err = state.UpdateJSON(m.State, Document, &d, func() error {
		for _, x := range d.Summaries {
			if x.Name == s.Name {
				return fmt.Errorf("there is a summary named %s already", s.Name)
			}
		}
		d.Summaries = append(d.Summaries, s)
		return nil
	})
	if err != nil {
		m.dropTables(context.WithoutCancel(ctx), s) // best effort: the record was not kept, so neither is the table
		return nil, err
	}
	return s, nil
}

// fillOptions are the options the summary's fill queries compile under:
// its owner's.
func (m *Manager) fillOptions(s *Summary) plan.Options {
	o := m.Options(s.Owner)
	o.Database = m.Database
	return o
}

// fill is the summary's fill query over ranges.
func (m *Manager) fill(s *Summary, ranges []chsql.TimeRange) (string, error) {
	return m.fillParts(s, ranges, nil)
}

// fillParts is the summary's fill query over ranges, or parts when there
// are any: from its expanded search (fillText), never from Query with
// today's macros.
func (m *Manager) fillParts(s *Summary, ranges []chsql.TimeRange, parts []chsql.FillPart) (string, error) {
	text, err := fillText(s)
	if err != nil {
		return "", err
	}
	return plan.SummaryFillExpanded(text, s.Span, ranges, parts, m.fillOptions(s))
}

// RefusedError is a fill refused because the summary's search names
// indexes outside the ones its readers are checked for.
type RefusedError struct {
	Indexes []string // the indexes outside the summary's
}

func (e *RefusedError) Error() string {
	return "the summary's search reads indexes its readers were not checked for (" + strings.Join(e.Indexes, ", ") + "); rebuild it to check them again"
}

// fillText is the text every fill of the summary compiles: its search
// with the macros expanded when it was made (ExpandedQuery), checked
// first against the indexes its readers are checked for (Indexes). A
// summary not yet given its expanded text (made before it was kept) is
// expanded now and held to the same check.
func fillText(s *Summary) (string, error) {
	text := s.ExpandedQuery
	if text == "" {
		var err error
		if text, err = spl.Expand(s.Query); err != nil {
			return "", err
		}
	}
	if err := checkIndexes(s, text); err != nil {
		return "", err
	}
	return text, nil
}

// checkIndexes refuses an expanded search that names an index outside
// the summary's Indexes (a RefusedError).
func checkIndexes(s *Summary, text string) error {
	names, err := plan.SummaryIndexesOf(text)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return &RefusedError{Indexes: []string{"(every index: the search names none)"}}
	}
	var outside []string
	for _, n := range names {
		if !slices.ContainsFunc(s.Indexes, func(ix string) bool { return strings.EqualFold(ix, n) }) {
			outside = append(outside, n)
		}
	}
	if len(outside) > 0 {
		return &RefusedError{Indexes: outside}
	}
	return nil
}

func (m *Manager) on() string {
	if c := m.cluster(); c != "" {
		return " ON CLUSTER " + chsql.Quote(c)
	}
	return ""
}

func (m *Manager) qualified(table string) string {
	return chsql.Quote(m.Database) + "." + chsql.Quote(table)
}

// ReadTable is the table a search reads the summary from.
func (m *Manager) ReadTable(s *Summary) string {
	if m.cluster() != "" {
		return m.qualified(s.AllTable())
	}
	return m.qualified(s.Table())
}

// createTables makes the summary's table: an AggregatingMergeTree whose
// columns are the fill query's, made from it with no rows; on a cluster
// one per node, replicated within each shard, and the Distributed table
// over the shards.
func (m *Manager) createTables(ctx context.Context, s *Summary) error {
	empty, err := m.fill(s, []chsql.TimeRange{{From: time.Unix(0, 0), To: time.Unix(0, 0)}})
	if err != nil {
		return err
	}
	engine := "AggregatingMergeTree"
	if m.cluster() != "" {
		engine = "ReplicatedAggregatingMergeTree"
	}
	ttl := ""
	if s.RetentionDays > 0 {
		ttl = fmt.Sprintf("\nTTL toDateTime(`_time`) + INTERVAL %d DAY", s.RetentionDays)
	}
	create := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s%s\nENGINE = %s\nPARTITION BY toYYYYMM(`_time`)\nORDER BY %s%s\nSETTINGS allow_nullable_key = 1\nEMPTY AS\n%s",
		m.qualified(s.Table()), m.on(), engine, chsql.SummaryOrderBy(s.Keys), ttl, empty)
	if err := m.Client.Exec(ctx, create); err != nil {
		return fmt.Errorf("making the summary's table: %w", err)
	}
	if c := m.cluster(); c != "" {
		dist := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s%s AS %s\nENGINE = Distributed(%s, %s, %s, rand())",
			m.qualified(s.AllTable()), m.on(), m.qualified(s.Table()), chsql.Quote(c), chsql.Quote(m.Database), chsql.Quote(s.Table()))
		if err := m.Client.Exec(ctx, dist); err != nil {
			return fmt.Errorf("making the Distributed table over the shards' summaries: %w", err)
		}
	}
	return nil
}

// dropTables drops what a summary has in ClickHouse, best effort.
func (m *Manager) dropTables(ctx context.Context, s *Summary) error {
	var errs []error
	for _, t := range []string{s.View(), s.AllTable(), s.Table()} {
		sync := ""
		if m.cluster() != "" {
			sync = " SYNC"
		}
		if err := m.Client.Exec(ctx, "DROP TABLE IF EXISTS "+m.qualified(t)+m.on()+sync); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// startFill starts filling a summary from now on: for a view its
// materialized view from the next bucket but one (so no event of a
// bucket it fills went in before it), for a roll-up from the last
// closed bucket.
func (m *Manager) startFill(ctx context.Context, s *Summary, now time.Time) error {
	span := s.SpanDuration()
	if s.Mode == ModeRollup {
		s.Boundary = now.Add(-Settle).Truncate(span)
		return nil
	}
	// The next bucket that starts at least Settle from now: every event
	// inserted before the view exists is older than that (an event from
	// the future aside), so no bucket the view fills lacks one.
	s.Boundary = now.Add(Settle).Truncate(span).Add(span)
	sql, err := m.fill(s, []chsql.TimeRange{{From: s.Boundary}})
	if err != nil {
		return err
	}
	view := fmt.Sprintf("CREATE MATERIALIZED VIEW IF NOT EXISTS %s%s TO %s AS\n%s", m.qualified(s.View()), m.on(), m.qualified(s.Table()), sql)
	if err := m.Client.Exec(ctx, view); err != nil {
		return fmt.Errorf("making the summary's materialized view: %w", err)
	}
	s.Covered = plan.MergeRanges(append(s.Covered, chsql.TimeRange{From: s.Boundary}))
	return nil
}

// newBackfill fills [from, the earliest time the summary covers or will).
func newBackfill(s *Summary, from time.Time, actor string, now time.Time) *Backfill {
	to := s.Boundary
	if f := s.CoveredFrom(); !f.IsZero() && f.Before(to) {
		to = f
	}
	if !from.Before(to) {
		return nil
	}
	return rangeBackfill(from, to, actor, now)
}

func rangeBackfill(from, to time.Time, actor string, now time.Time) *Backfill {
	steps := int((to.Sub(from) + Chunk - 1) / Chunk)
	return &Backfill{From: from, To: to, Next: to, Steps: steps, State: BackfillRunning, Actor: actor, Started: now}
}

// StartBackfill fills the summary back to days before now.
func (m *Manager) StartBackfill(id string, days int, actor string) (*Summary, error) {
	if days <= 0 || days > MaxBackfillDays {
		return nil, fmt.Errorf("a backfill reaches back 1 to %d days", MaxBackfillDays)
	}
	now := m.now().UTC()
	return m.update(id, func(s *Summary) error {
		if s.Backfill != nil && s.Backfill.State == BackfillRunning {
			return errors.New("a backfill is running; cancel it first")
		}
		from := now.Add(-time.Duration(days) * 24 * time.Hour).Truncate(s.SpanDuration())
		b := newBackfill(s, from, actor, now)
		if b == nil {
			return fmt.Errorf("the summary reaches back to %s already", s.CoveredFrom().Format(time.RFC3339))
		}
		s.Backfill = b
		if s.BackfillFrom.IsZero() || from.Before(s.BackfillFrom) {
			s.BackfillFrom = from
		}
		s.Updated, s.UpdatedBy = now, actor
		return nil
	})
}

// CancelBackfill stops a running backfill; what it filled stays.
func (m *Manager) CancelBackfill(id, actor string) (*Summary, error) {
	now := m.now().UTC()
	return m.update(id, func(s *Summary) error {
		if s.Backfill == nil || s.Backfill.State != BackfillRunning {
			return errors.New("no backfill is running")
		}
		s.Backfill.State, s.Backfill.Ended = BackfillCancelled, &now
		s.Updated, s.UpdatedBy = now, actor
		return nil
	})
}

// Change is what may change of a summary without filling it again.
type Change struct {
	Name          *string `json:"name"`
	Description   *string `json:"description"`
	Shared        *bool   `json:"shared"`
	RetentionDays *int    `json:"retention_days"`
	// LookBackMinutes changes the look-back. The buckets already out of
	// the old one take no late events again: only those a fill read with
	// the mark do (Refill).
	LookBackMinutes *int `json:"look_back_minutes"`
}

// Update changes a summary's name, description, sharing, retention and
// look-back.
func (m *Manager) Update(ctx context.Context, id string, c Change, actor string) (*Summary, error) {
	if c.Name != nil {
		if err := ValidName(*c.Name); err != nil {
			return nil, err
		}
		all, err := m.List()
		if err != nil {
			return nil, err
		}
		for _, s := range all {
			if s.Name == *c.Name && s.ID != id {
				return nil, fmt.Errorf("there is a summary named %s already", *c.Name)
			}
		}
	}
	if c.RetentionDays != nil && *c.RetentionDays < 0 {
		return nil, errors.New("retention_days is 0 (keep) or more")
	}
	if err := validLookBack(c.LookBackMinutes); err != nil {
		return nil, err
	}
	now := m.now().UTC()
	var ttlChange *Summary
	s, err := m.update(id, func(s *Summary) error {
		if c.Name != nil {
			s.Name = *c.Name
		}
		if c.Description != nil {
			s.Description = strings.TrimSpace(*c.Description)
		}
		if c.Shared != nil {
			s.Shared = *c.Shared
		}
		if c.LookBackMinutes != nil {
			v := *c.LookBackMinutes
			s.LookBackMinutes = &v
		}
		if c.RetentionDays != nil && *c.RetentionDays != s.RetentionDays {
			s.RetentionDays = *c.RetentionDays
			cp := *s
			ttlChange = &cp
		}
		s.Updated, s.UpdatedBy = now, actor
		return nil
	})
	if err != nil {
		return nil, err
	}
	if ttlChange != nil {
		alter := fmt.Sprintf("ALTER TABLE %s%s REMOVE TTL", m.qualified(s.Table()), m.on())
		if s.RetentionDays > 0 {
			alter = fmt.Sprintf("ALTER TABLE %s%s MODIFY TTL toDateTime(`_time`) + INTERVAL %d DAY", m.qualified(s.Table()), m.on(), s.RetentionDays)
		}
		if err := m.Client.Exec(ctx, alter); err != nil && s.RetentionDays > 0 {
			return s, fmt.Errorf("the retention is recorded, but the table's TTL did not change: %w", err)
		}
	}
	return s, nil
}

// Pause stops filling a summary. A view's materialized view goes, and
// what it covers ends at the last bucket that had settled; searches go
// on reading what it holds.
func (m *Manager) Pause(ctx context.Context, id, actor string) (*Summary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pause(ctx, id, actor, "")
}

// pause is Pause with m.mu held; refused, when set, is why the fills
// were stopped (Summary.Refused), recorded even on a summary paused
// already.
func (m *Manager) pause(ctx context.Context, id, actor, refused string) (*Summary, error) {
	s, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if s.State == StatePaused && refused == "" {
		return s, nil
	}
	running := s.State != StatePaused
	if s.Mode == ModeView && running && m.Client != nil {
		if err := m.Client.Exec(ctx, "DROP TABLE IF EXISTS "+m.qualified(s.View())+m.on()); err != nil {
			return nil, fmt.Errorf("dropping the materialized view: %w", err)
		}
	}
	now := m.now().UTC()
	end := now.Add(-Settle).Truncate(s.SpanDuration())
	return m.update(id, func(s *Summary) error {
		if s.Mode == ModeView && running {
			s.Covered = closeOpen(s.Covered, end)
			s.Boundary = end
		}
		if refused != "" {
			s.Refused, s.Error = refused, ""
		}
		s.State, s.Updated, s.UpdatedBy = StatePaused, now, actor
		return nil
	})
}

// refuse stops a summary whose fill was refused (RefusedError): paused,
// its materialized view dropped, the reason kept for the Summaries page
// and the Health check, and a line in the engine's log.
func (m *Manager) refuse(ctx context.Context, s *Summary, cause *RefusedError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.pause(ctx, s.ID, "logline", cause.Error()); err != nil {
		m.logger().Warn("summaries: a summary whose fill was refused was not paused", "summary", s.Name, "err", err.Error())
	}
	m.logger().Warn("summaries: a fill was refused and the summary paused: its search reads indexes its readers were not checked for; rebuild it to check them again",
		"summary", s.Name, "id", s.ID, "owner", s.Owner, "indexes", strings.Join(s.Indexes, ","), "outside", strings.Join(cause.Indexes, ","))
}

// closeOpen ends an open range at end, dropping what starts after it.
func closeOpen(rs []chsql.TimeRange, end time.Time) []chsql.TimeRange {
	var out []chsql.TimeRange
	for _, r := range rs {
		if r.Open() {
			if !end.After(r.From) {
				continue
			}
			r.To = end
		}
		out = append(out, r)
	}
	return out
}

// Resume fills a paused summary again. A view's buckets from where it
// stopped are emptied, its materialized view made again from a new
// boundary, and a backfill fills the gap; a roll-up catches up.
func (m *Manager) Resume(ctx context.Context, id, actor string) (*Summary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if s.State == StateActive {
		return s, nil
	}
	if s.Refused != "" {
		return nil, errors.New(s.Refused)
	}
	now := m.now().UTC()
	if s.Mode == ModeRollup {
		return m.update(id, func(s *Summary) error {
			s.State, s.Error, s.Updated, s.UpdatedBy = StateActive, "", now, actor
			return nil
		})
	}
	gap := s.Boundary
	if err := m.deleteFrom(ctx, s, gap); err != nil {
		return nil, err
	}
	cp := *s
	if err := m.startFill(ctx, &cp, now); err != nil {
		return nil, err
	}
	return m.update(id, func(s *Summary) error {
		s.Boundary, s.Covered = cp.Boundary, cp.Covered
		// The rows from the gap on went: no late events go into them.
		s.Refill = cutFrom(s.Refill, gap)
		if gap.Before(s.Boundary) {
			s.Backfill = rangeBackfill(gap, s.Boundary, actor, now)
		}
		s.State, s.Error, s.Updated, s.UpdatedBy = StateActive, "", now, actor
		return nil
	})
}

// deleteFrom removes the summary's rows from t on, and waits for it.
func (m *Manager) deleteFrom(ctx context.Context, s *Summary, t time.Time) error {
	sql := fmt.Sprintf("ALTER TABLE %s%s DELETE WHERE `_time` >= %s SETTINGS mutations_sync = 2", m.qualified(s.Table()), m.on(), chsql.TimeLiteral(t))
	if err := m.Client.Exec(ctx, sql); err != nil {
		return fmt.Errorf("emptying the buckets from %s: %w", t.Format(time.RFC3339), err)
	}
	return nil
}

// Rebuild empties a summary and fills it again: its table emptied, its
// fill started again from now, and a backfill back to where it reached.
// allow, when set, checks that the owner may read every index the search
// names with today's macros; the summary then holds those indexes.
func (m *Manager) Rebuild(ctx context.Context, id, actor string, allow func(indexes []string) error) (*Summary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	// The definition is compiled again, under the owner's fields and
	// macros as they are now: a rebuild is how a summary follows a
	// changed field or macro, and the indexes its readers are checked
	// for follow too.
	expanded, err := spl.Expand(s.Query)
	if err != nil {
		return nil, fmt.Errorf("the summary's search no longer compiles: %w", err)
	}
	sh, err := plan.CompileSummaryExpanded(expanded, s.Span, m.fillOptions(s))
	if err != nil {
		return nil, fmt.Errorf("the summary's search no longer compiles: %w", err)
	}
	if allow != nil {
		if err := allow(sh.Indexes); err != nil {
			return nil, err
		}
	}
	cp := *s
	cp.ExpandedQuery, cp.Refused = expanded, ""
	cp.Template, cp.States, cp.Keys, cp.Kind, cp.By, cp.Indexes = sh.Template, sh.States, sh.Keys, sh.Kind, sh.By, sh.Indexes
	if !sh.Viewable {
		cp.Mode, cp.ModeWhy = ModeRollup, sh.Why
	}
	// The tables go and come back: the states' types may have changed
	// with the fields.
	if err := m.dropTables(ctx, s); err != nil {
		return nil, fmt.Errorf("dropping the summary's tables: %w", err)
	}
	now := m.now().UTC()
	cp.Covered, cp.Backfill, cp.Refill, cp.IndexedTo = nil, nil, nil, markAt(now)
	if err := m.createTables(ctx, &cp); err != nil {
		return nil, err
	}
	if err := m.startFill(ctx, &cp, now); err != nil {
		return nil, err
	}
	if !cp.BackfillFrom.IsZero() {
		cp.Backfill = newBackfill(&cp, cp.BackfillFrom, actor, now)
	}
	return m.update(id, func(s *Summary) error {
		s.Template, s.States, s.Keys, s.Kind, s.By, s.Indexes, s.Mode, s.ModeWhy = cp.Template, cp.States, cp.Keys, cp.Kind, cp.By, cp.Indexes, cp.Mode, cp.ModeWhy
		s.ExpandedQuery, s.Refused = cp.ExpandedQuery, ""
		s.Boundary, s.Covered, s.Backfill = cp.Boundary, cp.Covered, cp.Backfill
		s.Refill, s.IndexedTo = nil, cp.IndexedTo
		s.State, s.Error = StateActive, ""
		s.Rebuilds++
		s.Updated, s.UpdatedBy = now, actor
		return nil
	})
}

// Delete drops a summary's tables and its record.
func (m *Manager) Delete(ctx context.Context, id string) (*Summary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if err := m.dropTables(ctx, s); err != nil {
		return nil, fmt.Errorf("dropping the summary's tables: %w", err)
	}
	var d document
	err = state.UpdateJSON(m.State, Document, &d, func() error {
		d.Summaries = slices.DeleteFunc(d.Summaries, func(x *Summary) bool { return x.ID == id })
		return nil
	})
	return s, err
}

// Stale says the summary's search compiles differently now under its
// owner's fields than when its table was filled: searches no longer
// match it, and a rebuild fills it the way it reads now.
func (m *Manager) Stale(s *Summary) bool {
	sh, err := plan.CompileSummary(s.Query, s.Span, m.fillOptions(s))
	return err != nil || sh.Template != s.Template
}

// Used records that a search read a summary; the counts reach the
// document on the next tick.
func (m *Manager) Used(id string, at time.Time) {
	m.hitsMu.Lock()
	defer m.hitsMu.Unlock()
	if m.hits == nil {
		m.hits, m.lastUsed = map[string]int64{}, map[string]time.Time{}
	}
	m.hits[id]++
	if at.After(m.lastUsed[id]) {
		m.lastUsed[id] = at
	}
}

// Flush writes the counted uses now rather than on the next tick.
func (m *Manager) Flush() error { return m.flushHits() }

// flushHits writes the counted uses to the document.
func (m *Manager) flushHits() error {
	m.hitsMu.Lock()
	hits, last := m.hits, m.lastUsed
	m.hits, m.lastUsed = nil, nil
	m.hitsMu.Unlock()
	if len(hits) == 0 {
		return nil
	}
	var d document
	err := state.UpdateJSON(m.State, Document, &d, func() error {
		for _, s := range d.Summaries {
			if n := hits[s.ID]; n > 0 {
				s.Hits += n
				if last[s.ID].After(s.LastUsed) {
					s.LastUsed = last[s.ID].UTC()
				}
			}
		}
		return nil
	})
	if err != nil {
		// Kept for the next tick.
		m.hitsMu.Lock()
		if m.hits == nil {
			m.hits, m.lastUsed = map[string]int64{}, map[string]time.Time{}
		}
		for id, n := range hits {
			m.hits[id] += n
			if last[id].After(m.lastUsed[id]) {
				m.lastUsed[id] = last[id]
			}
		}
		m.hitsMu.Unlock()
	}
	return err
}
