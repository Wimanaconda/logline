// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// Node is a data node's ClickHouse, through the engine's own account.
type Node struct {
	Name   string
	Client *ch.Client
}

// Planned is a search planned as a rule's owner: its SQL, the settings
// it runs with, and the ClickHouse to run it on.
type Planned struct {
	SQL      string
	Settings map[string]string
	Client   *ch.Client
}

// Planner plans a rule's search as its owner, under the owner's index
// access and search-time fields, over [earliest, latest).
type Planner func(ctx context.Context, owner, query string, earliest, latest time.Time) (Planned, error)

// Manager keeps the rules, builds their baselines, keeps the saved
// searches they run as in step, and answers the searches with the build
// to read. One per engine.
type Manager struct {
	State state.Store
	// Saved is where the rules' saved searches live; nil keeps none.
	Saved *saved.Store
	// DB is the events database the tables live in.
	DB string
	// Nodes are the data nodes: this host alone, or every data node of
	// a cluster, each of which holds the tables.
	Nodes func() []Node
	// Plan plans a search as an owner; nil refuses builds.
	Plan Planner
	// Audit records a build the leader ran on its own.
	Audit  func(by, event, target string, err error, details map[string]any)
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu       sync.Mutex
	pmu      sync.Mutex
	progress map[string]*Progress
	ready    map[string]time.Time
	repl     *bool
}

// Progress is a build or a removal as the page follows it.
type Progress struct {
	Rule     string    `json:"rule"`
	Kind     string    `json:"kind"`  // build, delete
	State    string    `json:"state"` // running, done, failed
	Phase    string    `json:"phase"` // planning, reading, writing, checking, removing
	Read     int64     `json:"read_rows"`
	Total    int64     `json:"total_rows"`
	Written  int64     `json:"written_rows"`
	Build    int       `json:"build,omitempty"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	By       string    `json:"by,omitempty"`
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.Default()
	}
	return m.Logger
}

func docName(id string) string { return Prefix + id + ".json" }

// List is every rule, by title.
func (m *Manager) List() ([]Rule, error) {
	names, err := m.State.List(Prefix)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(names))
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") || strings.Count(strings.TrimPrefix(n, Prefix), "/") > 0 {
			continue
		}
		var r Rule
		if err := state.Get(m.State, n, &r); err != nil {
			if errors.Is(err, state.ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if r.ID != "" {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Title, out[j].Title) {
			return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Get is one rule.
func (m *Manager) Get(id string) (Rule, error) {
	if !idRe.MatchString(id) {
		return Rule{}, ErrNotFound
	}
	var r Rule
	if _, err := state.ReadJSON(m.State, docName(id), &r); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return Rule{}, ErrNotFound
		}
		return Rule{}, err
	}
	if r.ID == "" {
		return Rule{}, ErrNotFound
	}
	return r, nil
}

// update changes a rule in the store with its versioned write.
func (m *Manager) update(id string, fn func(r *Rule) error) (Rule, error) {
	var out Rule
	err := state.UpdateJSON(m.State, docName(id), &out, func() error {
		if out.ID == "" {
			return ErrNotFound
		}
		return fn(&out)
	})
	if errors.Is(err, state.ErrNotFound) {
		err = ErrNotFound
	}
	return out, err
}

// NewID makes an id from a title, unique among taken.
func NewID(title string, taken func(string) bool) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(title) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 44 {
			break
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "unusual"
	}
	id := base
	for n := 2; taken(id); n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

// Create stores a new rule, owned by by, and its saved search (off until
// the first build).
func (m *Manager) Create(r Rule, by string) (Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := r.Validate(); err != nil {
		return Rule{}, err
	}
	all, err := m.List()
	if err != nil {
		return Rule{}, err
	}
	if len(all) >= MaxRules {
		return Rule{}, invalid("at most %d Unusual activity alerts", MaxRules)
	}
	taken := map[string]bool{}
	for _, x := range all {
		taken[x.ID] = true
	}
	searchTaken := func(id string) bool {
		if taken[id] {
			return true
		}
		if m.Saved != nil {
			if _, err := m.Saved.Get(SearchID(id)); err == nil {
				return true
			}
		}
		return false
	}
	if r.ID == "" {
		r.ID = NewID(r.Title, searchTaken)
	} else if searchTaken(r.ID) {
		return Rule{}, ErrExists
	}
	now := m.now().Truncate(time.Millisecond)
	r.Owner, r.CreatedBy, r.UpdatedBy = by, by, by
	r.CreatedAt, r.UpdatedAt = now, now
	r.Status = Status{}
	r.Suppressed, r.Resets = nil, nil
	if _, err := state.WriteJSON(m.State, docName(r.ID), r, state.Absent); err != nil {
		if errors.Is(err, state.ErrConflict) {
			return Rule{}, ErrExists
		}
		return Rule{}, err
	}
	if err := m.syncSearch(r, by); err != nil {
		return r, err
	}
	return r, nil
}

// Update replaces what a person may change of a rule; version is the
// UpdatedAt it was read with (zero skips the check). It says whether
// the baseline must be built again.
func (m *Manager) Update(id string, c Rule, by string, version time.Time) (Rule, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var rebuild bool
	r, err := m.update(id, func(r *Rule) error {
		if !version.IsZero() && !r.UpdatedAt.Equal(version) {
			return ErrConflict
		}
		next := c
		next.ID, next.Owner, next.CreatedAt, next.CreatedBy = r.ID, r.Owner, r.CreatedAt, r.CreatedBy
		next.Status, next.Suppressed, next.Resets = r.Status, r.Suppressed, r.Resets
		if err := next.Validate(); err != nil {
			return err
		}
		rebuild = next.ShapeHash() != r.Status.Shape
		next.UpdatedAt, next.UpdatedBy = m.now().Truncate(time.Millisecond), by
		*r = next
		return nil
	})
	if err != nil {
		return Rule{}, false, err
	}
	return r, rebuild, m.syncSearch(r, by)
}

// SetEnabled turns a rule on or off.
func (m *Manager) SetEnabled(id string, on bool, by string) (Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.update(id, func(r *Rule) error {
		r.Enabled = on
		r.UpdatedAt, r.UpdatedBy = m.now().Truncate(time.Millisecond), by
		return nil
	})
	if err != nil {
		return Rule{}, err
	}
	return r, m.syncSearch(r, by)
}

// EntityRef names an entity to act on: its key, and its label for the
// record.
type EntityRef struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
}

// Suppress keeps entities from firing, until until (zero: for good).
func (m *Manager) Suppress(id string, ents []EntityRef, note string, until time.Time, by string) (Rule, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	r, err := m.update(id, func(r *Rule) error {
		now := m.now().Truncate(time.Second)
		for _, e := range ents {
			if e.Key == "" {
				continue
			}
			label := e.Label
			if label == "" {
				label = Label(r.By, e.Key)
			}
			s := Suppression{Entity: e.Key, Label: label, Note: strings.TrimSpace(note), By: by, At: now, Until: until}
			if i := slices.IndexFunc(r.Suppressed, func(x Suppression) bool { return x.Entity == e.Key }); i >= 0 {
				r.Suppressed[i] = s
			} else {
				r.Suppressed = append(r.Suppressed, s)
			}
			n++
		}
		// Expired ones go.
		r.Suppressed = slices.DeleteFunc(r.Suppressed, func(s Suppression) bool { return !s.Active(now) })
		if len(r.Suppressed) > MaxSuppressed {
			return invalid("at most %d suppressed entities per alert", MaxSuppressed)
		}
		r.UpdatedAt, r.UpdatedBy = now, by
		return nil
	})
	return r, n, err
}

// Unsuppress lets entities fire again.
func (m *Manager) Unsuppress(id string, keys []string, by string) (Rule, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	r, err := m.update(id, func(r *Rule) error {
		before := len(r.Suppressed)
		r.Suppressed = slices.DeleteFunc(r.Suppressed, func(s Suppression) bool { return slices.Contains(keys, s.Entity) })
		n = before - len(r.Suppressed)
		r.UpdatedAt, r.UpdatedBy = m.now().Truncate(time.Millisecond), by
		return nil
	})
	return r, n, err
}

// ResetEntities forgets entities' history up to now: each warms up
// again, and the baseline is built again without what came before.
func (m *Manager) ResetEntities(id string, ents []EntityRef, by string) (Rule, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	r, err := m.update(id, func(r *Rule) error {
		now := m.now().Truncate(time.Second)
		for _, e := range ents {
			if e.Key == "" || len(strings.Split(e.Key, chsql.BaselineEntitySep)) != len(r.By) {
				continue
			}
			label := e.Label
			if label == "" {
				label = Label(r.By, e.Key)
			}
			rs := Reset{Entity: e.Key, Label: label, By: by, At: now}
			if i := slices.IndexFunc(r.Resets, func(x Reset) bool { return x.Entity == e.Key }); i >= 0 {
				r.Resets[i] = rs
			} else {
				r.Resets = append(r.Resets, rs)
			}
			n++
		}
		// A reset older than the history the build reads changes nothing.
		oldest := r.History(now)
		r.Resets = slices.DeleteFunc(r.Resets, func(x Reset) bool { return x.At.Before(oldest) })
		if len(r.Resets) > MaxResets {
			return invalid("at most %d reset entities per alert at once", MaxResets)
		}
		r.UpdatedAt, r.UpdatedBy = now, by
		return nil
	})
	return r, n, err
}

// syncSearch makes the rule's saved search match it.
func (m *Manager) syncSearch(r Rule, by string) error {
	if m.Saved == nil {
		return nil
	}
	stored, err := m.Saved.Get(SearchID(r.ID))
	switch {
	case errors.Is(err, saved.ErrNotFound):
		sv := r.Search(nil)
		sv.UpdatedBy = by
		_, err = m.Saved.Create(sv)
		return err
	case err != nil:
		return err
	}
	sv := r.Search(&stored)
	sv.UpdatedBy = by
	_, err = m.Saved.Update(sv, time.Time{})
	return err
}

// ResyncSearches puts every rule's saved search in step, as after a
// restore of the saved searches.
func (m *Manager) ResyncSearches(by string) error {
	all, err := m.List()
	if err != nil {
		return err
	}
	for _, r := range all {
		if err := m.syncSearch(r, by); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
	}
	return nil
}

// ---- the tables ---------------------------------------------------------------

func (m *Manager) nodes() []Node {
	if m.Nodes == nil {
		return nil
	}
	var out []Node
	for _, n := range m.Nodes() {
		if n.Client != nil {
			out = append(out, n)
		}
	}
	return out
}

func (m *Manager) replicated(ctx context.Context, c *ch.Client) (bool, error) {
	m.pmu.Lock()
	if m.repl != nil {
		r := *m.repl
		m.pmu.Unlock()
		return r, nil
	}
	m.pmu.Unlock()
	r, err := geoip.IsReplicated(ctx, c)
	if err != nil {
		return false, err
	}
	m.pmu.Lock()
	m.repl = &r
	m.pmu.Unlock()
	return r, nil
}

// ensure makes the tables on a node, once per engine and node.
func (m *Manager) ensure(ctx context.Context, name string, c *ch.Client) error {
	m.pmu.Lock()
	if _, ok := m.ready[name]; ok {
		m.pmu.Unlock()
		return nil
	}
	m.pmu.Unlock()
	repl, err := m.replicated(ctx, c)
	if err != nil {
		return err
	}
	for _, stmt := range tablesDDL(m.DB, repl) {
		if err := c.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	m.pmu.Lock()
	if m.ready == nil {
		m.ready = map[string]time.Time{}
	}
	m.ready[name] = time.Now()
	m.pmu.Unlock()
	return nil
}

// EnsureAll makes the tables on every data node.
func (m *Manager) EnsureAll(ctx context.Context) error {
	var errs []error
	for _, n := range m.nodes() {
		if err := m.ensure(ctx, n.Name, n.Client); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name, err))
		}
	}
	return errors.Join(errs...)
}

// ---- builds -----------------------------------------------------------------------

// Progress is the build or removal this engine runs or last ran of a rule.
func (m *Manager) Progress(id string) *Progress {
	m.pmu.Lock()
	defer m.pmu.Unlock()
	p, ok := m.progress[id]
	if !ok {
		return nil
	}
	c := *p
	return &c
}

func (m *Manager) begin(id, kind, by string) error {
	m.pmu.Lock()
	defer m.pmu.Unlock()
	if p, ok := m.progress[id]; ok && p.State == "running" {
		return ErrBusy
	}
	if m.progress == nil {
		m.progress = map[string]*Progress{}
	}
	m.progress[id] = &Progress{Rule: id, Kind: kind, State: "running", Phase: "planning", Started: time.Now().UTC(), By: by}
	return nil
}

func (m *Manager) setProgress(id string, fn func(*Progress)) {
	m.pmu.Lock()
	defer m.pmu.Unlock()
	if p, ok := m.progress[id]; ok {
		fn(p)
	}
}

func (m *Manager) end(id string, err error) {
	m.setProgress(id, func(p *Progress) {
		p.Finished = time.Now().UTC()
		if err != nil {
			p.State, p.Error = "failed", err.Error()
			return
		}
		p.State = "done"
	})
}

// Start builds a rule's baseline in the background, followed through
// Progress.
func (m *Manager) Start(id, by string) error {
	if _, err := m.Get(id); err != nil {
		return err
	}
	if err := m.begin(id, "build", by); err != nil {
		return err
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		_, err := m.build(ctx, id, by)
		m.end(id, err)
		if err != nil {
			m.logger().Warn("baseline: a build failed", "rule", id, "err", err.Error())
		}
	}()
	return nil
}

// Build builds a rule's baseline now and waits.
func (m *Manager) Build(ctx context.Context, id, by string) (Rule, error) {
	if err := m.begin(id, "build", by); err != nil {
		return Rule{}, err
	}
	r, err := m.build(ctx, id, by)
	m.end(id, err)
	return r, err
}

func queryID(id string, build int) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b) // cannot fail: crypto/rand does not fail on supported platforms
	return fmt.Sprintf("baseline-%s-%d-%s", id, build, hex.EncodeToString(b))
}

func (m *Manager) build(ctx context.Context, id, by string) (Rule, error) {
	if m.Plan == nil {
		return Rule{}, errors.New("this engine cannot build baselines")
	}
	r, err := m.Get(id)
	if err != nil {
		return Rule{}, err
	}
	// The number this build takes.
	var build int
	if _, err := m.update(id, func(x *Rule) error {
		build = max(x.Status.Next, x.Status.Build, x.Status.Prev) + 1
		x.Status.Next = build
		return nil
	}); err != nil {
		return Rule{}, err
	}
	m.setProgress(id, func(p *Progress) { p.Build = build })
	start := time.Now()
	end := m.now().Truncate(time.Hour)
	from := r.History(end)
	rec := BuildRecord{Build: build, At: m.now(), By: by, HistoryStart: from, BuildEnd: end}
	fail := func(err error) (Rule, error) {
		rec.Error, rec.TookMS = err.Error(), float64(time.Since(start).Milliseconds())
		out, uerr := m.update(id, func(x *Rule) error {
			x.Status.Error, x.Status.ErrorAt = err.Error(), m.now()
			x.Status.Builds = append([]BuildRecord{rec}, x.Status.Builds...)
			if len(x.Status.Builds) > MaxBuildsKept {
				x.Status.Builds = x.Status.Builds[:MaxBuildsKept]
			}
			return nil
		})
		if uerr != nil {
			m.logger().Warn("baseline: a failed build was not recorded", "rule", id, "err", uerr.Error())
		}
		m.audit(by, id, err, rec)
		return out, err
	}
	planned, err := m.Plan(ctx, r.Owner, r.SummaryQuery(), from, end)
	if err != nil {
		return fail(fmt.Errorf("planning the summary: %w", err))
	}
	c := planned.Client
	if c == nil {
		return fail(errors.New("no ClickHouse to build on"))
	}
	if err := m.ensure(ctx, "build", c); err != nil {
		return fail(fmt.Errorf("making the tables: %w", err))
	}
	// Every data node holds the tables, so the build replicates there.
	if err := m.EnsureAll(ctx); err != nil {
		m.logger().Warn("baseline: the tables are not on every data node; a search there makes them", "err", err.Error())
	}
	table := tableOf(r.Mode)
	if err := dropBuild(ctx, c, m.DB, table, id, build); err != nil {
		return fail(fmt.Errorf("clearing build %d: %w", build, err))
	}
	m.setProgress(id, func(p *Progress) { p.Phase = "reading" })
	settings := map[string]string{"max_execution_time": "2400", "insert_deduplicate": "0", "async_insert": "0"}
	for k, v := range planned.Settings {
		settings[k] = v
	}
	qid := queryID(id, build)
	done := make(chan struct{})
	go m.follow(ctx, c, id, qid, done)
	err = c.ExecWith(ctx, insertSQL(m.DB, &r, build, planned.SQL, settings), qid)
	close(done)
	if err != nil {
		_ = dropBuild(context.Background(), c, m.DB, table, id, build) // best effort: a half-written build is never read, and the next build clears its number
		return fail(fmt.Errorf("computing the baseline: %w", err))
	}
	m.setProgress(id, func(p *Progress) { p.Phase = "checking" })
	rows, ents, seen, err := buildCounts(ctx, c, m.DB, table, id, build)
	if err != nil {
		return fail(fmt.Errorf("counting the build: %w", err))
	}
	bytes := buildBytes(ctx, c, m.DB, table, id, build)
	rec.Rows, rec.Entities, rec.Seen, rec.TookMS = rows, ents, seen, float64(time.Since(start).Milliseconds())
	out, err := m.update(id, func(x *Rule) error {
		x.Status.Prev, x.Status.Build = x.Status.Build, build
		x.Status.Shape, x.Status.BuiltAt, x.Status.BuiltBy = r.ShapeHash(), m.now(), by
		x.Status.HistoryStart, x.Status.BuildEnd = from, end
		x.Status.Rows, x.Status.Entities, x.Status.Seen, x.Status.Bytes, x.Status.TookMS = rows, ents, seen, bytes, rec.TookMS
		x.Status.Error, x.Status.ErrorAt = "", time.Time{}
		x.Status.Builds = append([]BuildRecord{rec}, x.Status.Builds...)
		if len(x.Status.Builds) > MaxBuildsKept {
			x.Status.Builds = x.Status.Builds[:MaxBuildsKept]
		}
		// The shape may have changed while this build ran; then the next
		// due check builds again.
		if x.ShapeHash() != r.ShapeHash() {
			x.Status.Shape = ""
		}
		return nil
	})
	if err != nil {
		return Rule{}, err
	}
	// Builds older than the one before go.
	if have, err := builds(ctx, c, m.DB, table, id); err == nil {
		for _, b := range have {
			if b != out.Status.Build && b != out.Status.Prev {
				if err := dropBuild(ctx, c, m.DB, table, id, b); err != nil {
					m.logger().Warn("baseline: an old build was not dropped", "rule", id, "build", b, "err", err.Error())
				}
			}
		}
	}

	if err := m.syncSearch(out, by); err != nil {
		m.logger().Warn("baseline: the alert's saved search was not updated", "rule", id, "err", err.Error())
	}
	m.audit(by, id, nil, rec)
	return out, nil
}

func (m *Manager) audit(by, id string, err error, rec BuildRecord) {
	if m.Audit == nil {
		return
	}
	m.Audit(by, "baseline.build", id, err, map[string]any{"build": rec.Build, "rows": rec.Rows, "entities": rec.Entities, "seen": rec.Seen, "took_ms": rec.TookMS,
		"history_start": rec.HistoryStart, "build_end": rec.BuildEnd})
}

// follow reads a running build's progress from system.processes.
func (m *Manager) follow(ctx context.Context, c *ch.Client, id, qid string, done <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-t.C:
		}
		res, err := c.Query(ctx, "SELECT read_rows, total_rows_approx, written_rows FROM system.processes WHERE query_id = "+lit(qid))
		if err != nil || len(res.Rows) != 1 || len(res.Rows[0]) != 3 {
			continue
		}
		row := res.Rows[0]
		m.setProgress(id, func(p *Progress) {
			p.Read, p.Total, p.Written = toInt(row[0]), toInt(row[1]), toInt(row[2])
			if p.Written > 0 {
				p.Phase = "writing"
			}
		})
	}
}

// Due says whether a rule's baseline is to be built at t: never built,
// its shape changed, older than its rebuild interval, or a failure ago
// long enough to try again.
func Due(r Rule, t time.Time) bool {
	if !r.Enabled {
		return false
	}
	st := r.Status
	if !st.ErrorAt.IsZero() && t.Sub(st.ErrorAt) < BuildRetry {
		return false
	}
	return st.Build == 0 || st.Shape != r.ShapeHash() || t.Sub(st.BuiltAt) >= r.BuildEvery()
}

// Run builds the baselines that are due, on the leader, until ctx ends.
func (m *Manager) Run(ctx context.Context, leader func() bool) {
	tick := time.NewTicker(2 * time.Minute)
	defer tick.Stop()
	first := time.After(30 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-first:
		case <-tick.C:
		}
		if leader != nil && !leader() {
			continue
		}
		all, err := m.List()
		if err != nil {
			m.logger().Warn("baseline: the rules do not read", "err", err.Error())
			continue
		}
		for _, r := range all {
			if ctx.Err() != nil {
				return
			}
			if !Due(r, m.now()) {
				continue
			}
			if p := m.Progress(r.ID); p != nil && p.State == "running" {
				continue
			}
			bctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
			if _, err := m.Build(bctx, r.ID, saved.SystemOwner); err != nil && !errors.Is(err, ErrBusy) {
				m.logger().Warn("baseline: a scheduled build failed", "rule", r.ID, "err", err.Error())
			}
			cancel()
		}
	}
}

// ---- searches -------------------------------------------------------------------

// Resolve is what `baseline model=<id>` reads on the node a search runs
// on (c): the rule's build, which the node must hold; the build before
// it while the newest has not reached the node yet.
func (m *Manager) Resolve(ctx context.Context, id, node string, c *ch.Client) (*chsql.BaselineDef, error) {
	r, err := m.Get(id)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("baseline model=%s: no Unusual activity alert has that id", id)
	}
	if err != nil {
		return nil, err
	}
	if r.Status.Build == 0 {
		return nil, fmt.Errorf("baseline model=%s: %w; it is built when the alert is saved, and the Unusual activity page shows its progress", id, ErrNoBuild)
	}
	if c == nil {
		return nil, errors.New("baseline model=: no ClickHouse to read the baseline on")
	}
	if err := m.ensure(ctx, node, c); err != nil {
		return nil, fmt.Errorf("baseline model=%s: %w", id, err)
	}
	def := r.Def(m.now())
	if !m.holds(ctx, node, c, r, r.Status.Build) && r.Status.Prev > 0 && m.holds(ctx, node, c, r, r.Status.Prev) {
		def.Build = r.Status.Prev
		if len(r.Status.Builds) > 1 {
			def.BuildEnd, def.HistoryStart = r.Status.Builds[1].BuildEnd, r.Status.Builds[1].HistoryStart
		}
	}
	return def, nil
}

// holds says a node holds a build: some row of it, asked once a minute.
func (m *Manager) holds(ctx context.Context, node string, c *ch.Client, r Rule, build int) bool {
	key := fmt.Sprintf("%s/%s/%d", node, r.ID, build)
	m.pmu.Lock()
	at, ok := m.ready[key]
	m.pmu.Unlock()
	if ok && time.Since(at) < time.Minute {
		return true
	}
	res, err := c.Query(ctx, fmt.Sprintf("SELECT count() > 0 FROM %s.%s WHERE `rule` = %s AND `build` = %d", q(m.DB), q(tableOf(r.Mode)), lit(r.ID), build))
	if err != nil || len(res.Rows) != 1 || toInt(res.Rows[0][0]) == 0 {
		return false
	}
	m.pmu.Lock()
	if m.ready == nil {
		m.ready = map[string]time.Time{}
	}
	m.ready[key] = time.Now()
	m.pmu.Unlock()
	return true
}

// Entities pages a rule's tracked entities, read on c.
func (m *Manager) Entities(ctx context.Context, c *ch.Client, id string, eq EntityQuery) (EntityPage, error) {
	r, err := m.Get(id)
	if err != nil {
		return EntityPage{}, err
	}
	if err := m.ensure(ctx, "entities", c); err != nil {
		return EntityPage{}, err
	}
	return entities(ctx, c, m.DB, &r, eq, m.now())
}

// DeletePlan says what removing a rule takes away.
type DeletePlan struct {
	Rule       Rule   `json:"rule"`
	Search     string `json:"search,omitempty"`
	SearchRuns int    `json:"search_runs"`
	Builds     []int  `json:"builds"`
	Rows       int64  `json:"rows"`
	Bytes      int64  `json:"bytes"`
}

// PlanDelete is what Delete would remove.
func (m *Manager) PlanDelete(ctx context.Context, c *ch.Client, id string, runs func(string) int) (DeletePlan, error) {
	r, err := m.Get(id)
	if err != nil {
		return DeletePlan{}, err
	}
	p := DeletePlan{Rule: r, Builds: []int{}}
	if m.Saved != nil {
		if _, err := m.Saved.Get(SearchID(id)); err == nil {
			p.Search = SearchID(id)
			if runs != nil {
				p.SearchRuns = runs(p.Search)
			}
		}
	}
	if c != nil && m.ensure(ctx, "delete", c) == nil {
		table := tableOf(r.Mode)
		if have, err := builds(ctx, c, m.DB, table, id); err == nil {
			p.Builds = have
			for _, b := range have {
				rows, _, _, err := buildCounts(ctx, c, m.DB, table, id, b)
				if err == nil {
					p.Rows += rows
				}
				p.Bytes += buildBytes(ctx, c, m.DB, table, id, b)
			}
		}
	}
	return p, nil
}

// Delete removes a rule, its saved search and its builds, in the
// background, followed through Progress.
func (m *Manager) Delete(id, by string, c *ch.Client) error {
	r, err := m.Get(id)
	if err != nil {
		return err
	}
	if err := m.begin(id, "delete", by); err != nil {
		return err
	}
	m.setProgress(id, func(p *Progress) { p.Phase = "removing" })
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		err := m.remove(ctx, r, c)
		m.end(id, err)
		if m.Audit != nil {
			m.Audit(by, "baseline.delete", id, err, map[string]any{"title": r.Title})
		}
	}()
	return nil
}

func (m *Manager) remove(ctx context.Context, r Rule, c *ch.Client) error {
	m.mu.Lock()
	if m.Saved != nil {
		if err := m.Saved.Delete(SearchID(r.ID)); err != nil && !errors.Is(err, saved.ErrNotFound) {
			m.mu.Unlock()
			return err
		}
	}
	if err := m.State.Remove(docName(r.ID)); err != nil {
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()
	if c == nil {
		return nil
	}
	table := tableOf(r.Mode)
	if err := m.ensure(ctx, "delete", c); err != nil {
		return err
	}
	have, err := builds(ctx, c, m.DB, table, r.ID)
	if err != nil {
		return err
	}
	var errs []error
	for _, b := range have {
		if err := dropBuild(ctx, c, m.DB, table, r.ID, b); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Usage is what the rules keep in ClickHouse, for the page and the docs'
// storage figures.
type Usage struct {
	Rules int   `json:"rules"`
	Rows  int64 `json:"rows"`
	Bytes int64 `json:"bytes"`
}

// StorageUsed sums the tables' active parts on a node.
func (m *Manager) StorageUsed(ctx context.Context, c *ch.Client) Usage {
	var u Usage
	all, err := m.List()
	if err == nil {
		u.Rules = len(all)
	}
	res, err := c.Query(ctx, fmt.Sprintf("SELECT sum(rows), sum(bytes_on_disk) FROM system.parts WHERE database = %s AND table IN (%s, %s) AND active", lit(m.DB), lit(ModelTable), lit(ValuesTable)))
	if err == nil && len(res.Rows) == 1 && len(res.Rows[0]) == 2 {
		u.Rows, u.Bytes = toInt(res.Rows[0][0]), toInt(res.Rows[0][1])
	}
	return u
}
