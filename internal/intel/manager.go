// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// Manager keeps the feeds, refreshes them, builds the dictionaries and
// answers searches with the build to read. One per engine.
type Manager struct {
	State state.Store
	// DB is the events database the tables and dictionaries live in.
	DB string
	// Key seals the feeds' secrets.
	Key secrets.Key
	// Nodes are the data nodes searches run on: this host alone, or
	// every data node of a cluster. The first is where rows are written.
	Nodes  func() []Node
	Logger *slog.Logger
	// HTTP and Allow are for tests: the client feeds are fetched with,
	// or the addresses it may reach (nil refuses loopback and the like).
	HTTP  *http.Client
	Allow func(netip.Addr) bool
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu       sync.Mutex
	progress map[string]*Progress
	ok       map[string]okAt
	repl     *bool
	replMu   sync.Mutex
	buildMu  sync.Mutex
	lastHash string
	lastAt   time.Time
}

type okAt struct {
	version int
	at      time.Time
}

// readyFor is how long a node found ready is not asked again.
const readyFor = time.Minute

// Active is the build searches read (intel/active.json).
type Active struct {
	Version  int              `json:"version"`
	Next     int              `json:"next"`
	Previous int              `json:"previous,omitempty"`
	BuiltAt  time.Time        `json:"built_at,omitzero"`
	BuiltBy  string           `json:"built_by,omitempty"`
	Rows     int64            `json:"rows"`
	ByType   map[string]int64 `json:"by_type,omitempty"`
	ByFeed   map[string]int64 `json:"by_feed,omitempty"`
	Feeds    []FeedBatch      `json:"feeds,omitempty"`
	Allow    int              `json:"allowlisted,omitempty"`
	Hash     string           `json:"hash,omitempty"`
	Error    string           `json:"error,omitempty"`
	ErrorAt  time.Time        `json:"error_at,omitzero"`
	// Prev are the batches the previous build read, kept until the
	// next build so a search that compiled against it still finds them.
	Prev []FeedBatch `json:"prev,omitempty"`
}

// Progress is a refresh as the page follows it.
type Progress struct {
	Feed     string    `json:"feed"`
	State    string    `json:"state"` // running, done, failed
	Phase    string    `json:"phase"` // fetching, reading, writing, building, removing
	Read     int       `json:"read"`
	Count    int       `json:"count"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	By       string    `json:"by,omitempty"`
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC().Truncate(time.Second)
	}
	return time.Now().UTC().Truncate(time.Second)
}

func (m *Manager) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.Default()
	}
	return m.Logger
}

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

func (m *Manager) first() (Node, error) {
	ns := m.nodes()
	if len(ns) == 0 {
		return Node{}, errors.New("no ClickHouse to keep the indicators in")
	}
	return ns[0], nil
}

// replicated says whether the tables are replicated, asked once.
func (m *Manager) replicated(ctx context.Context, n Node) (bool, error) {
	m.replMu.Lock()
	defer m.replMu.Unlock()
	if m.repl != nil {
		return *m.repl, nil
	}
	r, err := geoip.IsReplicated(ctx, n.Client)
	if err != nil {
		return false, err
	}
	m.repl = &r
	return r, nil
}

func (m *Manager) forget() {
	m.mu.Lock()
	m.ok = nil
	m.mu.Unlock()
}

// ActiveDoc reads intel/active.json.
func (m *Manager) ActiveDoc() (Active, error) {
	var a Active
	err := state.Get(m.State, ActiveDoc, &a)
	return a, err
}

// Progress is the refresh this engine runs or last ran for a feed.
func (m *Manager) Progress(id string) *Progress {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.progress[id]
	if !ok {
		return nil
	}
	c := *p
	return &c
}

func (m *Manager) setProgress(id string, fn func(*Progress)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.progress[id]; ok {
		fn(p)
	}
}

// begin marks a feed's refresh as running here; ErrBusy when one is.
func (m *Manager) begin(id, by, phase string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.progress[id]; ok && p.State == "running" {
		return ErrBusy
	}
	if m.progress == nil {
		m.progress = map[string]*Progress{}
	}
	m.progress[id] = &Progress{Feed: id, State: "running", Phase: phase, Started: time.Now().UTC(), By: by}
	return nil
}

func (m *Manager) end(id string, err error) {
	m.setProgress(id, func(p *Progress) {
		p.Finished = time.Now().UTC()
		if err != nil {
			p.State, p.Error = "failed", err.Error()
		} else {
			p.State, p.Phase = "done", ""
		}
	})
}

// ---- feeds -----------------------------------------------------------------------

// Create stores a new feed, its secret sealed. It does not fetch; the
// caller starts the first refresh.
func (m *Manager) Create(f Feed, by string) (Feed, error) {
	// A preset's address, form and terms are the preset's.
	if f.Kind == KindPreset {
		p, ok := PresetByID(f.Preset)
		if !ok {
			return Feed{}, invalid("no preset %q", f.Preset)
		}
		if f.Every != 0 && f.Every < p.MinEvery {
			return Feed{}, invalid("%s may be fetched at most every %s under its terms", p.Name, everyWords(p.MinEvery))
		}
		f.URL, f.Format, f.Terms = p.URL, p.Format, p.Terms
		if f.Mapping == nil {
			f.Mapping = cloneMapping(p.Mapping)
		}
		if p.NeedsKey {
			f.Auth.Kind = "key"
			if strings.TrimSpace(f.Auth.Secret) == "" {
				return Feed{}, invalid("%s needs your key: %s", p.Name, p.KeyHelp)
			}
		}
	}
	if f.Kind == KindPreset && f.ID == "" {
		f.ID = f.Preset
	}
	if err := f.Check(); err != nil {
		return Feed{}, err
	}
	all, err := m.Feeds()
	if err != nil {
		return Feed{}, err
	}
	if len(all) >= MaxFeeds {
		return Feed{}, invalid("at most %d feeds", MaxFeeds)
	}
	if f.ID == "" {
		f.ID = Slug(f.Name)
	}
	if !ValidID(f.ID) {
		return Feed{}, invalid("%q is not a feed id: lower case letters, digits and dashes", f.ID)
	}
	base := f.ID
	for n := 2; slices.ContainsFunc(all, func(x Feed) bool { return x.ID == f.ID }); n++ {
		f.ID = fmt.Sprintf("%s-%d", base, n)
	}
	if f.Auth.Kind == "key" && f.Auth.Secret == "" {
		return Feed{}, invalid("the key is missing")
	}
	if err := f.seal(m.Key); err != nil {
		return Feed{}, err
	}
	now := m.now()
	f.CreatedAt, f.CreatedBy, f.UpdatedAt, f.UpdatedBy = now, by, now, by
	f.Status = Status{State: "new"}
	if !f.Enabled {
		f.Status.State = "disabled"
	}
	f.History = nil
	if _, err := state.WriteJSON(m.State, feedDoc(f.ID), f, state.Absent); err != nil {
		if errors.Is(err, state.ErrConflict) {
			return Feed{}, invalid("a feed %s was added meanwhile; try again", f.ID)
		}
		return Feed{}, err
	}
	return f, nil
}

func everyWords(s int) string {
	switch {
	case s >= 86400 && s%86400 == 0:
		if s == 86400 {
			return "day"
		}
		return fmt.Sprintf("%d days", s/86400)
	case s >= 3600 && s%3600 == 0:
		if s == 3600 {
			return "hour"
		}
		return fmt.Sprintf("%d hours", s/3600)
	}
	return fmt.Sprintf("%d minutes", s/60)
}

// Change is what an edit may change; a nil field stays.
type Change struct {
	Name             *string   `json:"name,omitempty"`
	Description      *string   `json:"description,omitempty"`
	URL              *string   `json:"url,omitempty"`
	Format           *string   `json:"format,omitempty"`
	Mapping          *Mapping  `json:"mapping,omitempty"`
	Auth             *Auth     `json:"auth,omitempty"`
	Every            *int      `json:"every,omitempty"`
	Confidence       *int      `json:"confidence,omitempty"`
	SourceConfidence *bool     `json:"source_confidence,omitempty"`
	ExpireDays       *int      `json:"expire_days,omitempty"`
	Keep             *bool     `json:"keep,omitempty"`
	Types            *[]string `json:"types,omitempty"`
	Enabled          *bool     `json:"enabled,omitempty"`
	Collection       *string   `json:"collection,omitempty"`
	// UpdatedAt is the version the change was made on; zero skips the
	// check.
	UpdatedAt time.Time `json:"updated_at"`
}

// Update changes a feed. It says whether the change needs a refresh
// (what is fetched, or how it is read, changed) or only a build.
func (m *Manager) Update(id string, c Change, by string) (Feed, bool, error) {
	refetch := false
	f, err := m.updateFeed(id, func(f *Feed) error {
		if !c.UpdatedAt.IsZero() && !c.UpdatedAt.Equal(f.UpdatedAt) {
			return ErrConflict
		}
		set := func(dst *string, v *string) {
			if v != nil && *v != *dst {
				*dst = *v
				refetch = true
			}
		}
		if c.Name != nil {
			f.Name = *c.Name
		}
		if c.Description != nil {
			f.Description = *c.Description
		}
		if f.Kind != KindPreset {
			set(&f.URL, c.URL)
			set(&f.Format, c.Format)
		}
		set(&f.Collection, c.Collection)
		if c.Mapping != nil {
			f.Mapping, refetch = cloneMapping(c.Mapping), true
		}
		if c.Auth != nil {
			a := *c.Auth
			if f.Kind == KindPreset {
				if p, ok := PresetByID(f.Preset); ok && p.NeedsKey {
					a.Kind = "key"
				}
			}
			if a.Secret == "" && a.Kind == f.Auth.Kind {
				a.Secret = f.Auth.Secret // left out keeps it
			}
			a.SecretSet = false
			f.Auth, refetch = a, true
		}
		if c.Every != nil {
			f.Every = *c.Every
			if f.Kind == KindPreset {
				if p, ok := PresetByID(f.Preset); ok && f.Every != 0 && f.Every < p.MinEvery {
					return invalid("%s may be fetched at most every %s under its terms", p.Name, everyWords(p.MinEvery))
				}
			}
		}
		if c.Confidence != nil {
			f.Confidence = *c.Confidence
		}
		if c.SourceConfidence != nil {
			f.SourceConfidence = *c.SourceConfidence
		}
		if c.ExpireDays != nil {
			f.ExpireDays = *c.ExpireDays
		}
		if c.Keep != nil {
			f.Keep = *c.Keep
		}
		if c.Types != nil {
			f.Types, refetch = slices.Clone(*c.Types), true
		}
		if c.Enabled != nil {
			f.Enabled = *c.Enabled
			if !f.Enabled {
				f.Status.State = "disabled"
			} else if f.Status.State == "disabled" {
				f.Status.State = "new"
				if f.Status.Batch > 0 {
					f.Status.State = "ok"
				}
			}
		}
		if err := f.Check(); err != nil {
			return err
		}
		if f.Auth.Kind == "key" && f.Auth.Secret == "" {
			return invalid("the key is missing")
		}
		if err := f.seal(m.Key); err != nil {
			return err
		}
		f.UpdatedAt, f.UpdatedBy = m.now(), by
		if !c.UpdatedAt.IsZero() && f.UpdatedAt.Equal(c.UpdatedAt) {
			f.UpdatedAt = f.UpdatedAt.Add(time.Second)
		}
		return nil
	})
	return f, refetch && f.Kind != KindList, err
}

// Delete removes a feed, its list and its rows; a build follows.
func (m *Manager) Delete(ctx context.Context, id, by string) error {
	if _, err := m.Feed(id); err != nil {
		return err
	}
	if err := m.begin(id, by, "removing"); err != nil {
		return err
	}
	var err error
	defer func() { m.end(id, err) }()
	if err = m.State.Remove(feedDoc(id)); err != nil {
		return err
	}
	if rerr := m.State.Remove(listDoc(id)); rerr != nil && !errors.Is(rerr, state.ErrNotFound) {
		m.logger().Warn("intel: a list feed's indicators were not removed", "feed", id, "err", rerr.Error())
	}
	if _, err = m.Build(ctx, by, true); err != nil && !errors.Is(err, ErrNone) {
		return err
	}
	err = nil
	if n, ferr := m.first(); ferr == nil {
		keep := m.keptBatches(id)
		if derr := dropBatches(ctx, n.Client, m.DB, id, keep); derr != nil {
			m.logger().Warn("intel: a removed feed's rows stay until the next build", "feed", id, "err", derr.Error())
		}
	}
	return nil
}

// keptBatches are a feed's batches the active or the previous build
// read, which stay in the table.
func (m *Manager) keptBatches(id string) []uint32 {
	a, err := m.ActiveDoc()
	if err != nil {
		return nil
	}
	var keep []uint32
	for _, fb := range append(slices.Clone(a.Feeds), a.Prev...) {
		if fb.Feed == id {
			keep = append(keep, fb.Batch)
		}
	}
	return keep
}

// ---- lists -----------------------------------------------------------------------

// ListChange adds to or replaces a list feed's indicators, from text
// in any form the parsers read (one per line, CSV, JSON, STIX).
type ListChange struct {
	Text    string   `json:"text"`
	Format  string   `json:"format,omitempty"`
	Mapping *Mapping `json:"mapping,omitempty"`
	// Replace replaces the list; otherwise the indicators are added.
	Replace bool `json:"replace,omitempty"`
	// Remove takes these values out.
	Remove     []string `json:"remove,omitempty"`
	Confidence int      `json:"confidence,omitempty"`
	Threat     string   `json:"threat,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// ListResult says what a list change did.
type ListResult struct {
	Added   int      `json:"added"`
	Updated int      `json:"updated"`
	Removed int      `json:"removed"`
	Skipped int      `json:"skipped"`
	Total   int      `json:"total"`
	Notes   []string `json:"notes,omitempty"`
}

// EditList changes a list feed's indicators; a refresh follows.
func (m *Manager) EditList(id string, c ListChange) (ListResult, error) {
	f, err := m.Feed(id)
	if err != nil {
		return ListResult{}, err
	}
	if f.Kind != KindList {
		return ListResult{}, invalid("%s is fetched from its source; only a list feed takes indicators by hand", f.Name)
	}
	var res ListResult
	var parsed *Parsed
	if strings.TrimSpace(c.Text) != "" {
		if len(c.Text) > MaxFetchBytes {
			return ListResult{}, invalid("the text is larger than %d MiB", MaxFetchBytes>>20)
		}
		parsed, err = Parse([]byte(c.Text), c.Format, c.Mapping)
		if err != nil {
			return ListResult{}, invalid("%v", err)
		}
		res.Skipped, res.Notes = parsed.Skipped, parsed.Notes
	}
	now := m.now()
	var items []ListItem
	err = state.UpdateJSON(m.State, listDoc(id), &items, func() error {
		if c.Replace {
			res.Removed = len(items)
			items = nil
		}
		at := map[string]int{}
		for i, it := range items {
			at[it.Value] = i
		}
		if parsed != nil {
			for _, in := range parsed.Indicators {
				it := ListItem{Value: in.Value, Type: in.Type, Confidence: in.Confidence, Threat: in.Threat, Tags: in.Tags, Added: now}
				if c.Confidence > 0 {
					it.Confidence = c.Confidence
				}
				if c.Threat != "" {
					it.Threat = cleanText(c.Threat, 200)
				}
				if len(c.Tags) > 0 {
					it.Tags = normalizeTags(c.Tags)
				}
				if i, ok := at[it.Value]; ok {
					items[i] = it
					res.Updated++
					continue
				}
				at[it.Value] = len(items)
				items = append(items, it)
				res.Added++
			}
		}
		if len(c.Remove) > 0 {
			drop := map[string]bool{}
			for _, v := range c.Remove {
				if _, value, ok := Classify(v); ok {
					drop[value] = true
				}
			}
			kept := items[:0]
			for _, it := range items {
				if drop[it.Value] {
					res.Removed++
					continue
				}
				kept = append(kept, it)
			}
			items = kept
		}
		if len(items) > MaxListItems {
			return invalid("a list holds at most %d indicators", MaxListItems)
		}
		if items == nil {
			items = []ListItem{}
		}
		res.Total = len(items)
		return nil
	})
	return res, err
}

// ---- refreshing ------------------------------------------------------------------------

// Refresh fetches a feed (or reads a list feed), writes its indicators
// as a new batch and builds. full reads a TAXII collection from the
// start rather than since the last refresh. A fetch that fails keeps
// the indicators the feed had and records the error.
func (m *Manager) Refresh(ctx context.Context, id, by string, full bool) (Feed, error) {
	if err := m.begin(id, by, "fetching"); err != nil {
		return Feed{}, err
	}
	f, err := m.refresh(ctx, id, by, full)
	m.end(id, err)
	return f, err
}

// Start refreshes a feed in the background; Progress follows it.
func (m *Manager) Start(id, by string, full bool) error {
	if _, err := m.Feed(id); err != nil {
		return err
	}
	if err := m.begin(id, by, "fetching"); err != nil {
		return err
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		_, err := m.refresh(ctx, id, by, full)
		m.end(id, err)
		if err != nil {
			m.logger().Warn("intel: a feed's refresh failed", "feed", id, "err", err.Error())
		}
	}()
	return nil
}

func (m *Manager) refresh(ctx context.Context, id, by string, full bool) (Feed, error) {
	start := time.Now()
	f, err := m.Feed(id)
	if err != nil {
		return Feed{}, err
	}
	m.markRunning(id)
	inds, parsed, size, ferr := m.collect(ctx, f, full)
	if ferr != nil {
		return m.failed(f, ferr, by, start)
	}
	m.setProgress(id, func(p *Progress) { p.Phase, p.Read = "writing", parsed.Read })
	n, err := m.first()
	if err != nil {
		return m.failed(f, err, by, start)
	}
	repl, err := m.replicated(ctx, n)
	if err != nil {
		return m.failed(f, err, by, start)
	}
	if err := ensureTables(ctx, n.Client, m.DB, repl); err != nil {
		return m.failed(f, fmt.Errorf("the indicators table: %w", err), by, start)
	}
	// What the feed listed before: first-seen dates carry over, a feed
	// that keeps what it stops listing keeps it, and a TAXII collection
	// read since its last refresh adds to it.
	var prev []Indicator
	if f.Status.Batch > 0 {
		if prev, err = readBatch(ctx, n.Client, m.DB, f.ID, f.Status.Batch); err != nil {
			return m.failed(f, err, by, start)
		}
	}
	incremental := f.Kind == KindTAXII && !full && f.Status.Cursor != ""
	now := m.now()
	merged, added, removed := mergeIndicators(prev, inds, f, now, f.Keep || incremental)
	if len(merged) > MaxPerFeed {
		return m.failed(f, fmt.Errorf("the feed lists %d indicators; a feed holds at most %d", len(merged), MaxPerFeed), by, start)
	}
	batch, err := m.claimBatch(id)
	if err != nil {
		return m.failed(f, err, by, start)
	}
	if err := writeBatch(ctx, n.Client, m.DB, f.ID, batch, merged); err != nil {
		return m.failed(f, fmt.Errorf("writing the indicators: %w", err), by, start)
	}
	if got, err := batchCount(ctx, n.Client, m.DB, f.ID, batch); err != nil || got != int64(len(merged)) {
		if err == nil {
			err = fmt.Errorf("ClickHouse holds %d of the %d indicators written", got, len(merged))
		}
		return m.failed(f, err, by, start)
	}
	byType := map[string]int{}
	for _, in := range merged {
		byType[in.Type]++
	}
	run := Run{At: now, OK: true, Count: len(merged), Added: added, Removed: removed, By: by, DurationMS: time.Since(start).Milliseconds()}
	f, err = m.updateFeed(id, func(x *Feed) error {
		x.Status = Status{State: "ok", LastRun: now, LastOK: now, Bytes: size, Read: parsed.Read, Skipped: parsed.Skipped, Count: len(merged), ByType: byType,
			Format: parsed.Format, Batch: batch, DurationMS: run.DurationMS, Cursor: x.Status.Cursor}
		if f.Kind == KindTAXII {
			if parsed.Cursor != "" {
				x.Status.Cursor = parsed.Cursor
			}
			if full && parsed.Cursor == "" {
				x.Status.Cursor = ""
			}
		}
		if !x.Enabled {
			x.Status.State = "disabled"
		}
		x.History = appendRun(x.History, run)
		return nil
	})
	if err != nil {
		return Feed{}, err
	}
	m.setProgress(id, func(p *Progress) { p.Phase, p.Count = "building", len(merged) })
	if _, err := m.Build(ctx, by, true); err != nil && !errors.Is(err, ErrNone) {
		return f, fmt.Errorf("the feed was read, but the indicators were not built: %w", err)
	}
	if derr := dropBatches(ctx, n.Client, m.DB, f.ID, append(m.keptBatches(f.ID), batch)); derr != nil {
		m.logger().Warn("intel: a feed's older rows stay until its next refresh", "feed", f.ID, "err", derr.Error())
	}
	return f, nil
}

// markRunning says in the feed's document that it is being refreshed,
// for the other engines' pages.
func (m *Manager) markRunning(id string) {
	_, err := m.updateFeed(id, func(f *Feed) error {
		f.Status.State = "refreshing"
		return nil
	})
	if err != nil {
		m.logger().Warn("intel: a feed's state was not written", "feed", id, "err", err.Error())
	}
}

func appendRun(h []Run, r Run) []Run {
	h = append(h, r)
	if len(h) > MaxHistory {
		h = h[len(h)-MaxHistory:]
	}
	return h
}

// failed records a refresh that failed: the feed keeps its batch.
func (m *Manager) failed(f Feed, ferr error, by string, start time.Time) (Feed, error) {
	now := m.now()
	run := Run{At: now, Error: ferr.Error(), By: by, DurationMS: time.Since(start).Milliseconds(), Count: f.Status.Count}
	out, err := m.updateFeed(f.ID, func(x *Feed) error {
		x.Status.State, x.Status.LastRun, x.Status.Error = "failing", now, ferr.Error()
		if !x.Enabled {
			x.Status.State = "disabled"
		}
		x.History = appendRun(x.History, run)
		return nil
	})
	if err != nil {
		return f, errors.Join(ferr, err)
	}
	return out, ferr
}

// claimBatch takes the feed's next batch number, so two refreshes
// (on two engines) never write one partition.
func (m *Manager) claimBatch(id string) (uint32, error) {
	var batch uint32
	_, err := m.updateFeed(id, func(f *Feed) error {
		batch = max(f.Status.Batch, f.LastBatch) + 1
		f.LastBatch = batch
		return nil
	})
	return batch, err
}

// collect reads a feed's source into indicators.
func (m *Manager) collect(ctx context.Context, f Feed, full bool) ([]Indicator, *Parsed, int64, error) {
	var p *Parsed
	var size int64
	switch f.Kind {
	case KindList:
		items, err := m.List(f.ID)
		if err != nil {
			return nil, nil, 0, err
		}
		p = &Parsed{Format: "list"}
		for _, it := range items {
			in := Indicator{Type: it.Type, Value: it.Value, Confidence: it.Confidence, Threat: it.Threat, Tags: it.Tags, FirstSeen: it.Added, LastSeen: it.Added}
			p.Read++
			if !in.Clean() {
				p.Skipped++
				continue
			}
			p.Indicators = append(p.Indicators, in)
		}
	case KindTAXII:
		fe, err := m.fetcherFor(f)
		if err != nil {
			return nil, nil, 0, err
		}
		after := f.Status.Cursor
		if full {
			after = ""
		}
		p, size, err = fe.taxiiObjects(ctx, f.URL, f.Collection, after, 1000, maxTAXIIPages)
		if err != nil {
			return nil, nil, 0, err
		}
	default:
		fe, err := m.fetcherFor(f)
		if err != nil {
			return nil, nil, 0, err
		}
		data, _, err := fe.get(ctx, f.URL, "", MaxFetchBytes)
		if err != nil {
			return nil, nil, 0, err
		}
		size = int64(len(data))
		m.setProgress(f.ID, func(pr *Progress) { pr.Phase = "reading" })
		p, err = Parse(data, f.Format, f.Mapping)
		if err != nil {
			return nil, nil, size, err
		}
		if p.Read > 0 && len(p.Indicators) == 0 {
			return nil, p, size, fmt.Errorf("none of the %d rows read held an indicator; check the format and the column mapping", p.Read)
		}
	}
	inds := p.Indicators
	if len(f.Types) > 0 {
		kept := inds[:0]
		for _, in := range inds {
			if slices.Contains(f.Types, in.Type) {
				kept = append(kept, in)
			}
		}
		inds = kept
	}
	return inds, p, size, nil
}

// mergeIndicators puts a refresh's indicators together with the batch
// before: one row per value (the most confident, and the latest dates);
// first-seen carried over; with keep, the values no longer listed stay
// until they expire. It counts the values added and removed.
func mergeIndicators(prev, cur []Indicator, f Feed, now time.Time, keep bool) (out []Indicator, added, removed int) {
	old := make(map[string]Indicator, len(prev))
	for _, in := range prev {
		old[in.Value] = in
	}
	seen := make(map[string]int, len(cur))
	for _, in := range cur {
		if in.LastSeen.IsZero() || in.LastSeen.After(now) {
			in.LastSeen = now
		}
		if i, ok := seen[in.Value]; ok {
			x := &out[i]
			if in.Confidence > x.Confidence {
				x.Confidence, x.Threat = in.Confidence, in.Threat
			}
			if in.LastSeen.After(x.LastSeen) {
				x.LastSeen = in.LastSeen
			}
			if !in.FirstSeen.IsZero() && (x.FirstSeen.IsZero() || in.FirstSeen.Before(x.FirstSeen)) {
				x.FirstSeen = in.FirstSeen
			}
			continue
		}
		if o, ok := old[in.Value]; ok {
			if !o.FirstSeen.IsZero() && (in.FirstSeen.IsZero() || o.FirstSeen.Before(in.FirstSeen)) {
				in.FirstSeen = o.FirstSeen
			}
		} else {
			added++
		}
		if in.FirstSeen.IsZero() {
			in.FirstSeen = now
		}
		seen[in.Value] = len(out)
		out = append(out, in)
	}
	for _, o := range prev {
		if _, ok := seen[o.Value]; ok {
			continue
		}
		if keep && !expired(o, f, now) {
			out = append(out, o)
			continue
		}
		removed++
	}
	return out, added, removed
}

// expired says an indicator's time is up by its own date or its feed's
// expiry.
func expired(in Indicator, f Feed, now time.Time) bool {
	if !in.ValidUntil.IsZero() {
		return !in.ValidUntil.After(now)
	}
	if f.ExpireDays > 0 && !in.LastSeen.IsZero() {
		return !in.LastSeen.AddDate(0, 0, f.ExpireDays).After(now)
	}
	return false
}

// ---- building --------------------------------------------------------------------

// rebuildEvery is how often a build runs with nothing changed, so
// indicators that expired leave the dictionaries.
const rebuildEvery = time.Hour

// Build merges the enabled feeds' batches into a new build, loads its
// dictionaries on every node and switches searches to it. force builds
// even when nothing changed since the last build. With no enabled feed
// that holds indicators it removes the build: ErrNone.
func (m *Manager) Build(ctx context.Context, by string, force bool) (Active, error) {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	feeds, err := m.Feeds()
	if err != nil {
		return Active{}, err
	}
	allow, err := m.Allowlist()
	if err != nil {
		return Active{}, err
	}
	now := m.now()
	var in buildInput
	in.Now, in.Allow = now, allow
	for _, f := range feeds {
		if !f.Enabled || f.Status.Batch == 0 {
			continue
		}
		in.Feeds = append(in.Feeds, FeedBatch{Feed: f.ID, Batch: f.Status.Batch, Rows: int64(f.Status.Count), Confidence: f.Confidence, SourceConfidence: f.SourceConfidence, ExpireDays: f.ExpireDays})
	}
	sort.Slice(in.Feeds, func(i, j int) bool { return in.Feeds[i].Feed < in.Feeds[j].Feed })
	hash := inputHash(in)
	cur, err := m.ActiveDoc()
	if err != nil {
		return Active{}, err
	}
	if !force && cur.Hash == hash && cur.Version > 0 && now.Sub(cur.BuiltAt) < rebuildEvery {
		return cur, nil
	}
	nodes := m.nodes()
	if len(nodes) == 0 {
		return cur, errors.New("no ClickHouse to build the indicators in")
	}
	if len(in.Feeds) == 0 {
		return m.clear(ctx, nodes, by)
	}
	first := nodes[0]
	repl, err := m.replicated(ctx, first)
	if err != nil {
		return cur, err
	}
	if err := ensureTables(ctx, first.Client, m.DB, repl); err != nil {
		return cur, err
	}
	fail := func(err error) (Active, error) {
		m.recordBuildError(err)
		return cur, err
	}
	// Each batch whole on the node that merges, which on a cluster may
	// be other than the node that wrote it.
	for _, fb := range in.Feeds {
		got, err := batchCount(ctx, first.Client, m.DB, fb.Feed, fb.Batch)
		if err != nil {
			return fail(err)
		}
		if got != fb.Rows && repl {
			if err := first.Client.Exec(ctx, "SYSTEM SYNC REPLICA "+q(m.DB)+"."+q(IndicatorsTable)); err != nil {
				return fail(fmt.Errorf("waiting for the indicators' replica: %w", err))
			}
			if got, err = batchCount(ctx, first.Client, m.DB, fb.Feed, fb.Batch); err != nil {
				return fail(err)
			}
		}
		if got != fb.Rows {
			return fail(fmt.Errorf("feed %s: ClickHouse holds %d of its %d indicators (restored or lost); refresh the feed", fb.Feed, got, fb.Rows))
		}
	}
	version, err := m.claimVersion()
	if err != nil {
		return fail(err)
	}
	abandon := func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		first.Client.Exec(dctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %d", q(m.DB), q(ActiveTable), version)) // best effort: a later build drops what is left
		for _, n := range nodes {
			for _, d := range dictNames(version) {
				n.Client.Exec(dctx, "DROP DICTIONARY IF EXISTS "+q(m.DB)+"."+q(d)) // best effort: as above
			}
		}
	}
	if err := first.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %d", q(m.DB), q(ActiveTable), version)); err != nil {
		return fail(err)
	}
	insert := fmt.Sprintf("INSERT INTO %s.%s (`version`, `id`, `type`, `value`, `prefix`, `feeds`, `feed_count`, `confidence`, `threat`, `tags`, `ref`, `first_seen`, `last_seen`, `expires`)\n%s",
		q(m.DB), q(ActiveTable), mergeSQL(m.DB, version, in))
	if err := first.Client.Exec(ctx, insert); err != nil {
		abandon()
		return fail(fmt.Errorf("merging the feeds: %w", err))
	}
	rows, byType, byFeed, err := buildCounts(ctx, first.Client, m.DB, version)
	if err != nil {
		abandon()
		return fail(err)
	}
	for _, n := range nodes {
		if err := prepare(ctx, n.Client, m.DB, version, rows, allow, now, repl); err != nil {
			abandon()
			if len(nodes) > 1 {
				return fail(fmt.Errorf("node %s: %w", n.Name, err))
			}
			return fail(err)
		}
	}
	exact, nets, domains := allowParts(allow, now)
	next := Active{Version: version, BuiltAt: now, BuiltBy: by, Rows: rows, ByType: byType, ByFeed: byFeed, Feeds: in.Feeds, Allow: len(exact) + len(nets) + len(domains), Hash: hash}
	newer := false
	err = state.UpdateJSON(m.State, ActiveDoc, &cur, func() error {
		if cur.Version > version {
			newer = true
			return state.ErrUnchanged
		}
		next.Next = cur.Next
		next.Previous = cur.Version
		next.Prev = cur.Feeds
		cur = next
		return nil
	})
	if err != nil {
		abandon()
		return cur, err
	}
	if newer {
		abandon()
		return cur, errors.New("another build finished first and is the one searches read")
	}
	m.forget()
	// Builds before the previous go: the previous stays for a search
	// that compiled against it while this one was made.
	keep := next.Previous
	if keep == 0 {
		keep = version
	}
	for i, n := range nodes {
		if err := dropBelow(ctx, n.Client, m.DB, keep, i == 0); err != nil {
			m.logger().Warn("intel: an older build was not removed; the next build removes it", "node", n.Name, "err", err.Error())
		}
	}
	m.lastHash, m.lastAt = hash, now
	return next, nil
}

// recordBuildError keeps a failed build's reason for the page; the
// build searches read stays.
func (m *Manager) recordBuildError(err error) {
	var a Active
	uerr := state.UpdateJSON(m.State, ActiveDoc, &a, func() error {
		a.Error, a.ErrorAt = err.Error(), m.now()
		return nil
	})
	if uerr != nil {
		m.logger().Warn("intel: a build's failure was not recorded", "err", uerr.Error())
	}
}

// clear removes the build when no feed holds indicators.
func (m *Manager) clear(ctx context.Context, nodes []Node, by string) (Active, error) {
	var a Active
	err := state.UpdateJSON(m.State, ActiveDoc, &a, func() error {
		if a.Version == 0 && a.Previous == 0 {
			return state.ErrUnchanged
		}
		next := a.Next
		if next <= a.Version {
			next = a.Version + 1
		}
		a = Active{Next: next, BuiltAt: m.now(), BuiltBy: by}
		return nil
	})
	if err != nil {
		return a, err
	}
	m.forget()
	for i, n := range nodes {
		if err := dropBelow(ctx, n.Client, m.DB, 0, i == 0); err != nil {
			m.logger().Warn("intel: dictionaries left in ClickHouse; the next build removes them", "node", n.Name, "err", err.Error())
		}
	}
	return a, ErrNone
}

func inputHash(in buildInput) string {
	type allowKey struct{ V, T string }
	var allow []allowKey
	for _, a := range in.Allow {
		if a.Active(in.Now) {
			allow = append(allow, allowKey{a.Value, a.Type})
		}
	}
	data, _ := json.Marshal(struct { // cannot fail: plain values
		F []FeedBatch
		A []allowKey
	}{in.Feeds, allow})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// claimVersion takes the next build number from intel/active.json, so
// two builds never write one partition.
func (m *Manager) claimVersion() (int, error) {
	version := 0
	var a Active
	err := state.UpdateJSON(m.State, ActiveDoc, &a, func() error {
		if a.Next < 1 {
			a.Next = 1
		}
		if a.Next <= a.Version {
			a.Next = a.Version + 1
		}
		version = a.Next
		a.Next++
		return nil
	})
	return version, err
}

// buildCounts are a build's rows, by type and by feed.
func buildCounts(ctx context.Context, c *ch.Client, db string, version int) (int64, map[string]int64, map[string]int64, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT `type`, count() FROM %s.%s WHERE `version` = %d GROUP BY `type`", q(db), q(ActiveTable), version))
	if err != nil {
		return 0, nil, nil, err
	}
	var rows int64
	byType := map[string]int64{}
	for _, r := range res.Rows {
		n := toInt(r[1])
		byType[str(r[0])] = n
		rows += n
	}
	res, err = c.Query(ctx, fmt.Sprintf("SELECT f, count() FROM %s.%s ARRAY JOIN splitByChar(',', `feeds`) AS f WHERE `version` = %d GROUP BY f", q(db), q(ActiveTable), version))
	if err != nil {
		return 0, nil, nil, err
	}
	byFeed := map[string]int64{}
	for _, r := range res.Rows {
		byFeed[str(r[0])] = toInt(r[1])
	}
	return rows, byType, byFeed, nil
}

// ErrNoGrant is a search account that may not read the dictionaries.
var ErrNoGrant = errors.New("the search account may not read the threat intelligence dictionaries: its dictGet grant comes with users.xml from 1.4.0; run logline upgrade, or logline tune, on the host")

// canRead says the search account may read a build's dictionaries.
func canRead(ctx context.Context, c *ch.Client, db string, version int) error {
	_, err := c.Query(ctx, fmt.Sprintf("SELECT dictGetOrDefault(%s, 'type', toUInt64(0), '')", lit(db+"."+IndDict(version))))
	var ce *ch.Error
	if errors.As(err, &ce) && (ce.Name == "ACCESS_DENIED" || ce.Code == 497) {
		return ErrNoGrant
	}
	return err
}

// ---- searches --------------------------------------------------------------------

// Resolve is the build a search reads, its dictionaries checked on each
// of the nodes the search runs on (made again where they are missing),
// with the matching settings. No build is chsql.ErrNoIntel.
func (m *Manager) Resolve(ctx context.Context, nodes []Node) (*chsql.IntelDef, error) {
	a, err := m.ActiveDoc()
	if err != nil {
		return nil, err
	}
	if a.Version == 0 {
		return nil, chsql.ErrNoIntel
	}
	set, err := m.Settings()
	if err != nil {
		return nil, err
	}
	def := &chsql.IntelDef{Net: NetDict(a.Version), Val: ValDict(a.Version), Ind: IndDict(a.Version), Fields: set.MatchFields(), Auto: set.AutoOn()}
	if len(nodes) == 0 {
		return def, nil
	}
	repl, err := m.replicated(ctx, nodes[0])
	if err != nil {
		return nil, fmt.Errorf("ioc: %w", err)
	}
	allow, err := m.Allowlist()
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.Client == nil || m.fresh(n.Name, a.Version) {
			continue
		}
		ok, err := ready(ctx, n.Client, m.DB, a.Version)
		if err == nil && !ok {
			err = prepare(ctx, n.Client, m.DB, a.Version, a.Rows, allow, a.BuiltAt, repl)
		}
		if err != nil {
			where := ""
			if len(nodes) > 1 {
				where = " on node " + n.Name
			}
			return nil, fmt.Errorf("ioc: the threat intelligence indicators (build %d of %s) are not ready in ClickHouse%s: %w; refresh a feed on the Threat Intel page", a.Version, a.BuiltAt.Format("2006-01-02 15:04"), where, err)
		}
		if n.Search != nil && n.Search != n.Client {
			if err := canRead(ctx, n.Search, m.DB, a.Version); err != nil {
				return nil, fmt.Errorf("ioc: %w", err)
			}
		}
		m.mu.Lock()
		if m.ok == nil {
			m.ok = map[string]okAt{}
		}
		m.ok[n.Name] = okAt{version: a.Version, at: time.Now()}
		m.mu.Unlock()
	}
	return def, nil
}

func (m *Manager) fresh(node string, version int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ok, has := m.ok[node]
	return has && ok.version == version && time.Since(ok.at) < readyFor
}

// Tidy removes from a node the dictionaries no build names. The engine
// runs it at start, best effort.
func (m *Manager) Tidy(ctx context.Context, n Node) error {
	a, err := m.ActiveDoc()
	if err != nil {
		return err
	}
	keep := a.Previous
	if keep == 0 {
		keep = a.Version
	}
	return dropBelow(ctx, n.Client, m.DB, keep, false)
}
