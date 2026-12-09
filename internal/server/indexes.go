// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
)

// ---- indexes ----------------------------------------------------------------
// The Indexes page's figures (GET /api/indexes): every index with its
// events, its size, its first and last event and the roles that may
// search it, and the table's totals.
//
// They cost ClickHouse little. The totals are system.parts, which is
// metadata. The figures per index come from the parts too: a part never
// changes once written, so each active part is counted once (its rows,
// its raw text's bytes and its first and last event per index, a GROUP
// BY over the part's index column, the offsets of _raw and its _time)
// and kept; a later look counts only the parts written or merged since.
// A first look at a large table counts the newest parts up to a budget
// and says how much it has counted; the next look carries on. The
// answer is kept for a minute and a half besides, like the data
// sources.
//
// The bytes on disk of an index are an estimate: a part holds every
// index's events compressed together, so its bytes are shared out by
// each index's share of the part's raw text.

const (
	indexesCache   = 90 * time.Second
	indexesTimeout = 30 * time.Second
	// indexesBudget is how many rows one look counts at most, newest
	// parts first, and indexesBatch how many parts one query names.
	indexesBudget = 300_000_000
	indexesBatch  = 2000
	// indexMetaDoc keeps the indexes made on the page with what each is
	// for (PUT /api/indexes/{name}).
	indexMetaDoc = "indexes.json"
	// maxIndexDescription bounds what an index is for, in characters.
	maxIndexDescription = 300
)

// indexStat is one index on the page.
type indexStat struct {
	Name   string `json:"name"`
	Events int64  `json:"events"`
	// RawBytes is the events' raw text; DiskBytes the index's share of
	// the parts' bytes on disk (an estimate).
	RawBytes  int64      `json:"raw_bytes"`
	DiskBytes int64      `json:"disk_bytes"`
	First     *time.Time `json:"first,omitempty"`
	Last      *time.Time `json:"last,omitempty"`
	// Builtin is the platform's own (a name that starts with _).
	Builtin bool `json:"builtin,omitempty"`
	// Made, Description, CreatedAt and CreatedBy are set for an index
	// made on the page (or by PUT /api/indexes/{name}).
	Made        bool       `json:"made,omitempty"`
	Description string     `json:"description,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	// Readers are the roles that may search the index (they hold search
	// and their index list reaches it); Accounts the accounts whose own
	// index list does.
	Readers  []string `json:"readers"`
	Accounts []string `json:"accounts,omitempty"`
}

// indexTotals are the events table's, from system.parts.
type indexTotals struct {
	Events    int64 `json:"events"`
	DiskBytes int64 `json:"disk_bytes"`
	// DataBytes is every column uncompressed: DataBytes / DiskBytes is
	// how much smaller the table is on disk.
	DataBytes int64      `json:"data_bytes"`
	RawBytes  int64      `json:"raw_bytes"`
	Parts     int64      `json:"parts"`
	Oldest    *time.Time `json:"oldest,omitempty"`
	Newest    *time.Time `json:"newest,omitempty"`
}

// IndexesAnswer is the answer of GET /api/indexes.
type IndexesAnswer struct {
	Indexes []indexStat `json:"indexes"`
	Totals  indexTotals `json:"totals"`
	// Counted is the share of the table's rows counted per index so far:
	// 1 once every part is; below it, the figures per index are short by
	// the rest and the next look carries on.
	Counted   float64   `json:"counted"`
	CheckedAt time.Time `json:"checked_at"`
	// Error is set when ClickHouse could not be read: the indexes made
	// on the page are still listed, without figures.
	Error string `json:"error,omitempty"`
}

// indexMeta is an index made on the page.
type indexMeta struct {
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by,omitempty"`
}

// partKey is an active part: its shard (0 on one host) and name.
type partKey struct {
	shard int64
	name  string
}

// tablePart is an active part as system.parts gives it: its rows, its
// bytes on disk and uncompressed, and its newest event (Unix seconds).
type tablePart struct {
	key              partKey
	rows, disk, data int64
	newest           int64
}

// partIndex is one index's events in one part.
type partIndex struct {
	rows, raw   int64
	first, last int64 // Unix milliseconds
}

// partCounts keeps what each active part holds per index, so a part is
// counted once.
type partCounts struct {
	mu    sync.Mutex
	parts map[partKey]map[string]partIndex
	// kept is the last answer, made at; its own lock rather than the
	// memo's, so a long first count holds up nothing else.
	kept *IndexesAnswer
	at   time.Time
}

// handleIndexes answers GET /api/indexes; refresh=1 skips the cached
// answer (the parts already counted stay counted).
func (s *Server) handleIndexes(w http.ResponseWriter, r *http.Request) {
	var a IndexesAnswer
	if v, err := s.indexAnswer(r, r.URL.Query().Get("refresh") == "1"); err != nil {
		s.cfg.Logger.Error("index figures failed", "request_id", RequestID(r.Context()), "err", err.Error())
		a = IndexesAnswer{Indexes: []indexStat{}, CheckedAt: time.Now().UTC(), Error: "ClickHouse: " + err.Error()}
	} else {
		a = *v
	}
	// The indexes made on the page and the readers are read per call:
	// they change with a click, the figures do not.
	meta, err := s.indexMetas()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.withMeta(a, meta))
}

// indexAnswer is the kept answer while it is fresh, else a new one; a
// failed count is not kept, so the next look tries again.
func (s *Server) indexAnswer(r *http.Request, refresh bool) (*IndexesAnswer, error) {
	c := &s.indexParts
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.kept != nil && !refresh && time.Since(c.at) < indexesCache {
		return c.kept, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), indexesTimeout)
	defer cancel()
	a, err := s.indexFigures(ctx)
	if err != nil {
		return nil, err
	}
	c.kept, c.at = a, time.Now()
	return a, nil
}

// withMeta is the answer with the indexes made on the page and those
// the retention policy names added, what each is for, and who may
// search each. The cached answer is shared, so
// this makes a copy.
func (s *Server) withMeta(a IndexesAnswer, meta map[string]indexMeta) IndexesAnswer {
	out := a
	out.Indexes = make([]indexStat, 0, len(a.Indexes)+len(meta))
	seen := map[string]bool{}
	for _, x := range a.Indexes {
		seen[x.Name] = true
		out.Indexes = append(out.Indexes, x)
	}
	named := make([]string, 0, len(meta))
	for name := range meta {
		named = append(named, name)
	}
	// An index the retention policy names is an index too, events or not.
	if s.cfg.Retention != nil {
		if p, err := s.cfg.Retention.Store.Policy(); err == nil {
			for name := range p.Indexes {
				named = append(named, name)
			}
			for name := range p.Hot {
				named = append(named, name)
			}
			for _, r := range p.Rules {
				named = append(named, r.Index)
			}
		}
	}
	for _, name := range named {
		if !seen[name] {
			seen[name] = true
			out.Indexes = append(out.Indexes, indexStat{Name: name})
		}
	}
	var roles []auth.RoleDef
	var users []auth.User
	if s.cfg.Auth != nil {
		roles, users = s.cfg.Auth.Roles(), s.cfg.Auth.Users()
	}
	for i := range out.Indexes {
		x := &out.Indexes[i]
		x.Builtin = internal(x.Name)
		if m, ok := meta[x.Name]; ok {
			t := m.CreatedAt
			x.Made, x.Description, x.CreatedAt, x.CreatedBy = true, m.Description, &t, m.CreatedBy
		}
		x.Readers, x.Accounts = []string{}, nil
		for _, d := range roles {
			if slices.Contains(d.Capabilities, auth.CapSearch) && auth.IndexAllowed(d.Indexes, x.Name) {
				x.Readers = append(x.Readers, string(d.Name))
			}
		}
		for _, u := range users {
			if u.Indexes != nil && auth.IndexAllowed(u.Indexes, x.Name) {
				x.Accounts = append(x.Accounts, u.Name)
			}
		}
	}
	sortIndexes(out.Indexes)
	return out
}

// sortIndexes puts the data's indexes first, the biggest first, then the
// platform's own.
func sortIndexes(list []indexStat) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if internal(a.Name) != internal(b.Name) {
			return internal(b.Name)
		}
		if a.Events != b.Events {
			return a.Events > b.Events
		}
		return a.Name < b.Name
	})
}

// partsRead is system.parts as the figures read it: every shard's, with
// the shard's number, where the events are split across shards; this
// node's otherwise.
func (s *Server) partsRead() (from, shard string) {
	if s.cfg.Replicas != nil && s.cfg.Replicas.ReadsShards() {
		return "cluster(" + chsql.Literal(install.ClusterName) + ", system.parts)", "_shard_num"
	}
	return "system.parts", "0"
}

// indexFigures counts; the caller holds s.indexParts.mu.
func (s *Server) indexFigures(ctx context.Context) (*IndexesAnswer, error) {
	now := time.Now().UTC()
	from, shard := s.partsRead()
	res, err := s.cfg.Client.Query(ctx, fmt.Sprintf("SELECT %s, name, rows, bytes_on_disk, data_uncompressed_bytes, toUnixTimestamp(min_time), toUnixTimestamp(max_time) FROM %s WHERE active AND database = %s AND table = 'events'",
		shard, from, chsql.Literal(s.cfg.Database)))
	if err != nil {
		return nil, err
	}
	parts := make([]tablePart, 0, len(res.Rows))
	a := &IndexesAnswer{Indexes: []indexStat{}, CheckedAt: now}
	var oldest, newest int64
	for _, row := range res.Rows {
		p := tablePart{key: partKey{asInt(row, 0), asString(row, 1)}, rows: asInt(row, 2), disk: asInt(row, 3), data: asInt(row, 4), newest: asInt(row, 6)}
		parts = append(parts, p)
		a.Totals.Events += p.rows
		a.Totals.DiskBytes += p.disk
		a.Totals.DataBytes += p.data
		a.Totals.Parts++
		if lo := asInt(row, 5); lo > 0 && (oldest == 0 || lo < oldest) {
			oldest = lo
		}
		if p.newest > newest {
			newest = p.newest
		}
	}
	if oldest > 0 {
		t := time.Unix(oldest, 0).UTC()
		a.Totals.Oldest = &t
	}
	if newest > 0 {
		t := time.Unix(newest, 0).UTC()
		a.Totals.Newest = &t
	}

	// The parts not counted yet, newest first, up to the budget.
	c := &s.indexParts
	if c.parts == nil {
		c.parts = map[partKey]map[string]partIndex{}
	}
	active := make(map[partKey]bool, len(parts))
	var todo []tablePart
	for _, p := range parts {
		active[p.key] = true
		if _, ok := c.parts[p.key]; !ok {
			todo = append(todo, p)
		}
	}
	for k := range c.parts {
		if !active[k] {
			delete(c.parts, k) // merged away or dropped
		}
	}
	sort.Slice(todo, func(i, j int) bool { return todo[i].newest > todo[j].newest })
	var budget int64
	for len(todo) > 0 && budget < indexesBudget {
		n := 0
		for n < len(todo) && n < indexesBatch && budget < indexesBudget {
			budget += todo[n].rows
			n++
		}
		if err := s.countParts(ctx, todo[:n]); err != nil {
			return nil, err
		}
		todo = todo[n:]
	}
	// What is left of todo is counted by the next look.

	// Each index across the parts counted.
	by := map[string]*indexStat{}
	var counted int64
	for _, p := range parts {
		per, ok := c.parts[p.key]
		if !ok {
			continue
		}
		counted += p.rows
		var raw, rows int64
		for _, x := range per {
			raw += x.raw
			rows += x.rows
		}
		for name, x := range per {
			st := by[name]
			if st == nil {
				st = &indexStat{Name: name}
				by[name] = st
			}
			st.Events += x.rows
			st.RawBytes += x.raw
			a.Totals.RawBytes += x.raw
			// The part's bytes, shared by raw text (by rows for a part
			// of empty events).
			switch {
			case raw > 0:
				st.DiskBytes += int64(float64(p.disk) * float64(x.raw) / float64(raw))
			case rows > 0:
				st.DiskBytes += int64(float64(p.disk) * float64(x.rows) / float64(rows))
			}
			if x.first > 0 && (st.First == nil || x.first < st.First.UnixMilli()) {
				t := time.UnixMilli(x.first).UTC()
				st.First = &t
			}
			if x.last > 0 && (st.Last == nil || x.last > st.Last.UnixMilli()) {
				t := time.UnixMilli(x.last).UTC()
				st.Last = &t
			}
		}
	}
	for _, st := range by {
		a.Indexes = append(a.Indexes, *st)
	}
	sortIndexes(a.Indexes)
	a.Counted = 1
	if a.Totals.Events > 0 {
		a.Counted = float64(counted) / float64(a.Totals.Events)
	}
	return a, nil
}

// countParts counts what each of the parts holds per index and keeps
// it. The caller holds the lock.
func (s *Server) countParts(ctx context.Context, parts []tablePart) error {
	names := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		if !seen[p.key.name] {
			seen[p.key.name] = true
			names = append(names, chsql.Literal(p.key.name))
		}
	}
	_, shard := s.partsRead()
	res, err := s.cfg.Client.Query(ctx, fmt.Sprintf("SELECT %s AS shard, _part, `index`, count(), sum(`_raw`.size), toUnixTimestamp64Milli(min(`_time`)), toUnixTimestamp64Milli(max(`_time`)) FROM %s WHERE _part IN (%s) GROUP BY shard, _part, `index`",
		shard, s.eventsRead(), strings.Join(names, ", ")))
	if err != nil {
		return err
	}
	want := map[partKey]bool{}
	for _, p := range parts {
		want[p.key] = true
		// A part with no rows left still counts as counted.
		s.indexParts.parts[p.key] = map[string]partIndex{}
	}
	for _, row := range res.Rows {
		k := partKey{asInt(row, 0), asString(row, 1)}
		if !want[k] {
			continue // a part of that name on another shard, counted already
		}
		s.indexParts.parts[k][asString(row, 2)] = partIndex{rows: asInt(row, 3), raw: asInt(row, 4), first: asInt(row, 5), last: asInt(row, 6)}
	}
	return nil
}

// ---- the indexes made on the page -----------------------------------------------

// The name rule is retention's (an index a policy can name); the
// platform's own, starting with _, are the engine's to make.
var newIndexRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (s *Server) indexMetas() (map[string]indexMeta, error) {
	out := map[string]indexMeta{}
	if s.cfg.State == nil {
		return out, nil
	}
	if err := state.Get(s.cfg.State, indexMetaDoc, &out); err != nil && !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}
	return out, nil
}

// handlePutIndex is PUT /api/indexes/{name} {description}: makes an
// index on the page, or changes what it is for. An index needs no
// making to take events (an input's first event makes it); made here,
// it is listed before any arrive, with what it is for.
func (s *Server) handlePutIndex(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.cfg.State == nil {
		writeError(w, http.StatusNotFound, "this engine has no state store")
		return
	}
	var req struct {
		Description string `json:"description"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Description = strings.TrimSpace(req.Description)
	var verr error
	switch {
	case strings.HasPrefix(name, "_"):
		verr = fmt.Errorf("%s: names that start with _ are the platform's own indexes", name)
	case !newIndexRe.MatchString(name):
		verr = fmt.Errorf("bad index name %q: lowercase letters, digits, _ and -, starting with a letter or digit, up to 63 characters", name)
	case len([]rune(req.Description)) > maxIndexDescription:
		verr = fmt.Errorf("the description is longer than %d characters", maxIndexDescription)
	case strings.IndexFunc(req.Description, unicode.IsControl) >= 0:
		verr = errors.New("the description is one line of text")
	}
	if verr != nil {
		s.audit(r, "index.update", name, verr, nil)
		writeError(w, http.StatusBadRequest, verr.Error())
		return
	}
	event := "index.update"
	var made indexMeta
	all := map[string]indexMeta{}
	err := state.UpdateJSON(s.cfg.State, indexMetaDoc, &all, func() error {
		m, ok := all[name]
		if !ok {
			event = "index.create"
			m = indexMeta{CreatedAt: time.Now().UTC(), CreatedBy: actorOf(r).user}
		}
		m.Description = req.Description
		all[name] = m
		made = m
		return nil
	})
	s.audit(r, event, name, err, map[string]any{"description": req.Description})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "description": made.Description, "created_at": made.CreatedAt, "created_by": made.CreatedBy})
}

// handleDeleteIndex is DELETE /api/indexes/{name}: forgets an index made
// on the page. Its events, if any arrived, stay where they are.
func (s *Server) handleDeleteIndex(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.cfg.State == nil {
		writeError(w, http.StatusNotFound, "this engine has no state store")
		return
	}
	found := false
	all := map[string]indexMeta{}
	err := state.UpdateJSON(s.cfg.State, indexMetaDoc, &all, func() error {
		if _, found = all[name]; !found {
			return state.ErrUnchanged
		}
		delete(all, name)
		return nil
	})
	if err == nil && !found {
		err = fmt.Errorf("no index %s was made on the page", name)
		s.audit(r, "index.delete", name, err, nil)
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit(r, "index.delete", name, err, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
