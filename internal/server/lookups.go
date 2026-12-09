// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- lookups (docs/LOOKUPS.md) -------------------------------------------------

// previewRows is how many rows GET /api/lookups/{name} shows by default,
// pageRowsMax the most one page may ask for (?offset=&limit=).
const (
	previewRows = 100
	pageRowsMax = 1000
)

func (s *Server) lookupsOn(w http.ResponseWriter) bool {
	if s.cfg.Lookups == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

// syncer keeps the lookups' ClickHouse tables, through the engine's
// own account.
func (s *Server) syncer() *lookup.Syncer {
	return &lookup.Syncer{Store: s.cfg.Lookups, Client: s.cfg.Client, DB: s.cfg.Database}
}

// lookupResolver is what a search resolves lookup names with: the store,
// with each lookup's ClickHouse table checked (and pushed again when it
// is missing or stale) before the search reads it. A search that reads
// the shards joins each shard's own copy (D128-8, D129-5), so then the
// table is checked on every data node. A table that cannot be made
// leaves the lookup to the engine.
type lookupResolver struct {
	s      *Server
	ctx    context.Context
	shards bool // the search reads the shards
}

func (l lookupResolver) Resolve(name string) (*plan.LookupRef, error) {
	if l.s.cfg.Lookups == nil {
		return nil, errors.New("no lookups are available here")
	}
	m, err := l.s.cfg.Lookups.Get(name)
	if errors.Is(err, lookup.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", lookup.ErrNotFound, name)
	}
	if err != nil {
		return nil, err
	}
	ref := &plan.LookupRef{Name: name, Fields: m.Fields, Def: m.Definition, Read: func() (*lookup.Table, error) { return l.s.cfg.Lookups.Read(name) }}
	if l.s.cfg.Client == nil {
		return ref, nil
	}
	if err := l.s.syncer().Ensure(l.ctx, name); err != nil {
		l.s.cfg.Logger.Warn("lookup table not available in ClickHouse; the lookup runs in the engine", "lookup", name, "err", err.Error())
		return ref, nil
	}
	if l.shards && l.s.cfg.Replicas != nil {
		for _, r := range l.s.cfg.Replicas.DataReplicas() {
			if r.Local || r.Client == nil {
				continue // the local table is the one just checked
			}
			y := &lookup.Syncer{Store: l.s.cfg.Lookups, Client: r.Client, DB: l.s.cfg.Database}
			if err := y.Ensure(l.ctx, name); err != nil {
				l.s.cfg.Logger.Warn("lookup table not available on a data node; the lookup runs in the engine", "lookup", name, "node", r.Node, "err", err.Error())
				return ref, nil
			}
		}
	}
	ref.Table = lookup.TableName(name)
	return ref, nil
}

// writeOutputLookup stores a search's results as a lookup (`|
// outputlookup <name>`): replacing what was there, or added to it with
// append=true; at most max rows. No results write an empty lookup unless
// create_empty=false (a new one) or override_if_empty=false (one that
// exists) says to leave it. It pushes the table and says whether it
// wrote anything.
func (s *Server) writeOutputLookup(ctx context.Context, name string, out *spl.OutputlookupCmd, columns []string, rows []exec.Row, by string) (lookup.Meta, bool, error) {
	if s.cfg.Lookups == nil {
		return lookup.Meta{}, false, errors.New("outputlookup: no data directory configured")
	}
	if out == nil {
		out = &spl.OutputlookupCmd{Table: name, CreateEmpty: true, OverrideIfEmpty: true}
	}
	if out.Max > 0 && len(rows) > out.Max {
		rows = rows[:out.Max]
	}
	old, err := s.cfg.Lookups.Get(name)
	exists := err == nil
	if err != nil && !errors.Is(err, lookup.ErrNotFound) {
		return lookup.Meta{}, false, fmt.Errorf("outputlookup: %w", err)
	}
	if len(rows) == 0 && ((exists && (!out.OverrideIfEmpty || out.Append)) || (!exists && !out.CreateEmpty)) {
		return old, false, nil // nothing to write, and the options say to leave it
	}
	t, err := plan.LookupOf(name, &exec.Table{Columns: columns, Rows: rows})
	if err != nil {
		return lookup.Meta{}, false, fmt.Errorf("outputlookup: %w", err)
	}
	if out.KeyField != "" && (!exists || old.Kind != lookup.KindKV) {
		return lookup.Meta{}, false, fmt.Errorf("outputlookup: key_field is for a KV store lookup, and %s is not one", name)
	}
	if exists && (out.Append || out.KeyField != "" || len(t.Fields) == 0) {
		prev, err := s.cfg.Lookups.Read(name)
		if err != nil {
			return lookup.Meta{}, false, fmt.Errorf("outputlookup: %w", err)
		}
		switch {
		case out.KeyField != "":
			if t, err = upsertLookup(prev, t, out.KeyField); err != nil {
				return lookup.Meta{}, false, fmt.Errorf("outputlookup: %w", err)
			}
		case out.Append:
			t = appendLookup(prev, t)
		default:
			t = &lookup.Table{Name: name, Fields: prev.Fields} // no results, no fields: empty, same fields
		}
	}
	if len(t.Fields) == 0 {
		return lookup.Meta{}, false, errors.New("outputlookup: the results have no fields to write")
	}
	if len(t.Rows) > lookup.MaxRows {
		return lookup.Meta{}, false, fmt.Errorf("outputlookup: the lookup would have %d rows; the most is %d", len(t.Rows), lookup.MaxRows)
	}
	m, err := s.cfg.Lookups.Put(t, "", by)
	if err != nil {
		return lookup.Meta{}, false, fmt.Errorf("outputlookup: %w", err)
	}
	s.pushLookup(ctx, t, m.Hash)
	return m, true, nil
}

// upsertLookup writes results into a KV store lookup by key: a result
// whose keyField value is a row's key changes that row's fields it has,
// the others are added with that value as their key (a new key when it
// is empty).
func upsertLookup(prev, add *lookup.Table, keyField string) (*lookup.Table, error) {
	kc := add.Col(keyField)
	if kc < 0 {
		return nil, fmt.Errorf("the results have no field %s for the keys", keyField)
	}
	out := appendLookup(prev, &lookup.Table{Fields: add.Fields}) // prev's rows, with add's fields
	keyCol := out.Col(lookup.KeyField)
	at := map[string]int{}
	for i, r := range out.Rows {
		at[r[keyCol]] = i
	}
	for _, r := range add.Rows {
		k := strings.TrimSpace(r[kc])
		i, found := at[k]
		if !found || k == "" {
			out.Rows = append(out.Rows, make([]string, len(out.Fields)))
			i = len(out.Rows) - 1
			out.Rows[i][keyCol] = k
			if k != "" {
				at[k] = i
			}
		}
		for j, f := range add.Fields {
			if f == keyField || f == lookup.KeyField {
				continue
			}
			out.Rows[i][out.Col(f)] = r[j]
		}
	}
	return out, nil
}

// appendLookup is the rows of add after those of prev: the fields are
// prev's and then any new ones, missing values empty.
func appendLookup(prev, add *lookup.Table) *lookup.Table {
	out := &lookup.Table{Name: prev.Name, Fields: append([]string(nil), prev.Fields...)}
	for _, f := range add.Fields {
		if out.Col(f) < 0 {
			out.Fields = append(out.Fields, f)
		}
	}
	for _, r := range prev.Rows {
		row := make([]string, len(out.Fields))
		copy(row, r)
		out.Rows = append(out.Rows, row)
	}
	for _, r := range add.Rows {
		row := make([]string, len(out.Fields))
		for i, f := range add.Fields {
			row[out.Col(f)] = r[i]
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

// pushLookup writes a lookup's ClickHouse table, best effort: a push
// that fails is logged and repeated when a search next uses the lookup.
func (s *Server) pushLookup(ctx context.Context, t *lookup.Table, hash string) {
	if s.cfg.Client == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := s.syncer().Push(pctx, t, hash); err != nil {
		s.cfg.Logger.Warn("lookup table not pushed to ClickHouse; it is retried on first use", "lookup", t.Name, "err", err.Error())
	}
}

func writeLookupError(w http.ResponseWriter, err error) {
	var ve *lookup.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, lookup.ErrNotFound), errors.Is(err, lookup.ErrNoRow):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, lookup.ErrKeyExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "exists"})
	case errors.Is(err, lookup.ErrNotKV):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "not_kv"})
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func lookupName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name, err := lookup.CleanName(r.PathValue("name"))
	if err != nil {
		writeLookupError(w, err)
		return "", false
	}
	return name, true
}

func (s *Server) handleLookups(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	all, err := s.cfg.Lookups.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Each with where it is used (lookupUses), for the page's cards.
	type item struct {
		lookup.Meta
		UsedBy []lookupUse `json:"used_by,omitempty"`
	}
	p, _ := principalFrom(r.Context())
	uses := s.lookupUses(p)
	out := make([]item, len(all))
	for i := range all {
		out[i] = item{all[i].Public(), uses[all[i].Name]}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lookups": out, "limits": map[string]any{"bytes": lookup.MaxBytes, "rows": lookup.MaxRows, "fields": lookup.MaxFields}})
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	m, err := s.cfg.Lookups.Get(name)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	q := r.URL.Query()
	if q.Get("download") != "" {
		data, ctype, ext := []byte(nil), "text/csv; charset=utf-8", "csv"
		if q.Get("format") == "json" {
			t, err := s.cfg.Lookups.Read(name)
			if err != nil {
				writeLookupError(w, err)
				return
			}
			data, ctype, ext = t.JSON(), "application/json", "json"
		} else if data, err = s.cfg.Lookups.Bytes(name); err != nil {
			writeLookupError(w, err)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.`+ext+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Write(data) // #nosec G705 -- CSV or JSON as an attachment with its own content type and nosniff, never HTML; best effort: a client that went away gets nothing
		return
	}
	t, err := s.cfg.Lookups.Read(name)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	offset, limit := intParam(q.Get("offset"), 0), intParam(q.Get("limit"), previewRows)
	if offset < 0 || limit < 1 || limit > pageRowsMax {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("offset is 0 or more and limit 1 to %d", pageRowsMax))
		return
	}
	rows := t.Rows[min(offset, len(t.Rows)):]
	if len(rows) > limit {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = [][]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lookup": m.Public(), "rows": rows, "offset": offset, "preview": offset > 0 || len(rows) < len(t.Rows)})
}

// intParam reads a query parameter as a whole number, def when it is
// empty, -1 when it is not a number.
func intParam(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

// handleEditLookup changes cells and rows of a lookup (lookup.Edit),
// made against the hash the client read; 409 when it changed since.
func (s *Server) handleEditLookup(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	var e lookup.Edit
	extendUpload(w)
	if !decodeUpTo(w, r, &e, lookup.MaxBytes) {
		return
	}
	p, _ := principalFrom(r.Context())
	m, t, err := s.cfg.Lookups.Edit(name, e, p.User.Name)
	s.audit(r, "lookup.update", name, err, map[string]any{"edit": map[string]int{"set": len(e.Set), "delete": len(e.Delete), "add": len(e.Add)}, "rows": m.Rows})
	if errors.Is(err, lookup.ErrChanged) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "changed"})
		return
	}
	if err != nil {
		writeLookupError(w, err)
		return
	}
	s.pushLookup(r.Context(), t, m.Hash)
	writeJSON(w, http.StatusOK, map[string]any{"lookup": m.Public()})
}

// handlePutLookup creates or replaces a lookup. The body is JSON with
// the CSV text (or "rows", an array of objects), an optional description
// and an optional definition; or the CSV itself with a text/csv content
// type, or a JSON array of objects, the description then in the query
// string. A body with a description or a definition and no contents
// changes those alone; a null definition makes it the plain lookup.
// ?check=1 parses the contents and says what a replace would do
// (lookup.Check) without storing anything. A JSON body's "hash" makes
// it a replace of a lookup that exists, made only while the lookup still
// has that hash (the one the client read): 409 when it changed since,
// 404 when it is gone. The page's table editor saves column changes so.
func (s *Server) handlePutLookup(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	p, _ := principalFrom(r.Context())
	var csv, description, kind, ifHash string
	var definition, records json.RawMessage
	extendUpload(w)
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lookup.MaxBytes*2+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return
	}
	switch {
	case strings.HasPrefix(r.Header.Get("Content-Type"), "text/csv"):
		csv, description = string(data), r.URL.Query().Get("description")
	case strings.HasPrefix(strings.TrimSpace(string(data)), "["):
		records, description = data, r.URL.Query().Get("description")
	default:
		var req struct {
			Description *string         `json:"description"`
			CSV         string          `json:"csv"`
			Rows        json.RawMessage `json:"rows"`
			Definition  json.RawMessage `json:"definition"`
			Kind        string          `json:"kind"`
			Fields      []string        `json:"fields"`
			// Hash: replace only while the lookup has this hash.
			Hash string `json:"hash"`
			// A URL lookup's source (lookup.Source).
			URL    string  `json:"url"`
			Format string  `json:"format"`
			Every  int     `json:"every_s"`
			Header string  `json:"header"`
			Value  *string `json:"value"`
		}
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error(), "kind": "invalid"})
			return
		}
		csv, definition, records, ifHash = req.CSV, req.Definition, req.Rows, req.Hash
		if ifHash != "" && req.Kind != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "hash replaces a lookup that exists and keeps its kind; leave kind out", "kind": "invalid"})
			return
		}
		switch req.Kind {
		case "", "csv":
		case lookup.KindKV:
			kind = lookup.KindKV
		case lookup.KindURL:
			desc := ""
			if req.Description != nil {
				desc = *req.Description
			}
			src := lookup.Source{URL: req.URL, Format: req.Format, Every: req.Every, Header: req.Header}
			if req.Value != nil {
				src.Value = *req.Value
			}
			s.putURLLookup(w, r, name, desc, src, req.Value == nil, p.User.Name)
			return
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "kind is csv, kv or url", "kind": "invalid"})
			return
		}
		if kind == lookup.KindKV && csv == "" && len(records) == 0 {
			// A new KV store lookup, empty, with the fields named.
			desc := ""
			if req.Description != nil {
				desc = *req.Description
			}
			m, err := s.cfg.Lookups.CreateKV(name, req.Fields, desc, p.User.Name)
			s.audit(r, "lookup.create", name, err, map[string]any{"kind": lookup.KindKV, "fields": req.Fields})
			if err != nil {
				writeLookupError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"lookup": m.Public()})
			return
		}
		if req.Description != nil {
			description = *req.Description
		}
		if csv == "" && len(records) == 0 && (req.Description != nil || len(definition) > 0) {
			var m lookup.Meta
			var err error
			if req.Description != nil {
				m, err = s.cfg.Lookups.Describe(name, description, p.User.Name)
			}
			if err == nil && len(definition) > 0 {
				m, err = s.defineLookup(name, definition, p.User.Name)
			}
			s.audit(r, "lookup.update", name, err, map[string]any{"description": req.Description != nil, "definition": len(definition) > 0})
			if err != nil {
				writeLookupError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"lookup": m.Public()})
			return
		}
	}
	if csv == "" && len(records) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the body needs the CSV, with the field names on its first line, or the rows as a JSON array of objects", "kind": "invalid"})
		return
	}
	var t *lookup.Table
	if len(records) > 0 {
		t, err = lookup.ParseJSON(name, records)
	} else {
		t, err = lookup.Parse(name, strings.NewReader(csv))
	}
	if err != nil {
		writeLookupError(w, err)
		return
	}
	if r.URL.Query().Get("check") != "" {
		var old *lookup.Meta
		if m, err := s.cfg.Lookups.Get(name); err == nil {
			old = &m
		}
		writeJSON(w, http.StatusOK, map[string]any{"check": lookup.CheckReplace(old, t)})
		return
	}
	if ifHash != "" {
		s.replaceLookupIf(w, r, t, ifHash, description, definition, p.User.Name)
		return
	}
	_, existed := s.cfg.Lookups.Get(name)
	m, err := s.cfg.Lookups.PutAs(t, description, p.User.Name, kind)
	if err == nil && len(definition) > 0 {
		m, err = s.defineLookup(name, definition, p.User.Name)
	}
	event := "lookup.create"
	if existed == nil {
		event = "lookup.update"
	}
	s.audit(r, event, name, err, map[string]any{"rows": len(t.Rows), "fields": t.Fields, "bytes": m.Bytes, "definition": len(definition) > 0})
	if err != nil {
		writeLookupError(w, err)
		return
	}
	s.pushLookup(r.Context(), t, m.Hash)
	status := http.StatusOK
	if existed != nil {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"lookup": m.Public()})
}

// ---- lookups from a URL -------------------------------------------------------

// fetcher fetches URL lookups; s.fetchAllow, set by tests, lets it reach
// addresses the default rule refuses.
func (s *Server) fetcher() *lookup.Fetcher {
	return &lookup.Fetcher{Store: s.cfg.Lookups, Allow: s.fetchAllow}
}

// putURLLookup makes a URL lookup from its first fetch (nothing is kept
// when it fails), or changes one's source and fetches it again (the
// contents stay when that fails, with the error recorded).
func (s *Server) putURLLookup(w http.ResponseWriter, r *http.Request, name, description string, src lookup.Source, keepValue bool, by string) {
	prepared, err := s.cfg.Lookups.PrepareSource(name, src, keepValue)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	details := map[string]any{"kind": lookup.KindURL, "url": prepared.URL, "every_s": prepared.Every}
	_, existed := s.cfg.Lookups.Get(name)
	var m lookup.Meta
	var t *lookup.Table
	if existed == nil {
		m, t, err = s.fetcher().Update(r.Context(), name, description, prepared, by)
		s.audit(r, "lookup.update", name, err, details)
	} else {
		m, t, err = s.fetcher().Create(r.Context(), name, description, prepared, by)
		s.audit(r, "lookup.create", name, err, details)
	}
	if err != nil {
		var ve *lookup.ValidationError
		if errors.As(err, &ve) && t == nil && m.Name == "" {
			writeLookupError(w, err)
			return
		}
		body := map[string]any{"error": "the fetch failed: " + err.Error(), "kind": "fetch"}
		if m.Name != "" {
			body["lookup"] = m.Public()
		}
		writeJSON(w, http.StatusBadGateway, body)
		return
	}
	s.pushLookup(r.Context(), t, m.Hash)
	status := http.StatusOK
	if existed != nil {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"lookup": m.Public()})
}

// handleFetchLookup fetches a URL lookup now.
func (s *Server) handleFetchLookup(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	p, _ := principalFrom(r.Context())
	m, t, err := s.fetcher().Fetch(r.Context(), name, p.User.Name)
	s.audit(r, "lookup.update", name, err, map[string]any{"op": "fetch"})
	if err != nil {
		if m.Name == "" {
			writeLookupError(w, err)
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "the fetch failed: " + err.Error(), "kind": "fetch", "lookup": m.Public()})
		return
	}
	s.pushLookup(r.Context(), t, m.Hash)
	writeJSON(w, http.StatusOK, map[string]any{"lookup": m.Public()})
}

// RunLookupFetches fetches the URL lookups whose schedule is due, every
// half minute until ctx ends; on a cluster only the leader does, as the
// lookups are shared.
func (s *Server) RunLookupFetches(ctx context.Context) {
	if s.cfg.Lookups == nil {
		return
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.cfg.Leader != nil && !s.cfg.Leader() {
			continue
		}
		due, err := s.cfg.Lookups.Due(time.Now())
		if err != nil {
			s.cfg.Logger.Warn("URL lookups not checked for a fetch", "err", err.Error())
			continue
		}
		for _, name := range due {
			m, tab, err := s.fetcher().Fetch(ctx, name, "schedule")
			if err != nil {
				s.cfg.Logger.Warn("URL lookup not fetched; it keeps its contents", "lookup", name, "err", err.Error())
				continue
			}
			s.pushLookup(ctx, tab, m.Hash)
			s.cfg.Logger.Info("URL lookup fetched", "lookup", name, "rows", m.Rows, "bytes", m.Bytes)
		}
	}
}

// ---- KV store rows ----------------------------------------------------------

// handleKVRow answers GET /api/lookups/{name}/rows/{key}.
func (s *Server) handleKVRow(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	row, err := s.cfg.Lookups.KVRow(name, r.PathValue("key"))
	if err != nil {
		writeLookupError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"row": row})
}

// handleKVWrite inserts (POST .../rows), replaces (PUT .../rows/{key}) or
// merges into (PATCH .../rows/{key}) one row of a KV store lookup. The
// body is the row as a JSON object. The lookup's ClickHouse table follows
// at the next search that uses it, not on every write.
func (s *Server) handleKVWrite(mode string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.lookupsOn(w) {
			return
		}
		name, ok := lookupName(w, r)
		if !ok {
			return
		}
		var raw map[string]json.RawMessage
		if !decodeUpTo(w, r, &raw, 1<<20) {
			return
		}
		values := make(map[string]string, len(raw))
		for k, v := range raw {
			values[strings.TrimSpace(k)] = lookup.ValueText(v)
		}
		p, _ := principalFrom(r.Context())
		m, key, created, err := s.cfg.Lookups.KVWrite(name, r.PathValue("key"), mode, values, p.User.Name)
		s.audit(r, "lookup.update", name, err, map[string]any{"row": key, "op": mode})
		if err != nil {
			writeLookupError(w, err)
			return
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		writeJSON(w, status, map[string]any{"key": key, "lookup": m.Public()})
	}
}

// handleKVDelete removes one row of a KV store lookup.
func (s *Server) handleKVDelete(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	p, _ := principalFrom(r.Context())
	key := r.PathValue("key")
	_, err := s.cfg.Lookups.KVDelete(name, key, p.User.Name)
	s.audit(r, "lookup.update", name, err, map[string]any{"row": key, "op": "delete"})
	if err != nil {
		writeLookupError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// defineLookup sets a lookup's definition from a request's JSON: an
// object, or null for the plain lookup.
func (s *Server) defineLookup(name string, raw json.RawMessage, by string) (lookup.Meta, error) {
	var def *lookup.Definition
	if string(raw) != "null" {
		def = &lookup.Definition{}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(def); err != nil {
			return lookup.Meta{}, &lookup.ValidationError{Msg: "the definition: " + err.Error()}
		}
	}
	return s.cfg.Lookups.Define(name, def, by)
}

func (s *Server) handleDeleteLookup(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	err := s.cfg.Lookups.Delete(name)
	s.audit(r, "lookup.delete", name, err, nil)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	if s.cfg.Client != nil {
		dctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := s.syncer().Drop(dctx, name); err != nil {
			s.cfg.Logger.Warn("lookup table not dropped from ClickHouse; the next reconcile drops it", "lookup", name, "err", err.Error())
		}
		// The other data nodes' copies, which searches over the shards
		// made, go too.
		if s.cfg.Replicas != nil {
			for _, rep := range s.cfg.Replicas.DataReplicas() {
				if rep.Local || rep.Client == nil {
					continue
				}
				y := &lookup.Syncer{Client: rep.Client, DB: s.cfg.Database}
				if err := y.Drop(dctx, name); err != nil {
					s.cfg.Logger.Warn("lookup table not dropped on a data node; its engine's next reconcile drops it", "lookup", name, "node", rep.Node, "err", err.Error())
				}
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
