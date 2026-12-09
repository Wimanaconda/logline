// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/textdiff"
	"github.com/Wimanaconda/logline/internal/vector"
)

// ---- the Inputs page ----------------------------------------------------------
// Inputs with their state, edited from the page, tried on sample lines,
// and applied: the Vector configuration rendered from the store, shown as
// a diff against the one Vector runs, validated by Vector and written in
// place. Vector runs with --watch-config, so it reloads on its own; the
// page then checks its health. Changes are for admins and audited.

// VectorSettings is how the engine renders and writes Vector's
// configuration: the same settings `logline vector apply` takes, from
// engine.env on an installed host. nil disables editing and applying.
type VectorSettings struct {
	Render   ingest.RenderOptions
	Password string // the ClickHouse password for the sink
	OutDir   string // where vector.yaml and secrets.json live
	// Find locates Vector to validate and to try samples; nil is
	// vector.Find.
	Find func() (*vector.Runner, error)
	// Unit is Vector's systemd unit, whose journal says why a reload was
	// refused; "" when there is none.
	Unit string
	// TLSCert and TLSKey are the engine's certificate and key, copied for
	// Vector's TLS listeners on apply (ingest.ApplyOptions).
	TLSCert, TLSKey string
	// Front is the engine's HEC front (internal/hec), told to reconcile
	// its listeners after an apply and asked why one is down; nil when
	// the engine runs without one.
	Front HECFront
}

// HECFront is what the server needs of internal/hec.Front.
type HECFront interface {
	Refresh()
	Error(inputID string) string
}

// metricsAddress is where Vector's exporter answers, the rendered
// configuration's address.
func (v *VectorSettings) metricsAddress() string {
	if v.Render.MetricsAddress != "" {
		return v.Render.MetricsAddress
	}
	return ingest.DefaultMetricsAddress
}

// applyRecord is the latest configuration write and what Vector made of
// it, kept so the Inputs page can show a refused reload at once.
type applyRecord struct {
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"` // reloaded, refused, unknown
	Error   string    `json:"error,omitempty"`
	Health  string    `json:"health,omitempty"`
}

// noteReloads reads Vector's reload counters and records a reload the
// page did not make (logline vector apply, a hand edit) by their
// movement since the last look: refused ones get the journal's reason,
// and a later successful reload clears the record. The apply handler
// records its own outcome and leaves the counters as it found them
// after the wait.
func (s *Server) noteReloads(ctx context.Context) {
	cur := vector.ReadReloads(ctx, s.cfg.Vector.metricsAddress())
	if !cur.Known {
		return
	}
	now := time.Now()
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	prev, prevAt := s.reloads, s.reloadsAt
	s.reloads, s.reloadsAt = cur, now
	if !prev.Known {
		return
	}
	if cur.Refused > prev.Refused {
		s.lastApply = &applyRecord{At: now, Outcome: "refused", Error: strings.Join(vector.JournalErrors(ctx, s.cfg.Vector.Unit, prevAt), "; ")}
	} else if s.lastApply != nil && (s.lastApply.Outcome == "refused" || s.lastApply.Outcome == "down") && (cur.Reloaded > prev.Reloaded || cur.Uptime > 10) {
		// Reloaded since, or (after a stop) up for longer than a restart
		// into the same failure lasts: it runs the file as written.
		s.lastApply = &applyRecord{At: now, Outcome: "reloaded"}
	}
}

func (s *Server) setLastApply(rec applyRecord, after vector.Reloads) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.lastApply = &rec
	if after.Known {
		s.reloads, s.reloadsAt = after, time.Now()
	}
}

func (v *VectorSettings) runner() (*vector.Runner, error) {
	if v.Find != nil {
		return v.Find()
	}
	return vector.Find()
}

// inputState is what the page shows about one input.
type inputState struct {
	ingest.Input
	Listen   string `json:"listen"`
	Group    string `json:"group"`
	Events1h int64  `json:"events_1h"`
	// Events24h and Hourly are the last day: the whole of it, and each
	// hour of it, oldest first (Hourly[23] is the last 60 minutes), for
	// the page's bars. Hourly is absent when the state was not asked for.
	Events24h int64      `json:"events_24h"`
	Hourly    []int64    `json:"hourly,omitempty"`
	Newest    *time.Time `json:"newest,omitempty"`
	CountedBy string     `json:"counted_by"`
	Errors1h  int64      `json:"errors_1h"`
	LastError string     `json:"last_error,omitempty"`
	// ListenError says why the engine's HEC front is not listening for
	// this input (a port in use, no certificate), "" otherwise.
	ListenError string `json:"listen_error,omitempty"`
}

// inputGroup is the section of the page an input belongs to: its type,
// or "engine" for the platform's own inputs (the self-* ones the
// installer creates).
func inputGroup(in ingest.Input) string {
	if strings.HasPrefix(in.ID, "self-") {
		return "engine"
	}
	return string(in.Type)
}

// attribution says which events an input's counts are of. Every event
// carries the input that took it in as fields.input_id (D34-2), so an input
// is counted by that. Events stored before the field existed have none,
// and are matched as they were: by the source the input's tagging gives
// the events that arrive without one (sourceAttribution). A connector's
// events reach the events table through a loopback HEC input, so they
// are counted by their own fields.connector.
func attribution(in ingest.Input) (cond, text string) {
	if in.Type == ingest.InputConnector {
		return "toString(`fields`.`connector`) = " + sqlLit(in.ID), "connector=" + in.ID
	}
	before, _ := sourceAttribution(in)
	return "if(isNull(`fields`.`input_id`), " + before + ", toString(`fields`.`input_id`) = " + sqlLit(in.ID) + ")", "input_id=" + in.ID
}

// sourceAttribution is how an input's events were matched before they
// carried fields.input_id: by the source its tagging gives the events that
// arrive without one. Senders that set their own source (HEC clients
// often do) are not matched.
func sourceAttribution(in ingest.Input) (cond, text string) {
	source := in.Source
	if source == "" {
		source = in.DefaultSource()
	}
	switch {
	case in.Type == ingest.InputFile && in.Source == "":
		like := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`, "*", "%", "?", "_").Replace(in.Path)
		return "`source` LIKE " + sqlLit(like), "source=" + in.Path
	case in.Type == ingest.InputJournald && in.Source == "" && len(in.Units) > 0:
		lits := make([]string, len(in.Units))
		for i, u := range in.Units {
			lits[i] = sqlLit(u)
		}
		return "`source` IN (" + strings.Join(lits, ", ") + ")", "source=" + strings.Join(in.Units, " or ")
	case in.Type == ingest.InputJournald && in.Source == "":
		// The whole journal: each event is named after its unit.
		idx := in.Index
		if idx == "" {
			idx = "main"
		}
		cond := "`index` = " + sqlLit(idx)
		text := "index=" + idx
		if in.Sourcetype != "" {
			cond += " AND `sourcetype` = " + sqlLit(in.Sourcetype)
			text += " sourcetype=" + in.Sourcetype
		}
		return cond, text
	}
	return "`source` = " + sqlLit(source), "source=" + source
}

func (s *Server) handleInputs(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]inputState, len(inputs))
	for i, in := range inputs {
		in = in.Public() // no token secrets leave the server
		out[i] = inputState{Input: in, Listen: in.Listener(), Group: inputGroup(in)}
		_, out[i].CountedBy = attribution(in)
		if in.Type == ingest.InputHEC && s.cfg.Vector != nil && s.cfg.Vector.Front != nil {
			out[i].ListenError = s.cfg.Vector.Front.Error(in.ID)
		}
	}
	body := map[string]any{"inputs": out, "types": ingest.InputTypes, "editable": s.cfg.Vector != nil}
	if r.URL.Query().Get("state") == "1" && len(inputs) > 0 {
		v, err := s.memo.get("inputs-state", 30*time.Second, r.URL.Query().Get("refresh") == "1", func() (any, error) {
			ctx, cancel := context.WithTimeout(r.Context(), dataSourcesTimeout)
			defer cancel()
			return s.inputsState(ctx, inputs)
		})
		if err != nil {
			body["state_error"] = "ClickHouse: " + err.Error()
		} else {
			st := v.(map[string]inputState)
			for i := range out {
				x := st[out[i].ID]
				out[i].Events1h, out[i].Newest, out[i].Errors1h, out[i].LastError = x.Events1h, x.Newest, x.Errors1h, x.LastError
				out[i].Events24h, out[i].Hourly = x.Events24h, x.Hourly
			}
		}
	}
	if s.cfg.Vector != nil {
		body["vector"] = s.vectorStatus(r.Context())
	}
	writeJSON(w, http.StatusOK, body)
}

// inputsState counts each input's events in each hour of the last day
// (the newest hour is the last 60 minutes, so its count is the last
// hour's) and finds its newest, in one read of the day; and the errors
// and warnings Vector logged for its components in the last hour
// (index=_internal sourcetype=vector).
func (s *Server) inputsState(ctx context.Context, inputs []ingest.Input) (map[string]inputState, error) {
	table := s.eventsRead()
	// The hours are counted back from now, not by the clock, so the
	// buckets are the same in every time zone; an event stamped ahead of
	// now counts in the newest hour, as it did in the last hour's count.
	cols := []string{"greatest(0, least(" + fmt.Sprint(hourlyBuckets-1) + ", intDiv(toInt64(toUnixTimestamp(now())) - toInt64(toUnixTimestamp(`_time`)), 3600))) AS `__h`"}
	for _, in := range inputs {
		cond, _ := attribution(in)
		cols = append(cols, fmt.Sprintf("countIf(%s)", cond), fmt.Sprintf("maxIf(`_time`, %s)", cond))
	}
	res, err := s.cfg.SearchClient.Query(ctx, "SELECT "+strings.Join(cols, ", ")+" FROM "+table+" WHERE `_time` >= now() - INTERVAL 1 DAY GROUP BY `__h`")
	if err != nil {
		return nil, err
	}
	out := map[string]inputState{}
	for _, in := range inputs {
		out[in.ID] = inputState{Hourly: make([]int64, hourlyBuckets)}
	}
	for _, row := range res.Rows {
		h := int(asInt(row, 0))
		if h < 0 || h >= hourlyBuckets {
			continue
		}
		for i, in := range inputs {
			x := out[in.ID]
			n := asInt(row, 1+2*i)
			x.Hourly[hourlyBuckets-1-h] += n
			x.Events24h += n
			if h == 0 {
				x.Events1h += n
			}
			if t := asTime(row, 2+2*i); t != nil && t.Year() > 1970 && (x.Newest == nil || t.After(*x.Newest)) {
				x.Newest = t
			}
			out[in.ID] = x
		}
	}
	// Vector names a component in span.component_id on its own log lines.
	errs, err := s.cfg.SearchClient.Query(ctx, "SELECT toString(`fields`.`span.component_id`) AS c, count(), argMax(toString(`fields`.`message`), `_time`) FROM "+table+
		" WHERE `_time` >= now() - INTERVAL 1 HOUR AND `index` = '_internal' AND `sourcetype` = 'vector' AND lowerUTF8(toString(`fields`.`level`)) IN ('error', 'warn') GROUP BY c")
	if err != nil {
		return nil, err
	}
	byComponent := map[string][]any{}
	for _, row := range errs.Rows {
		byComponent[asString(row, 0)] = row
	}
	for _, in := range inputs {
		x := out[in.ID]
		src, tag := in.Components()
		for _, c := range []string{src, tag} {
			if row, ok := byComponent[c]; ok {
				x.Errors1h += asInt(row, 1)
				if m := asString(row, 2); m != "" {
					x.LastError = m
				}
			}
		}
		out[in.ID] = x
	}
	return out, nil
}

// hourlyBuckets is how many hours an input's bars cover: the last day.
const hourlyBuckets = 24

// ---- changing inputs ------------------------------------------------------------

func (s *Server) inputsWritable(w http.ResponseWriter) bool {
	if s.cfg.Store == nil || s.cfg.Vector == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "inputs are not editable here: no data directory or Vector settings", "kind": "not_found"})
		return false
	}
	return true
}

// reservedOfInput are the platform indexes (ingest.ReservedIndex) an
// input and its tokens name: the input's index, each token's default
// and list, "_*" included.
func reservedOfInput(in *ingest.Input) map[string]bool {
	out := map[string]bool{}
	if in == nil {
		return out
	}
	if ingest.ReservedIndex(in.Index) {
		out[in.Index] = true
	}
	for _, t := range in.Tokens {
		for k := range reservedOfToken(t) {
			out[k] = true
		}
	}
	return out
}

func reservedOfToken(t ingest.HECToken) map[string]bool {
	out := map[string]bool{}
	for _, ix := range append([]string{t.Index}, t.Indexes...) {
		if ingest.ReservedIndex(ix) || ix == ingest.AllReserved {
			out[ix] = true
		}
	}
	return out
}

// mayNameReserved refuses, without settings.write, a change that
// points an input or a token at a platform index it did not name before
// (#416): inputs.write alone does not reach _audit or _internal. What
// was there before stays (the built-in inputs, an older setup).
func (s *Server) mayNameReserved(w http.ResponseWriter, r *http.Request, before, after map[string]bool) bool {
	p, _ := principalFrom(r.Context())
	if p.can(auth.CapSettingsWrite) {
		return true
	}
	var added []string
	for ix := range after {
		if !before[ix] {
			added = append(added, ix)
		}
	}
	if len(added) == 0 {
		return true
	}
	sort.Strings(added)
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error": fmt.Sprintf("%s: the platform's own indexes take settings.write as well as inputs.write", strings.Join(added, ", ")),
		"kind":  "forbidden",
	})
	return false
}

func (s *Server) handleCreateInput(w http.ResponseWriter, r *http.Request) {
	if !s.inputsWritable(w) {
		return
	}
	var in ingest.Input
	if !decode(w, r, &in) {
		return
	}
	in.Token, in.Tokens = "", nil // tokens are the server's to make
	if !s.mayNameReserved(w, r, nil, reservedOfInput(&in)) {
		return
	}
	if in.Type == ingest.InputConnector {
		if err := s.prepareConnector(&in, nil); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
	}
	token := ""
	if in.Type == ingest.InputHEC {
		// The input's first token, "default", in secrets.json from the
		// next apply and never in a later answer.
		t, err := in.AddToken(ingest.HECToken{Name: ingest.DefaultTokenName})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
		token = t.Secret
	}
	in.SetDefaults() // as `logline inputs add` does
	err := s.cfg.Store.AddInput(in)
	s.audit(r, "input.create", in.ID, err, map[string]any{"type": in.Type, "listen": in.Listener(), "index": in.Index, "sourcetype": in.Sourcetype})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	in = in.Public()
	out := map[string]any{"input": in, "pending": true}
	if token != "" {
		// Shown once, as an API token is: senders need it, and it is
		// never in the list, the audit log or a later answer.
		out["token"] = token
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateInput(w http.ResponseWriter, r *http.Request) {
	if !s.inputsWritable(w) {
		return
	}
	id := r.PathValue("id")
	cur, err := s.cfg.Store.Input(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error(), "kind": "not_found"})
		return
	}
	var in ingest.Input
	if !decode(w, r, &in) {
		return
	}
	in.ID = id
	in.Token, in.Tokens = "", cur.Tokens // the tokens are the server's: an edit keeps them (their own endpoints change them)
	if !s.mayNameReserved(w, r, reservedOfInput(cur), reservedOfInput(&in)) {
		return
	}
	minted := ""
	if in.Type == ingest.InputHEC && len(in.Tokens) == 0 {
		// A type change to HEC makes the "default" token, answered this
		// once as a new input's is; the previous type had none to keep.
		t, err := in.AddToken(ingest.HECToken{Name: ingest.DefaultTokenName})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
		minted = t.Secret
	}
	if in.Type != ingest.InputHEC {
		in.Tokens = nil
	}
	if in.Type == ingest.InputConnector {
		if err := s.prepareConnector(&in, cur); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
	}
	in.SetDefaults()
	err = s.cfg.Store.UpdateInput(in)
	before := cur.Public()
	after := in.Public()
	s.audit(r, "input.update", id, err, map[string]any{"before": before, "after": after})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	out := map[string]any{"input": after, "pending": true}
	if minted != "" {
		out["token"] = minted
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteInput(w http.ResponseWriter, r *http.Request) {
	if !s.inputsWritable(w) {
		return
	}
	id := r.PathValue("id")
	err := s.cfg.Store.RemoveInput(id)
	s.audit(r, "input.delete", id, err, nil)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error(), "kind": "not_found"})
		return
	}
	// A connector input's checkpoint goes with it: an input made again
	// under the same id starts afresh.
	if s.cfg.Apps != nil {
		if err := s.cfg.Apps.St.Remove(checkpointDoc(id)); err != nil && !errors.Is(err, state.ErrNotFound) {
			s.cfg.Logger.Warn("a connector input's checkpoint was not removed", "input", id, "err", err.Error())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending": true})
}

// handleTryInput runs sample lines through an input as it is in the
// form (saved or not) and a sourcetype, through Vector: POST
// /api/inputs/try {"input": {...}, "sourcetype": "", "lines": [...]}.
func (s *Server) handleTryInput(w http.ResponseWriter, r *http.Request) {
	if !s.inputsWritable(w) {
		return
	}
	var req struct {
		Input      ingest.Input `json:"input"`
		Sourcetype string       `json:"sourcetype"`
		Lines      []string     `json:"lines"`
		Host       string       `json:"host"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Input.ID == "" {
		req.Input.ID = "new"
	}
	if req.Input.Type == ingest.InputHEC {
		req.Input.Token = "trial" // validation wants one; it is never used here
	}
	if err := req.Input.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	var lines []string
	for _, l := range req.Lines {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, strings.TrimRight(l, "\r"))
		}
	}
	if len(lines) == 0 || len(lines) > tryMaxLines {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("send 1 to %d lines", tryMaxLines), "kind": "invalid"})
		return
	}
	for _, l := range lines {
		if len(l) > tryMaxLine {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a line is longer than 16 KiB", "kind": "invalid"})
			return
		}
	}
	name := req.Sourcetype
	if name == "" {
		name = req.Input.Sourcetype
	}
	var st *ingest.Sourcetype
	if name != "" {
		var err error
		if st, err = s.cfg.Store.Sourcetype(name); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
	}
	runner, err := s.cfg.Vector.runner()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Vector is not available to try samples: " + err.Error(), "kind": "unavailable"})
		return
	}
	select {
	case trySlot <- struct{}{}:
		defer func() { <-trySlot }()
	default:
		w.Header().Set("Retry-After", "2")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "another trial is running; try again in a moment", "kind": "busy"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tryTimeout)
	defer cancel()
	events, err := ingest.Trial(ctx, runner, &req.Input, st, lines, req.Host)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "kind": "vector"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// ---- the Vector configuration ---------------------------------------------------

// vectorPlan renders the configuration from the store and compares it
// with what is written: the YAML line by line, and whether the secrets
// changed (never their values).
func (s *Server) vectorPlan() (*ingest.Rendered, []textdiff.Line, bool, error) {
	v := s.cfg.Vector
	rendered, err := s.cfg.Store.RenderStored(v.Password, s.vectorRender())
	if err != nil {
		return nil, nil, false, err
	}
	current, err := os.ReadFile(filepath.Join(v.OutDir, "vector.yaml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, err
	}
	secrets, err := os.ReadFile(filepath.Join(v.OutDir, ingest.SecretsFileName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, err
	}
	return rendered, textdiff.Lines(string(current), rendered.YAML), string(secrets) != rendered.SecretsFile(), nil
}

// vectorStatus says whether what is stored differs from what Vector runs,
// and whether Vector answers its health check.
func (s *Server) vectorStatus(ctx context.Context) map[string]any {
	out := map[string]any{}
	if _, diff, secrets, err := s.vectorPlan(); err != nil {
		out["error"] = err.Error()
	} else {
		out["pending"] = textdiff.Changed(diff) || secrets
	}
	out["health"] = s.vectorHealth(ctx)
	s.noteReloads(ctx)
	s.applyMu.Lock()
	if s.lastApply != nil {
		out["last_apply"] = *s.lastApply
	}
	s.applyMu.Unlock()
	return out
}

// vectorHealth asks Vector's API (127.0.0.1:8686 on an installed host)
// for its health: "ok", "down", or "unknown" when no API is configured.
func (s *Server) vectorHealth(ctx context.Context) string {
	addr := s.cfg.Vector.Render.APIAddress
	if addr == "" {
		return "unknown"
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/health", nil) // cannot fail: a GET of a fixed URL
	resp, err := (&http.Client{Transport: egress.Direct()}).Do(req)
	if err != nil {
		return "down"
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "down"
	}
	return "ok"
}

func (s *Server) handleVectorDiff(w http.ResponseWriter, r *http.Request) {
	if !s.inputsWritable(w) {
		return
	}
	_, diff, secrets, err := s.vectorPlan()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": textdiff.Changed(diff) || secrets, "secrets_changed": secrets,
		"diff": textdiff.Compact(diff, 3)})
}

// handleVectorApply renders, validates with Vector and writes the
// configuration; Vector reloads it on its own. The answer says what
// changed and whether Vector is healthy a few seconds later.
func (s *Server) handleVectorApply(w http.ResponseWriter, r *http.Request) {
	if !s.inputsWritable(w) {
		return
	}
	v := s.cfg.Vector
	_, diff, secrets, err := s.vectorPlan()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	runner, err := v.runner()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Vector is not available to validate the configuration: " + err.Error(), "kind": "unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	changed := 0
	for _, l := range diff {
		if l.Op != " " {
			changed++
		}
	}
	// On a cluster node the apply is recorded for the other nodes'
	// engines, which bring their own Vector in step (vector_follow.go).
	res, health, err := s.applyVector(ctx, runner, s.cfg.Node)
	s.audit(r, "vector.apply", "", err, map[string]any{"changed_lines": changed, "secrets_changed": secrets})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "kind": "vector"})
		return
	}
	switch res.Outcome {
	case "refused":
		s.cfg.Logger.Error("Vector refused the configuration written for it and kept the old one", "request_id", RequestID(r.Context()), "err", res.Error)
	case "down":
		s.cfg.Logger.Error("Vector stopped after taking the configuration written for it", "request_id", RequestID(r.Context()), "err", res.Error)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed_lines": changed, "secrets_changed": secrets, "health": health,
		"reload": res.Outcome, "reload_error": res.Error})
}
