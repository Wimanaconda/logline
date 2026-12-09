// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- the Unusual activity page (docs/BASELINES.md) ------------------------------
// Everyone who can search sees the alerts, their baselines and their
// entities, and previews a rule against their own data. Making one
// needs what an alert does: alerts.write with searches.schedule, or
// searches.admin; changing one, its entities or removing it is its
// owner's or an admin's, since its searches run as the owner (D336-8).

func (s *Server) registerBaselineRoutes() {
	read := needs(auth.CapSearch)
	write := needs(auth.CapAlertsWrite, auth.CapSearchesAdmin)
	s.mux.HandleFunc("GET /api/baselines", s.require(read, s.handleBaselines))
	s.mux.HandleFunc("POST /api/baselines", s.require(write, s.handleCreateBaseline))
	s.mux.HandleFunc("POST /api/baselines/preview", s.require(read, s.handleBaselinePreview))
	s.mux.HandleFunc("POST /api/baselines/suggest", s.require(read, s.handleBaselineSuggest))
	s.mux.HandleFunc("GET /api/baselines/{id}/progress", s.require(read, s.handleBaselineProgress))
	s.mux.HandleFunc("GET /api/baselines/{id}", s.require(read, s.handleBaseline))
	s.mux.HandleFunc("PUT /api/baselines/{id}", s.require(write, s.handleUpdateBaseline))
	s.mux.HandleFunc("DELETE /api/baselines/{id}", s.require(write, s.handleDeleteBaseline))
	s.mux.HandleFunc("POST /api/baselines/{id}/build", s.require(write, s.handleBuildBaseline))
	s.mux.HandleFunc("GET /api/baselines/{id}/entities", s.require(read, s.handleBaselineEntities))
	s.mux.HandleFunc("POST /api/baselines/{id}/entities", s.require(write, s.handleBaselineEntityAction))
}

func canWriteBaselines(p principal) bool {
	return p.can(auth.CapSearchesAdmin) || (p.can(auth.CapAlertsWrite) && p.can(auth.CapSearchesSchedule))
}

func canEditBaseline(p principal, r baseline.Rule) bool {
	return p.can(auth.CapSearchesAdmin) || (canWriteBaselines(p) && r.Owner == p.User.Name)
}

// baselinesOn answers 404 without the store, and 403 to a writer
// without the capabilities.
func (s *Server) baselinesOn(w http.ResponseWriter, r *http.Request, write bool) (principal, bool) {
	p, _ := principalFrom(r.Context())
	if s.cfg.Baselines == nil || s.cfg.Saved == nil || s.scheduler == nil {
		writeError(w, http.StatusNotFound, "Unusual activity alerts need a data directory and ClickHouse")
		return p, false
	}
	if write && !canWriteBaselines(p) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Unusual activity alerts need alerts.write and searches.schedule, or searches.admin", "kind": "forbidden",
			"capability": []string{string(auth.CapAlertsWrite), string(auth.CapSearchesSchedule)}})
		return p, false
	}
	return p, true
}

func baselineError(w http.ResponseWriter, err error) {
	var ve *baseline.ValidationError
	var pe *spl.ParseError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": ve.Msg, "kind": "invalid"})
	case errors.As(err, &pe):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, baseline.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, baseline.ErrConflict), errors.Is(err, baseline.ErrBusy), errors.Is(err, baseline.ErrExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// baselineNodes are the data nodes, through the engine's account.
func (s *Server) baselineNodes() []baseline.Node {
	var out []baseline.Node
	for _, n := range s.geoipNodes() {
		out = append(out, baseline.Node{Name: n.Name, Client: n.Client})
	}
	return out
}

// baselineClient is the ClickHouse the page reads a rule's builds on:
// the replica searches are bound to, the local one while it is fit.
func (s *Server) baselineClient() *ch.Client {
	if s.cfg.Replicas != nil {
		if r := s.cfg.Replicas.Pick(); r.Client != nil {
			return r.Client
		}
	}
	return s.cfg.Client
}

// baselineResolver is what a search's `baseline model=` reads: the rule's
// build, checked on the node the search runs on, which compares after
// the shards' rows are gathered.
//
// A search reads a rule only when the searcher may read the rule's
// data (baselineReadableBy); indexes is the searcher's list as the
// search runs with it.
func (s *Server) baselineResolver(ctx context.Context, client *ch.Client, node, user string, indexes func() []string) func(string) (*chsql.BaselineDef, error) {
	return func(id string) (*chsql.BaselineDef, error) {
		if s.cfg.Baselines == nil {
			return nil, chsql.ErrNoBaselines
		}
		if rule, err := s.cfg.Baselines.Get(id); err == nil && !s.baselineReadableBy(user, indexes(), rule) {
			return nil, fmt.Errorf("baseline model=%s: no Unusual activity alert has that id", id)
		}
		if node == "" {
			node = "local"
		}
		return s.cfg.Baselines.Resolve(ctx, id, node, client)
	}
}

// baselinePlan plans a rule's search as its owner: the owner's index
// access and search-time fields as they are now, on the replica searches
// are bound to, across the shards on a cluster of shards.
func (s *Server) baselinePlan(ctx context.Context, owner, query string, earliest, latest time.Time) (baseline.Planned, error) {
	client, searches, node := s.cfg.Client, s.cfg.SearchClient, ""
	if s.cfg.Replicas != nil {
		if r := s.cfg.Replicas.Pick(); r.Client != nil && r.Search != nil {
			client, searches, node = r.Client, r.Search, r.Node
		}
	}
	if searches == nil {
		searches = client
	}
	a := actor{user: owner, via: "baseline"}
	opts := search.Options{Database: s.cfg.Database, Earliest: strconv.FormatInt(earliest.Unix(), 10), Latest: strconv.FormatInt(latest.Unix(), 10), Now: latest,
		SearchTime: s.searchTime(a), Lookups: lookupResolver{s: s, ctx: ctx}, GeoIP: s.geoipResolver(ctx, client, searches, node, false), Intel: s.intelResolver(ctx, client, searches, node, false),
		Settings: map[string]string{"log_comment": owner}}
	opts.Baselines = s.baselineResolver(ctx, client, node, owner, func() []string { return opts.Indexes })
	if s.cfg.Replicas != nil && s.cfg.Replicas.ReadsShards() {
		opts.Cluster = install.ClusterName
		opts.Lookups = lookupResolver{s: s, ctx: ctx, shards: true}
		opts.GeoIP = s.geoipResolver(ctx, client, searches, node, true)
		opts.Intel = s.intelResolver(ctx, client, searches, node, true)
	}
	access, err := s.cfg.Auth.Access(owner)
	if err != nil {
		return baseline.Planned{}, fmt.Errorf("the alert's owner %s: %w", owner, err)
	}
	if owner == saved.SystemOwner {
		access.Indexes = auth.EveryIndex()
	}
	opts.Indexes = access.Indexes
	p, err := search.Plan(ctx, searches, query, opts)
	if err != nil {
		return baseline.Planned{}, err
	}
	if p.SQL == "" || len(p.Residual) > 0 {
		return baseline.Planned{}, errors.New("the search must run in ClickHouse to the end: leave out commands that run in the engine (join, append, transaction and the like)")
	}
	return baseline.Planned{SQL: p.SQL, Settings: search.QuerySettings(opts), Client: client}, nil
}

// ---- views ------------------------------------------------------------------------

type baselineSettingsView struct {
	Threshold   float64 `json:"threshold"`
	Factor      float64 `json:"factor,omitempty"`
	Direction   string  `json:"direction"`
	MinVolume   float64 `json:"min_volume"`
	WarmupS     int64   `json:"warmup_s"`
	MaxEntities int     `json:"max_entities"`
	Entities    int     `json:"entities"`
}

func settingsView(set spl.BaselineSettings) baselineSettingsView {
	return baselineSettingsView{Threshold: set.Threshold, Factor: set.Factor, Direction: set.Direction, MinVolume: set.MinVolume, WarmupS: int64(set.Warmup / time.Second),
		MaxEntities: set.MaxEntities, Entities: set.Entities}
}

type baselineSearchView struct {
	ID        string      `json:"id"`
	Exists    bool        `json:"exists"`
	Enabled   bool        `json:"enabled"`
	Running   bool        `json:"running"`
	Cron      string      `json:"cron"`
	CronText  string      `json:"cron_text,omitempty"`
	Earliest  string      `json:"earliest"`
	Latest    string      `json:"latest"`
	NextRun   *time.Time  `json:"next_run,omitempty"`
	LastRun   *time.Time  `json:"last_run,omitempty"`
	LastCount int         `json:"last_count"`
	LastError string      `json:"last_error,omitempty"`
	LastFired *time.Time  `json:"last_fired,omitempty"`
	Fired     int         `json:"fired"`
	Hits      int         `json:"hits"`
	RunsKept  int         `json:"runs_kept"`
	Actions   int         `json:"actions"`
	Runs      []saved.Run `json:"runs,omitempty"`
}

type baselineView struct {
	baseline.Rule
	Describe     string               `json:"describe"`
	AlertQuery   string               `json:"alert_query"`
	SummaryQuery string               `json:"summary_query"`
	Resolved     baselineSettingsView `json:"resolved"`
	Search       baselineSearchView   `json:"search"`
	Progress     *baseline.Progress   `json:"progress,omitempty"`
	NextBuild    *time.Time           `json:"next_build,omitempty"`
	Capped       string               `json:"capped,omitempty"`
	CanEdit      bool                 `json:"can_edit"`
	Fields       []string             `json:"fields"`
}

func (s *Server) baselineView(p principal, r baseline.Rule, searches map[string]saved.Search, states map[string]saved.State, full bool) baselineView {
	v := baselineView{Rule: r, Describe: r.Describe(), AlertQuery: r.AlertQuery(), SummaryQuery: r.SummaryQuery(), Resolved: settingsView(r.Settings()),
		CanEdit: canEditBaseline(p, r), Fields: r.GroupFields()}
	if !full {
		v.Status.Builds = nil
	}
	cron, earliest, latest := r.Schedule()
	v.Search = baselineSearchView{ID: baseline.SearchID(r.ID), Cron: cron, Earliest: earliest, Latest: latest}
	if c, err := saved.ParseCron(cron); err == nil {
		v.Search.CronText = c.Describe()
	}
	if pr := s.cfg.Baselines.Progress(r.ID); pr != nil && (pr.State == "running" || time.Since(pr.Finished) < 10*time.Minute) {
		v.Progress = pr
	}
	if r.Enabled {
		next := r.Status.BuiltAt.Add(r.BuildEvery())
		if r.Status.Build == 0 || r.Status.Shape != r.ShapeHash() {
			next = time.Now().UTC()
		}
		v.NextBuild = timePtr(next)
	}
	if r.Status.Capped() {
		v.Capped = fmt.Sprintf("Tracking the %d busiest of %d %s values: raise the cap under Tuning, or narrow the search.", r.Status.Entities, r.Status.Seen, strings.Join(r.By, " and "))
	}
	sv, ok := searches[v.Search.ID]
	if !ok {
		return v
	}
	v.Search.Exists, v.Search.Enabled, v.Search.Running = true, sv.Scheduled(), s.scheduler.Running(sv.ID)
	if sv.Alert != nil {
		v.Search.Actions = len(sv.Alert.Actions)
	}
	if sv.Scheduled() {
		if c, err := saved.ParseCron(sv.Schedule.Cron); err == nil {
			v.Search.NextRun = timePtr(c.Next(time.Now().In(sv.Schedule.Location())))
		}
	}
	if st, ok := states[sv.ID]; ok {
		v.Search.LastRun, v.Search.LastCount, v.Search.LastError, v.Search.LastFired = timePtr(st.LastRun), st.LastCount, st.LastError, timePtr(st.LastFired)
		v.Search.RunsKept = len(st.Runs)
		for _, run := range st.Runs {
			if run.Fired {
				v.Search.Fired++
			}
			v.Search.Hits += run.Count
		}
		if full {
			v.Search.Runs = st.Runs
		}
	}
	return v
}

func (s *Server) baselineSearches() (map[string]saved.Search, error) {
	all, err := s.cfg.Saved.List()
	if err != nil {
		return nil, err
	}
	out := map[string]saved.Search{}
	for _, sv := range all {
		if sv.Baseline != "" {
			out[sv.ID] = sv
		}
	}
	return out, nil
}

// Template is a rule to start from, offered on the page and the
// Detections page.
type baselineTemplate struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Icon        string        `json:"icon"`
	Rule        baseline.Rule `json:"rule"`
	Needs       string        `json:"needs,omitempty"`
}

var baselineTemplates = []baselineTemplate{
	{ID: "signin-failures", Title: "Sign-in failures per user", Icon: "lock", Description: "A user who fails to sign in far more than they usually do at that hour: a guessed password, a sprayed account.",
		Rule: baseline.Rule{Title: "Sign-in failures per user", Query: "action=failure user=*", Mode: spl.BaselineBand, Metric: "count", By: []string{"user"}, Direction: "up", Severity: "high", ThrottleS: 3600}},
	{ID: "quiet-hosts", Title: "Hosts gone quiet", Icon: "pulse", Description: "A host that sends far fewer events than usual for the hour: an agent stopped, a service down, logging turned off.",
		Rule: baseline.Rule{Title: "Hosts gone quiet", Query: "index=*", Mode: spl.BaselineBand, Metric: "count", By: []string{"host"}, Direction: "down", Severity: "medium", ThrottleS: 6 * 3600}},
	{ID: "bytes-out", Title: "Data sent per source", Icon: "upload", Description: "A source that sends far more bytes than it does at that hour of the week: a large export, an exfiltration.",
		Rule: baseline.Rule{Title: "Data sent per source", Query: "bytes_out=*", Mode: spl.BaselineBand, Metric: "sum", MetricField: "bytes_out", By: []string{"src"}, Direction: "up", Severity: "high", ThrottleS: 3600}},
	{ID: "fan-out", Title: "Destinations per source", Icon: "network", Description: "A source that talks to many more distinct destinations than usual: a scan, a worm, a misbehaving job.",
		Rule: baseline.Rule{Title: "Destinations per source", Query: "dest=* src=*", Mode: spl.BaselineBand, Metric: "dc", MetricField: "dest", By: []string{"src"}, Direction: "up", Severity: "medium", ThrottleS: 3600}},
	{ID: "errors-per-service", Title: "Errors per service", Icon: "alert", Description: "A service that logs more errors than its own usual for the hour.",
		Rule: baseline.Rule{Title: "Errors per service", Query: "level=error service=*", Mode: spl.BaselineBand, Metric: "count", By: []string{"service"}, Span: "15m", Direction: "up", Severity: "medium", ThrottleS: 3600}},
	{ID: "new-country", Title: "New country for a user", Icon: "globe", Description: "A user signing in from a country they have not signed in from in the last 30 days, through the GeoIP database.",
		Needs: "a GeoIP database (Settings, Lookups, GeoIP)",
		Rule:  baseline.Rule{Title: "New country for a user", Query: "action=success user=* src=* | iplocation src", Mode: spl.BaselineNew, Field: "Country", By: []string{"user"}, LookbackDays: 30, Severity: "high", ThrottleS: 86400}},
	{ID: "new-source", Title: "New source address for a user", Icon: "user", Description: "A user signing in from an address they have not used in the last 30 days.",
		Rule: baseline.Rule{Title: "New source address for a user", Query: "action=success user=* src=*", Mode: spl.BaselineNew, Field: "src", By: []string{"user"}, LookbackDays: 30, Severity: "low", ThrottleS: 86400}},
	{ID: "new-process", Title: "New process on a host", Icon: "terminal", Description: "A process a host has not run in the last 30 days.",
		Rule: baseline.Rule{Title: "New process on a host", Query: "process=*", Mode: spl.BaselineNew, Field: "process", By: []string{"host"}, LookbackDays: 30, Severity: "medium", ThrottleS: 86400}},
	{ID: "rare-process", Title: "Rare process across hosts", Icon: "star", Description: "A process that runs on fewer than three hosts in the last 30 days.",
		Rule: baseline.Rule{Title: "Rare process across hosts", Query: "process=*", Mode: spl.BaselineRare, Field: "process", By: []string{"host"}, LookbackDays: 30, Severity: "medium", ThrottleS: 86400}},
}

func presetsView() []map[string]any {
	out := []map[string]any{}
	for _, p := range spl.BaselinePresets {
		w, _ := spl.ParseSpanDuration(p.Warmup) // cannot fail: the presets' spans parse
		out = append(out, map[string]any{"name": p.Name, "threshold": p.Threshold, "min_volume": p.MinVolume, "warmup": p.Warmup, "warmup_s": int64(w / time.Second),
			"max_entities": p.MaxEntities, "entities": p.Entities})
	}
	return out
}

func (s *Server) handleBaselines(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, false)
	if !ok {
		return
	}
	all, err := s.cfg.Baselines.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	searches, err := s.baselineSearches()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	states := s.scheduler.States()
	out := make([]baselineView, 0, len(all))
	for _, rule := range all {
		if s.baselineReadableBy(p.User.Name, p.Access.Indexes, rule) {
			out = append(out, s.baselineView(p, rule, searches, states, false))
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var usage baseline.Usage
	if c := s.baselineClient(); c != nil {
		usage = s.cfg.Baselines.StorageUsed(ctx, c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out, "can_edit": canWriteBaselines(p), "presets": presetsView(), "templates": baselineTemplates,
		"severities": saved.Severities, "metrics": []string{"count", "dc", "sum", "avg"}, "spans": []string{"5m", "10m", "15m", "30m", "1h", "2h", "4h", "6h", "12h", "1d"},
		"seasons": []string{spl.SeasonAuto, spl.SeasonWeek, spl.SeasonDay, spl.SeasonNone}, "max_rules": baseline.MaxRules, "usage": usage, "me": p.User.Name})
}

func (s *Server) handleBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, false)
	if !ok {
		return
	}
	rule, err := s.readableBaseline(p, r.PathValue("id"))
	if err != nil {
		baselineError(w, err)
		return
	}
	searches, err := s.baselineSearches()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": s.baselineView(p, rule, searches, s.scheduler.States(), true), "presets": presetsView()})
}

type baselineBody struct {
	Rule baseline.Rule `json:"rule"`
	// Build starts the first build at once (the default for a new rule).
	Build *bool `json:"build,omitempty"`
}

func (s *Server) handleCreateBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, true)
	if !ok {
		return
	}
	var body baselineBody
	if !decode(w, r, &body) {
		return
	}
	rule, err := s.cfg.Baselines.Create(body.Rule, p.User.Name)
	s.audit(r, "baseline.create", rule.ID, err, map[string]any{"title": body.Rule.Title, "mode": body.Rule.Mode, "query": body.Rule.Query, "by": body.Rule.By})
	if err != nil {
		baselineError(w, err)
		return
	}
	if rule.Enabled && (body.Build == nil || *body.Build) {
		if err := s.cfg.Baselines.Start(rule.ID, p.User.Name); err != nil {
			s.cfg.Logger.Warn("baseline: the first build did not start", "rule", rule.ID, "err", err.Error())
		}
	}
	searches, _ := s.baselineSearches() // best effort: the view says less without them
	writeJSON(w, http.StatusCreated, map[string]any{"rule": s.baselineView(p, rule, searches, s.scheduler.States(), true)})
}

func (s *Server) handleUpdateBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	existing, err := s.readableBaseline(p, id)
	if err != nil {
		baselineError(w, err)
		return
	}
	if !canEditBaseline(p, existing) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the alert's owner or an admin changes it: its searches run as the owner", "kind": "forbidden"})
		return
	}
	var body struct {
		Rule      *baseline.Rule `json:"rule"`
		Enabled   *bool          `json:"enabled"`
		UpdatedAt time.Time      `json:"updated_at"`
	}
	if !decode(w, r, &body) {
		return
	}
	var rule baseline.Rule
	rebuild := false
	// The rule's searches run as its owner: changing them for someone
	// else needs access that covers the owner's (#412).
	if body.Rule != nil && !s.ownerCovered(w, r, p, existing.Owner, "baseline.update", id, auth.CapSearch, auth.CapAlertsWrite, auth.CapSearchesSchedule) {
		return
	}
	switch {
	case body.Rule != nil:
		rule, rebuild, err = s.cfg.Baselines.Update(id, *body.Rule, p.User.Name, body.UpdatedAt)
	case body.Enabled != nil:
		rule, err = s.cfg.Baselines.SetEnabled(id, *body.Enabled, p.User.Name)
		rebuild = *body.Enabled && baseline.Due(rule, time.Now())
	default:
		writeError(w, http.StatusBadRequest, "send the rule, or enabled")
		return
	}
	s.audit(r, "baseline.update", id, err, map[string]any{"rebuild": rebuild, "enabled": body.Enabled})
	if err != nil {
		baselineError(w, err)
		return
	}
	if rebuild && rule.Enabled {
		if err := s.cfg.Baselines.Start(id, p.User.Name); err != nil && !errors.Is(err, baseline.ErrBusy) {
			s.cfg.Logger.Warn("baseline: a rebuild did not start", "rule", id, "err", err.Error())
		}
	}
	searches, _ := s.baselineSearches() // best effort: the view says less without them
	writeJSON(w, http.StatusOK, map[string]any{"rule": s.baselineView(p, rule, searches, s.scheduler.States(), true), "rebuild": rebuild})
}

// handleDeleteBaseline removes a rule: ?preview=1 says what goes first;
// otherwise the removal runs in the background (202), followed through
// the progress.
func (s *Server) handleDeleteBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	rule, err := s.readableBaseline(p, id)
	if err != nil {
		baselineError(w, err)
		return
	}
	if !canEditBaseline(p, rule) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the alert's owner or an admin removes it", "kind": "forbidden"})
		return
	}
	if r.URL.Query().Get("preview") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		states := s.scheduler.States()
		plan, err := s.cfg.Baselines.PlanDelete(ctx, s.baselineClient(), id, func(sid string) int { return len(states[sid].Runs) })
		if err != nil {
			baselineError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"preview": plan})
		return
	}
	err = s.cfg.Baselines.Delete(id, p.User.Name, s.baselineClient())
	if err != nil {
		baselineError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"progress": s.cfg.Baselines.Progress(id)})
}

func (s *Server) handleBuildBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	rule, err := s.readableBaseline(p, id)
	if err != nil {
		baselineError(w, err)
		return
	}
	if !canEditBaseline(p, rule) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the alert's owner or an admin builds it", "kind": "forbidden"})
		return
	}
	if r.URL.Query().Get("wait") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
		defer cancel()
		rule, err = s.cfg.Baselines.Build(ctx, id, p.User.Name)
		if err != nil {
			baselineError(w, err)
			return
		}
		searches, _ := s.baselineSearches() // best effort: the view says less without them
		writeJSON(w, http.StatusOK, map[string]any{"rule": s.baselineView(p, rule, searches, s.scheduler.States(), true)})
		return
	}
	if err := s.cfg.Baselines.Start(id, p.User.Name); err != nil {
		baselineError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"progress": s.cfg.Baselines.Progress(id)})
}

func (s *Server) handleBaselineProgress(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, false)
	if !ok {
		return
	}
	if _, err := s.readableBaseline(p, r.PathValue("id")); err != nil {
		baselineError(w, err)
		return
	}
	pr := s.cfg.Baselines.Progress(r.PathValue("id"))
	if pr == nil {
		writeError(w, http.StatusNotFound, "nothing has run here for that alert")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"progress": pr})
}

func (s *Server) handleBaselineEntities(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, false)
	if !ok {
		return
	}
	if _, err := s.readableBaseline(p, r.PathValue("id")); err != nil {
		baselineError(w, err)
		return
	}
	v := r.URL.Query()
	eq := baseline.EntityQuery{Q: v.Get("q"), State: v.Get("state"), Sort: v.Get("sort"), Desc: v.Get("desc") == "1", Offset: queryInt(r, "offset", 0), Limit: queryInt(r, "limit", 50)}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	page, err := s.cfg.Baselines.Entities(ctx, s.baselineClient(), r.PathValue("id"), eq)
	if err != nil {
		baselineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// handleBaselineEntityAction suppresses, lets fire again or resets
// entities: with dry_run, says what would change first.
func (s *Server) handleBaselineEntityAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.baselinesOn(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	rule, err := s.readableBaseline(p, id)
	if err != nil {
		baselineError(w, err)
		return
	}
	if !canEditBaseline(p, rule) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the alert's owner or an admin changes its entities", "kind": "forbidden"})
		return
	}
	var body struct {
		Action   string               `json:"action"`
		Entities []baseline.EntityRef `json:"entities"`
		Note     string               `json:"note"`
		Until    time.Time            `json:"until"`
		Hours    int                  `json:"hours"`
		DryRun   bool                 `json:"dry_run"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Entities) == 0 || len(body.Entities) > 500 {
		writeError(w, http.StatusBadRequest, "name 1 to 500 entities")
		return
	}
	if body.Hours > 0 && body.Until.IsZero() {
		body.Until = time.Now().UTC().Add(time.Duration(body.Hours) * time.Hour)
	}
	suppressed := map[string]bool{}
	for _, x := range rule.Suppressed {
		if x.Active(time.Now()) {
			suppressed[x.Entity] = true
		}
	}
	change, already := 0, 0
	for _, e := range body.Entities {
		switch body.Action {
		case "suppress":
			if suppressed[e.Key] && body.Until.IsZero() {
				already++
			} else {
				change++
			}
		case "unsuppress":
			if suppressed[e.Key] {
				change++
			} else {
				already++
			}
		case "reset":
			change++
		default:
			writeError(w, http.StatusBadRequest, "action: suppress, unsuppress or reset")
			return
		}
	}
	if body.DryRun {
		msg := map[string]string{"suppress": "will stop firing", "unsuppress": "will fire again", "reset": "will forget their history and warm up again; the baseline is built again without it"}[body.Action]
		writeJSON(w, http.StatusOK, map[string]any{"change": change, "already": already, "message": msg})
		return
	}
	var n int
	switch body.Action {
	case "suppress":
		rule, n, err = s.cfg.Baselines.Suppress(id, body.Entities, body.Note, body.Until, p.User.Name)
	case "unsuppress":
		keys := make([]string, len(body.Entities))
		for i, e := range body.Entities {
			keys[i] = e.Key
		}
		rule, n, err = s.cfg.Baselines.Unsuppress(id, keys, p.User.Name)
	case "reset":
		rule, n, err = s.cfg.Baselines.ResetEntities(id, body.Entities, p.User.Name)
	}
	labels := make([]string, 0, len(body.Entities))
	for _, e := range body.Entities[:min(len(body.Entities), 20)] {
		labels = append(labels, baseline.Label(rule.By, e.Key))
	}
	s.audit(r, "baseline."+body.Action, id, err, map[string]any{"entities": labels, "count": n, "note": body.Note})
	if err != nil {
		baselineError(w, err)
		return
	}
	out := map[string]any{"changed": n}
	if body.Action == "reset" && rule.Enabled {
		if err := s.cfg.Baselines.Start(id, p.User.Name); err == nil {
			out["progress"] = s.cfg.Baselines.Progress(id)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- previews ----------------------------------------------------------------------

// handleBaselineSuggest reads a sample of what a search returns: its
// fields with how often each is set, their distinct values and the
// commonest, and whether they are numbers, for the metric and entity
// pickers.
func (s *Server) handleBaselineSuggest(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.baselinesOn(w, r, false); !ok {
		return
	}
	var body struct {
		Query    string `json:"query"`
		Earliest string `json:"earliest"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Query = strings.TrimSpace(body.Query)
	if body.Query == "" {
		writeError(w, http.StatusBadRequest, "a search is required")
		return
	}
	if body.Earliest == "" {
		body.Earliest = "-24h"
	}
	p, _ := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Timeout+time.Minute)
	defer cancel()
	res, err := s.runAs(ctx, r, p, body.Query+" | head 5000", body.Earliest, "now", 5000)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	type field struct {
		Name     string   `json:"name"`
		Coverage float64  `json:"coverage"`
		Distinct int      `json:"distinct"`
		Numeric  bool     `json:"numeric"`
		Top      []string `json:"top"`
		Entity   bool     `json:"entity"`
	}
	sum := search.Summarize(&search.Result{Columns: res.Columns, Rows: res.Table.Rows, Events: res.Events}, 6)
	var out []field
	for _, f := range sum {
		if strings.HasPrefix(f.Name, "_") || f.Name == "index" || f.Name == "source" || f.Name == "sourcetype" {
			continue
		}
		fv := field{Name: f.Name, Distinct: f.Total}
		if res.Count > 0 {
			fv.Coverage = float64(f.Count) / float64(res.Count)
		}
		numeric := len(f.Values) > 0
		for _, v := range f.Values {
			fv.Top = append(fv.Top, v.Value)
			if _, err := strconv.ParseFloat(v.Value, 64); err != nil {
				numeric = false
			}
		}
		fv.Numeric = numeric
		// An entity is a field most events carry, with more than one
		// value and not a different one on nearly every event.
		fv.Entity = fv.Coverage >= 0.5 && f.Total > 1 && (res.Count < 20 || float64(f.Total) < 0.8*float64(f.Count)) && !numeric
		out = append(out, fv)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Entity != out[j].Entity {
			return out[i].Entity
		}
		return out[i].Coverage > out[j].Coverage
	})
	writeJSON(w, http.StatusOK, map[string]any{"fields": out, "events": res.Count, "earliest": body.Earliest})
}

// handleBaselinePreview is the builder's chart and backtest for a rule
// as drafted, run as the caller over their own data: the candidates of
// the backtest window (every bucket or value a threshold down to the
// slider's lowest would fire), the chosen entity's series with its band,
// and the busiest entities to choose from.
func (s *Server) handleBaselinePreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.baselinesOn(w, r, false); !ok {
		return
	}
	var body struct {
		Rule   baseline.Rule `json:"rule"`
		Entity string        `json:"entity"`
		Days   int           `json:"days"`
		Parts  []string      `json:"parts"`
	}
	if !decode(w, r, &body) {
		return
	}
	rule := body.Rule
	if rule.Title == "" {
		rule.Title = "preview"
	}
	if err := rule.Validate(); err != nil {
		baselineError(w, err)
		return
	}
	if body.Days < 1 || body.Days > 28 {
		body.Days = 14
	}
	parts := map[string]bool{"candidates": true, "chart": true, "entities": true}
	if len(body.Parts) > 0 {
		parts = map[string]bool{}
		for _, x := range body.Parts {
			parts[x] = true
		}
	}
	p, _ := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Timeout+2*time.Minute)
	defer cancel()
	end := time.Now().UTC().Truncate(time.Hour)
	back := time.Duration(body.Days) * 24 * time.Hour
	from := rule.History(end.Add(-back))
	earliest, latest := strconv.FormatInt(from.Unix(), 10), strconv.FormatInt(end.Unix(), 10)
	out := map[string]any{"earliest": from, "latest": end, "backtest_from": end.Add(-back), "days": body.Days}
	start := time.Now()
	if parts["entities"] {
		// The busiest entities of the last week, for the entity picker.
		by := strings.Join(rule.By, ", ")
		q := rule.Query + " | stats count by " + by + " | sort 50 - count"
		res, err := s.runAs(ctx, r, p, q, "-7d@h", "now", 1)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid", "part": "entities"})
			return
		}
		var ents []map[string]any
		for _, row := range res.Rows {
			vals := make([]string, len(rule.By))
			for i, f := range rule.By {
				vals[i] = fmt.Sprint(row[f])
			}
			key := baseline.Key(vals)
			ents = append(ents, map[string]any{"key": key, "label": baseline.Label(rule.By, key), "count": row["count"]})
		}
		out["entities"] = ents
		if body.Entity == "" && len(ents) > 0 {
			body.Entity = ents[0]["key"].(string)
		}
	}
	if parts["candidates"] {
		var q string
		if rule.Mode == spl.BaselineBand {
			// Every bucket two spreads out or more in the window, with what
			// the page's sliders need to apply any sensitivity.
			q = rule.PreviewQuery("", back, []string{"threshold=2", "min_volume=0", "warmup=0", "direction=both", "factor=1", "only=true"}) +
				" | eval abs_score=abs(score) | sort 10000 - abs_score | fields - abs_score"
		} else {
			q = rule.PreviewQuery("", back, valueOpts(rule, "only=true")) + " | sort 10000 - _time"
		}
		res, err := s.runAs(ctx, r, p, q, earliest, latest, 1)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid", "part": "candidates"})
			return
		}
		out["candidates"] = baselineRows(rule, res)
		out["candidates_capped"] = res.Count >= 10000
	}
	if parts["chart"] && body.Entity != "" {
		var q string
		if rule.Mode == spl.BaselineBand {
			q = rule.PreviewQuery(body.Entity, 0, []string{"warmup=0", "min_volume=0"})
		} else {
			// Events per day for the entity, and the values it took.
			q = rule.PreviewQuery(body.Entity, 0, valueOpts(rule))
		}
		res, err := s.runAs(ctx, r, p, q, earliest, latest, 1)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid", "part": "chart"})
			return
		}
		out["chart"] = map[string]any{"entity": body.Entity, "label": baseline.Label(rule.By, body.Entity), "rows": baselineRows(rule, res)}
		if rule.Mode != spl.BaselineBand {
			vq := rule.Query + " | where " + entityWhere(rule.By, body.Entity) + " | timechart span=1d count"
			vres, err := s.runAs(ctx, r, p, vq, earliest, latest, 1)
			if err == nil {
				out["volume"] = vres.Rows
			}
		}
	}
	out["took_ms"] = float64(time.Since(start).Microseconds()) / 1000
	out["queries"] = map[string]string{"chart": rule.PreviewQuery(body.Entity, 0, nil), "alert": rule.AlertQuery(), "summary": rule.SummaryQuery()}
	writeJSON(w, http.StatusOK, out)
}

// valueOpts are the options a new or rare preview runs with: no
// warm-up, and for rare every value, so the page applies its own.
func valueOpts(rule baseline.Rule, more ...string) []string {
	out := []string{"warmup=0"}
	if rule.Mode == spl.BaselineRare {
		out = append(out, "entities=100000")
	}
	return append(out, more...)
}

func entityWhere(by []string, key string) string {
	vals := strings.Split(key, chsql.BaselineEntitySep)
	var conds []string
	for i, f := range by {
		v := ""
		if i < len(vals) {
			v = vals[i]
		}
		name := f
		if !isPlainField(f) {
			name = "'" + strings.ReplaceAll(f, "'", "\\'") + "'"
		}
		conds = append(conds, name+"=="+strconv.Quote(v))
	}
	return strings.Join(conds, " AND ")
}

func isPlainField(f string) bool {
	for i, c := range f {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return f != ""
}

// baselineRows are a preview's rows as the page reads them: the entity's
// key and label, the time, the value, and the band or the value's facts.
func baselineRows(rule baseline.Rule, res *SearchResponse) []map[string]any {
	metric := ""
	if rule.Mode == spl.BaselineBand {
		metric = rule.Cmd().Agg.DefaultName()
	}
	out := make([]map[string]any, 0, len(res.Rows))
	for _, row := range res.Rows {
		vals := make([]string, len(rule.By))
		for i, f := range rule.By {
			vals[i] = fmt.Sprint(row[f])
		}
		key := baseline.Key(vals)
		m := map[string]any{"key": key, "label": baseline.Label(rule.By, key), "t": row["_time"], "state": row["state"], "unusual": row["unusual"]}
		if metric != "" {
			for _, k := range []string{"expected", "spread", "lower", "upper", "score", "direction", "samples", "first_seen"} {
				m[k] = row[k]
			}
			m["v"] = row[metric]
		} else {
			for _, k := range []string{"last_seen", "count", "entity_first_seen", "entities", "reason"} {
				if v, ok := row[k]; ok {
					m[k] = v
				}
			}
			m["value"] = row[rule.Field]
		}
		out = append(out, m)
	}
	return out
}

// baselineAudit records what the manager did on its own.
func (s *Server) baselineAudit(by, event, target string, err error, details map[string]any) {
	via := "baseline"
	if by == saved.SystemOwner {
		via = "schedule"
	}
	s.auditAs(actor{user: by, via: via}, event, target, err, details)
}
