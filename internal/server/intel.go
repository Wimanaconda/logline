// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sigma"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- the Threat Intel page (docs/INTEL.md) --------------------------------------
// Everyone who can search sees the feeds, the indicators and the
// matches from the indexes they may read; lookups.write adds, changes,
// refreshes and removes feeds, and changes the allowlist and the
// matching settings (D334-9). The built-in detection is the Detections
// page's, under its capabilities.

// IntelDetection is the built-in detection that alerts on matches, and
// the saved search it runs as.
const (
	IntelDetection = "threat-intel"
	IntelSearch    = "intel-match"
)

func (s *Server) registerIntelRoutes() {
	read := needs(auth.CapSearch)
	write := needs(auth.CapLookupsWrite)
	s.mux.HandleFunc("GET /api/intel", s.require(read, s.handleIntel))
	s.mux.HandleFunc("GET /api/intel/presets", s.require(read, s.handleIntelPresets))
	s.mux.HandleFunc("GET /api/intel/overview", s.require(read, s.handleIntelOverview))
	s.mux.HandleFunc("GET /api/intel/indicators", s.require(read, s.handleIntelIndicators))
	s.mux.HandleFunc("GET /api/intel/indicator", s.require(read, s.handleIntelIndicator))
	s.mux.HandleFunc("POST /api/intel/check", s.require(read, s.handleIntelCheck))
	s.mux.HandleFunc("POST /api/intel/feeds", s.require(write, s.handleCreateIntelFeed))
	s.mux.HandleFunc("GET /api/intel/feeds/{id}", s.require(read, s.handleIntelFeed))
	s.mux.HandleFunc("PUT /api/intel/feeds/{id}", s.require(write, s.handleUpdateIntelFeed))
	s.mux.HandleFunc("DELETE /api/intel/feeds/{id}", s.require(write, s.handleDeleteIntelFeed))
	s.mux.HandleFunc("POST /api/intel/feeds/{id}/refresh", s.require(write, s.handleRefreshIntelFeed))
	s.mux.HandleFunc("GET /api/intel/feeds/{id}/list", s.require(read, s.handleIntelList))
	s.mux.HandleFunc("POST /api/intel/feeds/{id}/list", s.require(write, s.handleEditIntelList))
	s.mux.HandleFunc("GET /api/intel/progress/{id}", s.require(read, s.handleIntelProgress))
	s.mux.HandleFunc("POST /api/intel/preview", s.require(write, s.handleIntelPreview))
	s.mux.HandleFunc("POST /api/intel/taxii/discover", s.require(write, s.handleIntelDiscover))
	s.mux.HandleFunc("GET /api/intel/allowlist", s.require(read, s.handleIntelAllowlist))
	s.mux.HandleFunc("PUT /api/intel/allowlist", s.require(write, s.handlePutIntelAllowlist))
	s.mux.HandleFunc("POST /api/intel/allowlist/preview", s.require(write, s.handleIntelAllowPreview))
	s.mux.HandleFunc("GET /api/intel/settings", s.require(read, s.handleIntelSettings))
	s.mux.HandleFunc("PUT /api/intel/settings", s.require(write, s.handlePutIntelSettings))
	s.mux.HandleFunc("POST /api/intel/build", s.require(write, s.handleIntelBuild))
}

func (s *Server) intelOn(w http.ResponseWriter) bool {
	if s.cfg.Intel == nil {
		writeError(w, http.StatusNotFound, "threat intelligence needs a state store and ClickHouse")
		return false
	}
	return true
}

func intelError(w http.ResponseWriter, err error) {
	var ve *intel.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": ve.Msg, "kind": "invalid"})
	case errors.Is(err, intel.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, intel.ErrBusy), errors.Is(err, intel.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

// intelNodes are the data nodes the indicators live on, through the
// engine's account: the local ClickHouse, or every data node.
func (s *Server) intelNodes() []intel.Node {
	var out []intel.Node
	for _, n := range s.geoipNodes() {
		out = append(out, intel.Node{Name: n.Name, Client: n.Client, Search: n.Search})
	}
	return out
}

// intelResolver is what a search's ioc and enrichment read: the build,
// checked on the nodes the search runs on. It answers at most once per
// search, and an enrichment never fails a search.
func (s *Server) intelResolver(ctx context.Context, client, searches *ch.Client, node string, shards bool) func() (*chsql.IntelDef, error) {
	var def *chsql.IntelDef
	var derr error
	done := false
	return func() (*chsql.IntelDef, error) {
		if done {
			return def, derr
		}
		done = true
		if s.cfg.Intel == nil {
			derr = chsql.ErrNoIntel
			return nil, derr
		}
		nodes := []intel.Node{{Name: node, Client: client, Search: searches}}
		if node == "" {
			nodes[0].Name = "local"
		}
		if shards {
			nodes = s.intelNodes()
		}
		def, derr = s.cfg.Intel.Resolve(ctx, nodes)
		return def, derr
	}
}

// intelAccess is the caller's index list, which decides the matches
// the page counts for them.
func intelAccess(r *http.Request) []string {
	p, _ := principalFrom(r.Context())
	if p.Access.Indexes == nil {
		return []string{}
	}
	return p.Access.Indexes
}

func canWriteIntel(r *http.Request) bool {
	p, _ := principalFrom(r.Context())
	return p.can(auth.CapLookupsWrite)
}

// feedView is a feed as the page shows it: its secret left out, its
// next refresh, this engine's refresh of it under way, and its matches
// per day for the card's sparkline.
type feedView struct {
	intel.Feed
	NextRun  *time.Time      `json:"next_run,omitempty"`
	Progress *intel.Progress `json:"progress,omitempty"`
	Matches  []int64         `json:"matches,omitempty"`
	Matched  int64           `json:"matched"`
	Preset   *intel.Preset   `json:"preset_info,omitempty"`
	Active   int64           `json:"active"`
}

func (s *Server) feedView(f intel.Feed, a intel.Active, matches map[string][]int64) feedView {
	v := feedView{Feed: f.Public(), NextRun: timePtr(intel.NextRun(f)), Progress: s.cfg.Intel.Progress(f.ID), Matches: matches[f.ID], Active: a.ByFeed[f.ID]}
	if v.Progress != nil && v.Progress.State != "running" && time.Since(v.Progress.Finished) > 10*time.Minute {
		v.Progress = nil
	}
	for _, n := range v.Matches {
		v.Matched += n
	}
	if p, ok := intel.PresetByID(f.Preset); ok {
		v.Preset = &p
	}
	return v
}

// handleIntel is the page's state: the build, the feeds, the settings,
// the allowlist's size and the built-in detection.
func (s *Server) handleIntel(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	m := s.cfg.Intel
	a, err := m.ActiveDoc()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	feeds, err := m.Feeds()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	matches, merr := m.FeedMatches(r.Context(), 14, intelAccess(r))
	if merr != nil {
		s.cfg.Logger.Warn("intel: the feeds' matches do not read", "err", merr.Error())
	}
	views := make([]feedView, 0, len(feeds))
	for _, f := range feeds {
		views = append(views, s.feedView(f, a, matches))
	}
	set, err := m.Settings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	allow, err := m.Allowlist()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active": a, "feeds": views, "settings": set, "fields": set.MatchFields(), "auto": set.AutoOn(), "default_fields": intel.DefaultFields,
		"allowlisted": len(allow), "can_edit": canWriteIntel(r), "detection": s.intelDetectionView(), "types": intel.Types,
		"everies": intel.Everies, "build": m.Progress("_build"),
	})
}

// intelDetectionView is the built-in detection's state for the page.
func (s *Server) intelDetectionView() any {
	if s.cfg.Detections == nil || s.cfg.Saved == nil || s.scheduler == nil {
		return nil
	}
	d, err := s.cfg.Detections.Get(IntelDetection)
	if err != nil {
		return nil
	}
	t, err := s.cfg.Detections.Table()
	if err != nil {
		return nil
	}
	searches, err := s.savedByID()
	if err != nil {
		return nil
	}
	return s.detectionView(d, t, nil, searches, s.scheduler.States(), false)
}

func (s *Server) handleIntelPresets(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	feeds, err := s.cfg.Intel.Feeds()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	added := map[string]string{}
	for _, f := range feeds {
		if f.Preset != "" {
			added[f.Preset] = f.ID
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": intel.Presets, "added": added})
}

func queryInt(r *http.Request, name string, def int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return def
	}
	return n
}

func (s *Server) handleIntelOverview(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	hours := queryInt(r, "hours", 24)
	if hours < 1 || hours > 24*90 {
		hours = 24
	}
	ov, err := s.cfg.Intel.MatchOverview(r.Context(), hours, intelAccess(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (s *Server) handleIntelIndicators(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	v := r.URL.Query()
	qr := intel.Query{Q: v.Get("q"), Types: splitList(v.Get("type")), Feeds: splitList(v.Get("feed")), Conf: splitList(v.Get("confidence")), Expiry: splitList(v.Get("expiry")),
		Matched: v.Get("matched") == "1", Sort: v.Get("sort"), Desc: v.Get("desc") == "1", Offset: queryInt(r, "offset", 0), Limit: queryInt(r, "limit", 50), Access: intelAccess(r)}
	page, err := s.cfg.Intel.Indicators(r.Context(), qr)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// handleIntelIndicator is one value's detail: the verdict and, for what
// it matches, where it matched.
func (s *Server) handleIntelIndicator(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	value := r.URL.Query().Get("value")
	vs, err := s.cfg.Intel.Check(r.Context(), []string{value})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	out := map[string]any{"verdict": vs[0]}
	ind := vs[0].Value
	if vs[0].Match != nil {
		ind = vs[0].Match.Value
	}
	if ind != "" {
		seen, err := s.cfg.Intel.SeenOf(r.Context(), ind, intelAccess(r))
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		out["seen"] = seen
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleIntelCheck(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	var req struct {
		Values []string `json:"values"`
		Text   string   `json:"text"`
	}
	if !decode(w, r, &req) {
		return
	}
	values := req.Values
	for _, l := range strings.FieldsFunc(req.Text, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == ';' }) {
		values = append(values, l)
	}
	if len(values) == 0 {
		writeError(w, http.StatusBadRequest, "no values to check")
		return
	}
	vs, err := s.cfg.Intel.Check(r.Context(), values)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": vs, "max": intel.MaxCheck})
}

// ---- feeds ----------------------------------------------------------------------

type createFeedRequest struct {
	Feed intel.Feed `json:"feed"`
	// List is a list feed's first indicators.
	List *intel.ListChange `json:"list,omitempty"`
	// Wait answers when the first refresh is done.
	Wait bool `json:"wait,omitempty"`
}

const maxIntelBody = 64 << 20

func (s *Server) handleCreateIntelFeed(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	var req createFeedRequest
	if !decodeUpTo(w, r, &req, maxIntelBody) {
		return
	}
	m := s.cfg.Intel
	f, err := m.Create(req.Feed, p.User.Name)
	details := map[string]any{"name": req.Feed.Name, "kind": req.Feed.Kind, "preset": req.Feed.Preset}
	s.audit(r, "intel.feed.create", f.ID, err, details)
	if err != nil {
		intelError(w, err)
		return
	}
	var listRes *intel.ListResult
	if req.List != nil && f.Kind == intel.KindList {
		res, err := m.EditList(f.ID, *req.List)
		if err != nil {
			intelError(w, err)
			return
		}
		listRes = &res
	}
	if !f.Enabled {
		writeJSON(w, http.StatusCreated, map[string]any{"feed": f.Public(), "list": listRes})
		return
	}
	if req.Wait {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
		defer cancel()
		f, err = m.Refresh(ctx, f.ID, p.User.Name, true)
		if err != nil {
			writeJSON(w, http.StatusCreated, map[string]any{"feed": f.Public(), "list": listRes, "error": err.Error()})
			return
		}
		s.intelChanged(p.User.Name)
		writeJSON(w, http.StatusCreated, map[string]any{"feed": f.Public(), "list": listRes})
		return
	}
	if err := m.Start(f.ID, p.User.Name, true); err != nil {
		intelError(w, err)
		return
	}
	s.afterIntelRefresh(f.ID, p.User.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"feed": f.Public(), "list": listRes, "progress": m.Progress(f.ID)})
}

// afterIntelRefresh waits in the background for a refresh, then lets
// the built-in detection know the indicators changed.
func (s *Server) afterIntelRefresh(id, by string) {
	s.goBackground(func(ctx context.Context) {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		deadline := time.Now().Add(35 * time.Minute)
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			pr := s.cfg.Intel.Progress(id)
			if pr == nil || pr.State != "running" {
				break
			}
		}
		s.intelChanged(by)
	})
}

// intelChanged puts the built-in detection's saved search in step with
// the indicators and settings: a detection that cannot run any more
// (the last feed went) is turned off.
func (s *Server) intelChanged(by string) {
	if s.cfg.Detections == nil || s.cfg.Saved == nil {
		return
	}
	err := s.cfg.Detections.ResyncOne(IntelDetection, by)
	var re *detections.RefusedError
	switch {
	case errors.As(err, &re):
		s.cfg.Logger.Info("intel: the threat intelligence detection was turned off", "reason", strings.Join(re.Problems, "; "))
	case err != nil && !errors.Is(err, detections.ErrNotFound):
		s.cfg.Logger.Warn("intel: the detection's saved search was not updated", "err", err.Error())
	}
}

func (s *Server) handleIntelFeed(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	f, err := s.cfg.Intel.Feed(r.PathValue("id"))
	if err != nil {
		intelError(w, err)
		return
	}
	a, err := s.cfg.Intel.ActiveDoc()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	matches, merr := s.cfg.Intel.FeedMatches(r.Context(), 30, intelAccess(r))
	if merr != nil {
		s.cfg.Logger.Warn("intel: the feed's matches do not read", "err", merr.Error())
	}
	out := map[string]any{"feed": s.feedView(f, a, matches)}
	if f.Kind == intel.KindList {
		items, err := s.cfg.Intel.List(f.ID)
		if err == nil {
			out["list_size"] = len(items)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUpdateIntelFeed(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	id := r.PathValue("id")
	var c intel.Change
	if !decode(w, r, &c) {
		return
	}
	m := s.cfg.Intel
	f, refetch, err := m.Update(id, c, p.User.Name)
	s.audit(r, "intel.feed.update", id, err, map[string]any{"refetch": refetch})
	if err != nil {
		intelError(w, err)
		return
	}
	if f.Enabled && (refetch || f.Status.Batch == 0) {
		if err := m.Start(f.ID, p.User.Name, refetch); err == nil {
			s.afterIntelRefresh(f.ID, p.User.Name)
		}
	} else {
		s.startIntelBuild(p.User.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"feed": f.Public(), "refetch": refetch})
}

// startIntelBuild builds in the background (a feed turned off, an
// allowlist changed), followed as progress "_build".
func (s *Server) startIntelBuild(by string) {
	m := s.cfg.Intel
	s.goBackground(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		defer cancel()
		_, err := m.BuildTracked(ctx, by)
		if err != nil && !errors.Is(err, intel.ErrNone) {
			s.cfg.Logger.Warn("intel: a build failed", "err", err.Error())
		}
		s.intelChanged(by)
	})
}

// handleDeleteIntelFeed removes a feed: ?preview=1 says what goes
// first; otherwise the removal runs in the background (202), followed
// on GET /api/intel/progress/{id}.
func (s *Server) handleDeleteIntelFeed(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	id := r.PathValue("id")
	m := s.cfg.Intel
	f, err := m.Feed(id)
	if err != nil {
		intelError(w, err)
		return
	}
	if r.URL.Query().Get("preview") == "1" {
		a, err := m.ActiveDoc()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		matches, merr := m.FeedMatches(r.Context(), 30, intelAccess(r))
		if merr != nil {
			s.cfg.Logger.Warn("intel: the feed's matches do not read", "err", merr.Error())
		}
		var matched int64
		for _, n := range matches[id] {
			matched += n
		}
		only, err := m.OnlyFrom(r.Context(), id)
		if err != nil {
			s.cfg.Logger.Warn("intel: the feed's own indicators do not count", "err", err.Error())
		}
		writeJSON(w, http.StatusOK, map[string]any{"feed": f.Public(), "indicators": f.Status.Count, "active": a.ByFeed[id], "only_here": only, "matches_30d": matched})
		return
	}
	s.goBackground(func(ctx context.Context) { // work that outlives the request on purpose
		ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		defer cancel()
		err := m.Delete(ctx, id, p.User.Name)
		if err != nil {
			s.cfg.Logger.Warn("intel: a feed was not removed", "feed", id, "err", err.Error())
		}
		s.intelChanged(p.User.Name)
	})
	// The removal claims the feed at once, so a second press is refused.
	for i := 0; i < 50; i++ {
		if pr := m.Progress(id); pr != nil && pr.Phase == "removing" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.audit(r, "intel.feed.delete", id, nil, map[string]any{"name": f.Name, "indicators": f.Status.Count})
	writeJSON(w, http.StatusAccepted, map[string]any{"progress": m.Progress(id)})
}

func (s *Server) handleRefreshIntelFeed(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	id := r.PathValue("id")
	full := r.URL.Query().Get("full") == "1"
	m := s.cfg.Intel
	if r.URL.Query().Get("wait") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
		defer cancel()
		f, err := m.Refresh(ctx, id, p.User.Name, full)
		s.audit(r, "intel.feed.refresh", id, err, map[string]any{"full": full, "count": f.Status.Count})
		if err != nil {
			intelError(w, err)
			return
		}
		s.intelChanged(p.User.Name)
		writeJSON(w, http.StatusOK, map[string]any{"feed": f.Public()})
		return
	}
	err := m.Start(id, p.User.Name, full)
	s.audit(r, "intel.feed.refresh", id, err, map[string]any{"full": full})
	if err != nil {
		intelError(w, err)
		return
	}
	s.afterIntelRefresh(id, p.User.Name)
	writeJSON(w, http.StatusAccepted, map[string]any{"progress": m.Progress(id)})
}

func (s *Server) handleIntelProgress(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	pr := s.cfg.Intel.Progress(r.PathValue("id"))
	if pr == nil {
		writeError(w, http.StatusNotFound, "nothing runs or ran for it on this engine")
		return
	}
	writeJSON(w, http.StatusOK, pr)
}

func (s *Server) handleIntelList(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	items, err := s.cfg.Intel.List(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if q != "" {
		kept := items[:0]
		for _, it := range items {
			if strings.Contains(it.Value, q) || strings.Contains(strings.ToLower(it.Threat), q) {
				kept = append(kept, it)
			}
		}
		items = kept
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Added.After(items[j].Added) })
	total := len(items)
	off, lim := queryInt(r, "offset", 0), queryInt(r, "limit", 100)
	if off < 0 || off > total {
		off = total
	}
	if lim <= 0 || lim > 1000 {
		lim = 100
	}
	end := min(off+lim, total)
	writeJSON(w, http.StatusOK, map[string]any{"items": items[off:end], "total": total})
}

func (s *Server) handleEditIntelList(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	id := r.PathValue("id")
	var c intel.ListChange
	if !decodeUpTo(w, r, &c, maxIntelBody) {
		return
	}
	res, err := s.cfg.Intel.EditList(id, c)
	s.audit(r, "intel.list.edit", id, err, map[string]any{"added": res.Added, "updated": res.Updated, "removed": res.Removed, "replace": c.Replace})
	if err != nil {
		intelError(w, err)
		return
	}
	if err := s.cfg.Intel.Start(id, p.User.Name, true); err == nil {
		s.afterIntelRefresh(id, p.User.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "progress": s.cfg.Intel.Progress(id)})
}

// intelPreviewRequest is a source to read before it becomes a feed: a URL
// (with its format, mapping and authentication, or a preset and its
// key), a TAXII collection, or pasted or uploaded text.
type intelPreviewRequest struct {
	Feed intel.Feed `json:"feed"`
	Text string     `json:"text,omitempty"`
}

// handleIntelPreview reads a source the way a refresh would and says
// what it holds, storing nothing.
func (s *Server) handleIntelPreview(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	var req intelPreviewRequest
	if !decodeUpTo(w, r, &req, maxIntelBody) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	pv, err := s.cfg.Intel.Preview(ctx, req.Feed, req.Text)
	s.audit(r, "intel.preview", req.Feed.URL, err, map[string]any{"kind": req.Feed.Kind})
	if err != nil {
		intelError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

func (s *Server) handleIntelDiscover(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	var req struct {
		URL  string     `json:"url"`
		Auth intel.Auth `json:"auth"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	d, err := s.cfg.Intel.Discover(ctx, req.URL, req.Auth)
	s.audit(r, "intel.taxii.discover", req.URL, err, nil)
	if err != nil {
		intelError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// ---- the allowlist and the settings ----------------------------------------------------

func (s *Server) handleIntelAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	allow, err := s.cfg.Intel.Allowlist()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if allow == nil {
		allow = []intel.Allow{}
	}
	effect, err := s.cfg.Intel.AllowEffect(r.Context(), allow)
	if err != nil {
		s.cfg.Logger.Warn("intel: the allowlist's effect does not count", "err", err.Error())
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": allow, "suppressed": effect, "max": intel.MaxAllow, "can_edit": canWriteIntel(r)})
}

func (s *Server) handlePutIntelAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	var req struct {
		Entries []intel.Allow `json:"entries"`
	}
	if !decode(w, r, &req) {
		return
	}
	out, err := s.cfg.Intel.SetAllowlist(req.Entries, p.User.Name)
	s.audit(r, "intel.allowlist", "", err, map[string]any{"entries": len(req.Entries)})
	if err != nil {
		intelError(w, err)
		return
	}
	s.startIntelBuild(p.User.Name)
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// handleIntelAllowPreview checks entries and counts the indicators each
// would keep from matching, storing nothing.
func (s *Server) handleIntelAllowPreview(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	var req struct {
		Entries []intel.Allow `json:"entries"`
	}
	if !decode(w, r, &req) {
		return
	}
	entries, err := intel.CheckAllow(req.Entries, p.User.Name, time.Now().UTC())
	if err != nil {
		intelError(w, err)
		return
	}
	effect, err := s.cfg.Intel.AllowEffect(r.Context(), entries)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "suppressed": effect})
}

func (s *Server) handleIntelSettings(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	set, err := s.cfg.Intel.Settings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": set, "fields": set.MatchFields(), "auto": set.AutoOn(), "default_fields": intel.DefaultFields})
}

func (s *Server) handlePutIntelSettings(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	var set intel.Settings
	if !decode(w, r, &set) {
		return
	}
	out, err := s.cfg.Intel.SetSettings(set, p.User.Name)
	s.audit(r, "intel.settings", "", err, map[string]any{"fields": len(set.Fields), "min_confidence": set.MinConfidence})
	if err != nil {
		intelError(w, err)
		return
	}
	s.intelChanged(p.User.Name)
	writeJSON(w, http.StatusOK, map[string]any{"settings": out, "fields": out.MatchFields(), "auto": out.AutoOn()})
}

func (s *Server) handleIntelBuild(w http.ResponseWriter, r *http.Request) {
	if !s.intelOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	a, err := s.cfg.Intel.BuildTracked(ctx, p.User.Name)
	if errors.Is(err, intel.ErrNone) {
		err = nil
	}
	s.audit(r, "intel.build", "", err, map[string]any{"version": a.Version, "rows": a.Rows})
	if err != nil {
		intelError(w, err)
		return
	}
	s.intelChanged(p.User.Name)
	writeJSON(w, http.StatusOK, map[string]any{"active": a})
}

// ---- the built-in detection and its firings ----------------------------------------------

// registerIntelDetection makes the built-in "Threat intel match"
// detection known: its search is ioc over the index scope with the
// page's match fields, confidence and types, and it cannot run until a
// feed holds indicators.
func (s *Server) registerIntelDetection() {
	detections.RegisterBuiltin(detections.Builtin{
		ID: IntelDetection, Kind: "intel", Title: "Threat intel match", Level: "high", SearchID: IntelSearch,
		Description: "Events whose addresses, domains, URLs, hashes or email addresses match an indicator of the Threat Intel page's feeds, from the minutes since the last run. Each indicator and entity is one item in the alert inbox.",
		Tags:        []string{"threat-intel"}, Every: 5, ThrottleFields: []string{"ioc_value"},
		Query: s.intelDetectionQuery,
	})
}

func (s *Server) intelDetectionQuery(d detections.Detection) (string, []string) {
	m := s.cfg.Intel
	if m == nil {
		return "", []string{"threat intelligence needs a state store and ClickHouse"}
	}
	set, err := m.Settings()
	if err != nil {
		return "", []string{err.Error()}
	}
	e := d.Effective()
	idx, err := sigma.IndexClause(e.Index)
	if err != nil {
		return "", []string{err.Error()}
	}
	q := idx + " | ioc only=true"
	if set.MinConfidence > 0 {
		q += fmt.Sprintf(" min_confidence=%d", set.MinConfidence)
	}
	if len(set.Types) > 0 {
		q += " type=" + strings.Join(set.Types, ",")
	}
	q += " " + strings.Join(set.MatchFields(), " ")
	if _, err := spl.Parse(q); err != nil {
		return "", []string{err.Error()}
	}
	a, err := m.ActiveDoc()
	if err != nil {
		return q, []string{err.Error()}
	}
	if a.Version == 0 {
		return q, []string{"no indicators yet: add a feed on the Threat Intel page"}
	}
	return q, nil
}

// intelGroupBy is how the detection's firings group in the inbox: by the
// indicator and the entity (the CIM who and where fields the rows
// carry), unless the detection names its own.
func intelGroupBy(fields []string, res saved.Result) []string {
	if fields != nil {
		return fields
	}
	return append([]string{"ioc_value"}, inbox.DefaultGroupBy(res.Columns, res.Rows)...)
}

// recordIntelSightings keeps the firing's matches for the page: one row
// per indicator, field, entity, index, sourcetype and host, with the
// inbox item it went to.
func (s *Server) recordIntelSightings(ctx context.Context, sv saved.Search, run saved.Run, res saved.Result, fields []string, items []inbox.RecordedItem) {
	if s.cfg.Intel == nil || len(res.Rows) == 0 {
		return
	}
	var entFields []string
	for _, f := range fields {
		if f != "ioc_value" {
			entFields = append(entFields, f)
		}
	}
	key := func(ent map[string]string) string {
		b, _ := json.Marshal(ent) // cannot fail: strings; map keys sort
		return string(b)
	}
	byKey := map[string]int64{}
	for _, it := range items {
		byKey[key(it.Entity)] = it.ID
	}
	entity := func(row map[string]any) (string, int64) {
		ent := map[string]string{}
		var parts []string
		for _, f := range fields {
			v := ""
			if x, ok := row[f]; ok && x != nil {
				v = fmt.Sprint(x)
			}
			if v == "" {
				continue
			}
			ent[f] = v
			if slices.Contains(entFields, f) {
				parts = append(parts, f+"="+v)
			}
		}
		return strings.Join(parts, " "), byKey[key(ent)]
	}
	ss := intel.SightingsOf(res.Rows, run.At, sv.ID, entity)
	if err := s.cfg.Intel.Record(ctx, ss); err != nil {
		s.cfg.Logger.Warn("intel: the matches were not kept for the page", "err", err.Error())
	}
}
