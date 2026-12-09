// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sigma"
)

// ---- the Detections page (docs/DETECTIONS.md) ---------------------------------
// Everyone who can search sees the rules; importing, changing, enabling,
// testing and the logsource table need alerts.write with
// searches.schedule (power and admin), or searches.admin, since an
// enabled rule is a scheduled alert (D317-5).

func (s *Server) registerDetectionRoutes() {
	read := needs(auth.CapSearch)
	write := needs(auth.CapAlertsWrite, auth.CapSearchesAdmin)
	s.mux.HandleFunc("GET /api/detections", s.require(read, s.handleDetections))
	s.mux.HandleFunc("POST /api/detections", s.require(write, s.handleImportDetections))
	s.mux.HandleFunc("POST /api/detections/preview", s.require(write, s.handlePreviewDetections))
	s.mux.HandleFunc("POST /api/detections/test", s.require(write, s.handleTestDetections))
	s.mux.HandleFunc("POST /api/detections/bulk", s.require(write, s.handleBulkDetections))
	s.mux.HandleFunc("GET /api/detections/mapping", s.require(read, s.handleDetectionMapping))
	s.mux.HandleFunc("PUT /api/detections/mapping", s.require(write, s.handlePutDetectionMapping))
	s.mux.HandleFunc("GET /api/detections/{id}", s.require(read, s.handleDetection))
	s.mux.HandleFunc("PUT /api/detections/{id}", s.require(write, s.handleUpdateDetection))
	s.mux.HandleFunc("DELETE /api/detections/{id}", s.require(write, s.handleDeleteDetection))
}

func canWriteDetections(p principal) bool {
	return p.can(auth.CapSearchesAdmin) || (p.can(auth.CapAlertsWrite) && p.can(auth.CapSearchesSchedule))
}

// detectionsOn answers 404 without the store, and 403 to a writer
// without both capabilities.
func (s *Server) detectionsOn(w http.ResponseWriter, r *http.Request, write bool) (principal, bool) {
	p, _ := principalFrom(r.Context())
	if s.cfg.Detections == nil || s.cfg.Saved == nil || s.scheduler == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return p, false
	}
	if write && !canWriteDetections(p) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "changing detections requires alerts.write and searches.schedule, or searches.admin", "kind": "forbidden",
			"capability": []string{string(auth.CapAlertsWrite), string(auth.CapSearchesSchedule)}})
		return p, false
	}
	return p, true
}

// detectionView is a rule as the page shows it: the stored rule, its
// settings with the defaults filled in, its search or the reasons it has
// none, and how its saved search has been running.
type detectionView struct {
	detections.Detection
	Effective detections.Effective `json:"effective"`
	Query     string               `json:"query,omitempty"`
	Mapping   string               `json:"mapping,omitempty"`
	Problems  []string             `json:"problems,omitempty"`
	Fields    []string             `json:"fields,omitempty"`
	// Events is a correlation rule's search for the events of the
	// rules it names; UsedBy are the correlation rules that name this
	// rule, by title.
	Events string   `json:"events,omitempty"`
	UsedBy []string `json:"used_by,omitempty"`
	// Search is the saved search's id while there is one;
	// SearchMissing says an enabled rule's saved search was deleted.
	Search string `json:"search,omitempty"`
	// SearchID is the saved search the rule runs as, or would.
	SearchID      string      `json:"search_id"`
	SearchOwner   string      `json:"search_owner,omitempty"`
	SearchMissing bool        `json:"search_missing,omitempty"`
	Running       bool        `json:"running"`
	NextRun       *time.Time  `json:"next_run,omitempty"`
	LastRun       *time.Time  `json:"last_run,omitempty"`
	LastCount     int         `json:"last_count"`
	LastError     string      `json:"last_error,omitempty"`
	LastFired     *time.Time  `json:"last_fired,omitempty"`
	Fired         int         `json:"fired"`
	Hits          int         `json:"hits"`
	RunsKept      int         `json:"runs_kept"`
	Runs          []saved.Run `json:"runs,omitempty"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// detectionView is a rule as the page shows it; all are every
// detection, or nil to read them here.
func (s *Server) detectionView(d detections.Detection, t sigma.Table, all []detections.Detection, searches map[string]saved.Search, states map[string]saved.State, full bool) detectionView {
	if all == nil && !d.IsBuiltin() {
		var err error
		if all, err = s.cfg.Detections.List(); err != nil {
			s.cfg.Logger.Warn("detections: the rules do not read", "err", err.Error())
		}
	}
	res := detections.Convert(d, t, all)
	v := detectionView{Detection: d, Effective: d.Effective(), Query: res.Query, Mapping: res.Mapping, Problems: res.Problems, Fields: res.Fields, Events: res.Events}
	for _, c := range all {
		if c.Names(d) {
			v.UsedBy = append(v.UsedBy, c.Title)
		}
	}
	if !full {
		v.YAML = ""
	}
	id := detections.SearchID(d.ID)
	v.SearchID = id
	sv, ok := searches[id]
	if !ok {
		v.SearchMissing = d.Enabled
		return v
	}
	v.Search, v.SearchOwner, v.Running = id, sv.Owner, s.scheduler.Running(id)
	// The actions are the saved search's, as they run; a webhook's URL
	// stays out.
	v.Actions = nil
	if sv.Alert != nil {
		for _, a := range sv.Alert.Actions {
			if a.Type == saved.ActionWebhook {
				a.URLSet, a.URL = a.URL != "", ""
			}
			v.Actions = append(v.Actions, a)
		}
	}
	if sv.Scheduled() {
		if c, err := saved.ParseCron(sv.Schedule.Cron); err == nil {
			v.NextRun = timePtr(c.Next(time.Now().In(sv.Schedule.Location())))
		}
	}
	if st, ok := states[id]; ok {
		v.LastRun, v.LastCount, v.LastError, v.LastFired = timePtr(st.LastRun), st.LastCount, st.LastError, timePtr(st.LastFired)
		v.RunsKept = len(st.Runs)
		for _, run := range st.Runs {
			if run.Fired {
				v.Fired++
			}
			v.Hits += run.Count
		}
		if full {
			v.Runs = st.Runs
		}
	}
	return v
}

func (s *Server) savedByID() (map[string]saved.Search, error) {
	all, err := s.cfg.Saved.List()
	if err != nil {
		return nil, err
	}
	out := make(map[string]saved.Search, len(all))
	for _, sv := range all {
		if sv.Detection != "" {
			out[sv.ID] = sv
		}
	}
	return out, nil
}

func (s *Server) handleDetections(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, false)
	if !ok {
		return
	}
	all, err := s.cfg.Detections.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t, err := s.cfg.Detections.Table()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	searches, err := s.savedByID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	states := s.scheduler.States()
	out := make([]detectionView, 0, len(all))
	for _, d := range all {
		out = append(out, s.detectionView(d, t, all, searches, states, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"detections": out, "can_edit": canWriteDetections(p), "levels": sigma.Levels, "severities": saved.Severities,
		"everies": detections.Everies, "defaults": map[string]any{"every": detections.DefaultEvery, "throttle_s": detections.DefaultThrottle, "throttle_fields": detections.DefaultThrottleFields},
		"max_rules": detections.MaxRules})
}

func (s *Server) handleDetection(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.detectionsOn(w, r, false); !ok {
		return
	}
	d, err := s.cfg.Detections.Get(r.PathValue("id"))
	if err != nil {
		writeDetectionError(w, err)
		return
	}
	t, err := s.cfg.Detections.Table()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	searches, err := s.savedByID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"detection": s.detectionView(d, t, nil, searches, s.scheduler.States(), true)})
}

func writeDetectionError(w http.ResponseWriter, err error) {
	var ve *detections.ValidationError
	var re *detections.RefusedError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.As(err, &re):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "refused", "problems": re.Problems})
	case errors.Is(err, detections.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	case errors.Is(err, detections.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// ---- the review: what an import would bring --------------------------------------

// previewRule is one document of what was dropped, picked, pasted or
// fetched, as the review screen shows it.
type previewRule struct {
	Source         string          `json:"source"`
	Line           int             `json:"line"`
	YAML           string          `json:"yaml,omitempty"`
	Error          string          `json:"error,omitempty"`
	Title          string          `json:"title,omitempty"`
	RuleID         string          `json:"rule_id,omitempty"`
	Level          string          `json:"level,omitempty"`
	Severity       string          `json:"severity,omitempty"`
	Status         string          `json:"status,omitempty"`
	Description    string          `json:"description,omitempty"`
	Logsource      sigma.Logsource `json:"logsource"`
	Attack         []string        `json:"attack,omitempty"`
	FalsePositives []string        `json:"falsepositives,omitempty"`
	Query          string          `json:"query,omitempty"`
	Mapping        string          `json:"mapping,omitempty"`
	Problems       []string        `json:"problems,omitempty"`
	// Correlation is a correlation rule's correlation in words, and
	// Events its search for the events of the rules it names.
	Correlation string `json:"correlation,omitempty"`
	Events      string `json:"events,omitempty"`
	// Existing is the detection that holds the rule already; Action is
	// new, replace or unchanged.
	Existing string `json:"existing,omitempty"`
	Action   string `json:"action,omitempty"`
}

type previewFile struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type previewRequest struct {
	// Files are rule files read by the browser (dropped, picked, a
	// folder's files); Text is pasted YAML; Zip is a zip file in base64;
	// URL is a raw rule or a zip to fetch.
	Files   []previewFile `json:"files"`
	Text    string        `json:"text"`
	Zip     string        `json:"zip"`
	ZipName string        `json:"zip_name"`
	URL     string        `json:"url"`
}

// Limits on what one review reads.
const (
	maxPreviewDocs    = 3000
	maxZipFiles       = 5000
	maxZipBytes       = 64 << 20
	maxFetchBytes     = 16 << 20
	maxPreviewBody    = 24 << 20
	detectionFetchFor = 30 * time.Second
)

func (s *Server) handlePreviewDetections(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.detectionsOn(w, r, true); !ok {
		return
	}
	var req previewRequest
	if !decodeUpTo(w, r, &req, maxPreviewBody) {
		return
	}
	var files []previewFile
	if strings.TrimSpace(req.Text) != "" {
		files = append(files, previewFile{Name: "pasted", Text: req.Text})
	}
	files = append(files, req.Files...)
	if req.Zip != "" {
		data, err := base64.StdEncoding.DecodeString(req.Zip)
		if err != nil {
			writeError(w, http.StatusBadRequest, "zip: not base64: "+err.Error())
			return
		}
		got, err := readRuleZip(data, firstNonEmpty(req.ZipName, "zip"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		files = append(files, got...)
	}
	if u := strings.TrimSpace(req.URL); u != "" {
		got, err := s.fetchRules(r.Context(), u)
		s.audit(r, "detection.preview", "", err, map[string]any{"url": redactURL(u)})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "kind": "fetch"})
			return
		}
		files = append(files, got...)
	}
	if len(files) == 0 {
		writeError(w, http.StatusBadRequest, "nothing to review: drop or pick rule files, paste a rule, or give a URL")
		return
	}
	rules, err := s.previewRules(files)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) previewRules(files []previewFile) ([]previewRule, error) {
	all, err := s.cfg.Detections.List()
	if err != nil {
		return nil, err
	}
	t, err := s.cfg.Detections.Table()
	if err != nil {
		return nil, err
	}
	out := []previewRule{}
	// The rules of the review as they would be stored, over the stored
	// ones, so a correlation rule finds the rules it names in the same
	// review or already imported.
	pool := slices.Clone(all)
	var as []detections.Detection
read:
	for _, f := range files {
		for _, d := range sigma.ReadFile(f.Text) {
			as = append(as, detections.Detection{})
			if len(out) >= maxPreviewDocs {
				out = append(out, previewRule{Source: f.Name, Line: d.Line, Error: fmt.Sprintf("more than %d rules in one review; import these first, then the rest", maxPreviewDocs)})
				break read
			}
			p := previewRule{Source: f.Name, Line: d.Line, Error: d.Err}
			if d.Rule == nil {
				out = append(out, p)
				continue
			}
			if len(d.Text) > detections.MaxRuleBytes {
				p.Error = fmt.Sprintf("the rule is larger than %d KiB", detections.MaxRuleBytes>>10)
				out = append(out, p)
				continue
			}
			r := d.Rule
			p.YAML, p.Title, p.RuleID, p.Level, p.Severity, p.Status, p.Description = d.Text, r.Title, r.ID, r.Level, sigma.Severity(r.Level), r.Status, r.Description
			p.Logsource, p.Attack, p.FalsePositives = r.Logsource, r.Attack(), r.FalsePositives
			p.Action = "new"
			// Not an id a stored rule can have.
			as[len(as)-1] = detections.Detection{ID: fmt.Sprintf(" review %d", len(as))}
			if ex, ok := detections.Find(all, r); ok {
				p.Existing = ex.ID
				p.Action = "replace"
				if ex.YAML == d.Text {
					p.Action = "unchanged"
				}
				as[len(as)-1] = ex
			}
			x := &as[len(as)-1]
			x.Name, x.RuleID, x.Title, x.Level, x.YAML, x.Correlation = r.Name, r.ID, r.Title, r.Level, d.Text, r.Correlation
			if r.Correlation != nil {
				p.Correlation = r.Correlation.Describe()
			}
			pool = replacedIn(pool, *x)
			out = append(out, p)
		}
	}
	for i := range out {
		if as[i].YAML == "" {
			continue
		}
		res := detections.Convert(as[i], t, pool)
		out[i].Query, out[i].Mapping, out[i].Problems, out[i].Events = res.Query, res.Mapping, res.Problems, res.Events
	}
	return out, nil
}

// replacedIn is all with d in place of the detection of its id, or
// added.
func replacedIn(all []detections.Detection, d detections.Detection) []detections.Detection {
	for i := range all {
		if all[i].ID == d.ID {
			all[i] = d
			return all
		}
	}
	return append(all, d)
}

func isRuleFile(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yml" || ext == ".yaml"
}

// readRuleZip reads the .yml and .yaml files of a zip, wherever they sit
// in it, skipping hidden files and a Mac's resource folders.
func readRuleZip(data []byte, name string) ([]previewFile, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: not a zip file: %v", name, err)
	}
	if len(zr.File) > maxZipFiles {
		return nil, fmt.Errorf("%s: more than %d files", name, maxZipFiles)
	}
	var out []previewFile
	var total uint64
	for _, f := range zr.File {
		base := path.Base(f.Name)
		if f.FileInfo().IsDir() || strings.HasPrefix(base, ".") || strings.Contains(f.Name, "__MACOSX/") || !isRuleFile(f.Name) {
			continue
		}
		if f.UncompressedSize64 > sigma.MaxFileBytes {
			out = append(out, previewFile{Name: name + ": " + f.Name, Text: ""})
			continue
		}
		total += f.UncompressedSize64
		if total > maxZipBytes {
			return nil, fmt.Errorf("%s: more than %d MiB of rules", name, maxZipBytes>>20)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %v", name, f.Name, err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, sigma.MaxFileBytes+1))
		rc.Close() // best effort: read only
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %v", name, f.Name, err)
		}
		out = append(out, previewFile{Name: name + ": " + f.Name, Text: string(b)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no .yml or .yaml file in it", name)
	}
	return out, nil
}

var githubBlobRe = regexp.MustCompile(`^https://github\.com/([^/]+)/([^/]+)/blob/(.+)$`)

// fetchRules fetches a raw rule or a zip of rules. A GitHub page of a
// file (github.com/.../blob/...) is fetched as its raw file.
func (s *Server) fetchRules(ctx context.Context, raw string) ([]previewFile, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("the URL must start with https:// (or http://)")
	}
	if m := githubBlobRe.FindStringSubmatch(raw); m != nil {
		raw = "https://raw.githubusercontent.com/" + m[1] + "/" + m[2] + "/" + m[3]
	}
	ctx, cancel := context.WithTimeout(ctx, detectionFetchFor)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "logline/"+s.cfg.Version)
	resp, err := lookup.SafeClient(egress.PurposeRules, s.fetchAllow, detectionFetchFor, "rules").Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %v", redactURL(raw), err)
	}
	defer resp.Body.Close() // best effort: read below
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching %s: the server answered %s", redactURL(raw), resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %v", redactURL(raw), err)
	}
	if len(data) > maxFetchBytes {
		return nil, fmt.Errorf("%s is larger than %d MiB", redactURL(raw), maxFetchBytes>>20)
	}
	name := path.Base(resp.Request.URL.Path)
	if name == "" || name == "/" || name == "." {
		name = resp.Request.URL.Host
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return readRuleZip(data, name)
	}
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/html") || bytes.HasPrefix(bytes.TrimSpace(bytes.ToLower(data[:min(len(data), 64)])), []byte("<!doctype html")) {
		return nil, fmt.Errorf("%s is a web page, not a rule; give the link to the raw file (on GitHub, the Raw button)", redactURL(raw))
	}
	return []previewFile{{Name: name, Text: string(data)}}, nil
}

// redactURL keeps a URL's scheme, host and path; a query may carry a
// token.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the URL"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// ---- import, change, delete -----------------------------------------------------

type importRequest struct {
	Rules  []detections.Rule `json:"rules"`
	Enable bool              `json:"enable"`
}

func (s *Server) handleImportDetections(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, true)
	if !ok {
		return
	}
	var req importRequest
	if !decodeUpTo(w, r, &req, maxPreviewBody) {
		return
	}
	if len(req.Rules) == 0 {
		writeError(w, http.StatusBadRequest, "no rules to import")
		return
	}
	if len(req.Rules) > maxPreviewDocs {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d rules in one import", maxPreviewDocs))
		return
	}
	res, err := s.cfg.Detections.Import(req.Rules, p.User.Name, "")
	counts := map[string]int{}
	for _, x := range res {
		counts[x.Action]++
	}
	if err == nil && req.Enable {
		// A rule that a correlation rule of this import names, and does
		// not say also alerts on its own (generate), is left off: the
		// correlation's search reads its events either way.
		got := map[string]detections.Detection{}
		for _, x := range res {
			if x.ID != "" {
				if d, gerr := s.cfg.Detections.Get(x.ID); gerr == nil {
					got[x.ID] = d
				}
			}
		}
		quiet := map[string]bool{}
		for _, c := range got {
			if c.Correlation == nil || c.Correlation.Generate {
				continue
			}
			for _, d := range got {
				if c.Names(d) {
					quiet[d.ID] = true
				}
			}
		}
		for i := range res {
			x := &res[i]
			if x.ID == "" || x.Enabled || x.Error != "" || quiet[x.ID] {
				continue
			}
			on := true
			if _, eerr := s.cfg.Detections.Update(x.ID, detections.Change{Enabled: &on}, p.User.Name); eerr != nil {
				x.Error = "imported, not enabled: " + eerr.Error()
				continue
			}
			x.Enabled = true
			counts["enabled"]++
		}
	}
	s.audit(r, "detection.import", "", err, map[string]any{"rules": len(req.Rules), "created": counts["created"], "replaced": counts["replaced"],
		"unchanged": counts["unchanged"], "failed": counts["failed"], "enabled": counts["enabled"]})
	if err != nil {
		writeDetectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": res})
}

func (s *Server) handleUpdateDetection(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var c detections.Change
	if !decode(w, r, &c) {
		return
	}
	if c.Actions != nil {
		if err := s.checkActions(saved.Search{Alert: &saved.Alert{Actions: *c.Actions}}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
	}
	d, err := s.cfg.Detections.Update(id, c, p.User.Name)
	event := "detection.update"
	if c.Enabled != nil && c.Settings == nil && c.Notes == nil && c.YAML == nil {
		event = map[bool]string{true: "detection.enable", false: "detection.disable"}[*c.Enabled]
	}
	details := map[string]any{"title": d.Title}
	if c.Settings != nil {
		details["settings"] = *c.Settings
	}
	if c.Enabled != nil {
		details["enabled"] = *c.Enabled
	}
	if c.Actions != nil {
		var dests []string
		for _, a := range *c.Actions {
			dests = append(dests, a.Type+":"+a.Destination)
		}
		details["actions"] = dests
	}
	s.audit(r, event, id, err, details)
	if err != nil {
		writeDetectionError(w, err)
		return
	}
	s.writeDetection(w, d)
}

func (s *Server) writeDetection(w http.ResponseWriter, d detections.Detection) {
	t, err := s.cfg.Detections.Table()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	searches, err := s.savedByID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"detection": s.detectionView(d, t, nil, searches, s.scheduler.States(), true)})
}

func (s *Server) handleDeleteDetection(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.detectionsOn(w, r, true); !ok {
		return
	}
	id := r.PathValue("id")
	d, gerr := s.cfg.Detections.Get(id)
	err := gerr
	if err == nil {
		err = s.cfg.Detections.Delete(id)
	}
	s.audit(r, "detection.delete", id, err, map[string]any{"title": d.Title})
	if err != nil {
		writeDetectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type bulkRequest struct {
	Action string   `json:"action"` // enable, disable, delete
	IDs    []string `json:"ids"`
}

type bulkResult struct {
	ID    string `json:"id"`
	Title string `json:"title,omitempty"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) handleBulkDetections(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, true)
	if !ok {
		return
	}
	var req bulkRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Action != "enable" && req.Action != "disable" && req.Action != "delete" {
		writeError(w, http.StatusBadRequest, "action: enable, disable or delete")
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > detections.MaxRules {
		writeError(w, http.StatusBadRequest, "ids: one or more detections")
		return
	}
	out := make([]bulkResult, 0, len(req.IDs))
	done := 0
	for _, id := range req.IDs {
		res := bulkResult{ID: id}
		d, err := s.cfg.Detections.Get(id)
		if err == nil {
			res.Title = d.Title
			switch req.Action {
			case "delete":
				err = s.cfg.Detections.Delete(id)
			default:
				on := req.Action == "enable"
				if d.Enabled != on {
					_, err = s.cfg.Detections.Update(id, detections.Change{Enabled: &on}, p.User.Name)
				}
			}
		}
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
			done++
		}
		out = append(out, res)
	}
	s.audit(r, "detection."+req.Action, strings.Join(req.IDs[:min(len(req.IDs), 20)], ","), nil, map[string]any{"count": len(req.IDs), "done": done})
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

// ---- testing against recent data ------------------------------------------------

type testRequest struct {
	IDs []string `json:"ids"`
	// YAML tests a rule that is not imported yet, with Settings.
	YAML     string               `json:"yaml"`
	Settings *detections.Settings `json:"settings"`
	// Hours is how far back: 1 to 720, 24 by default.
	Hours int `json:"hours"`
}

type testResult struct {
	ID        string           `json:"id,omitempty"`
	Title     string           `json:"title"`
	Query     string           `json:"query,omitempty"`
	Problems  []string         `json:"problems,omitempty"`
	Count     int              `json:"count"`
	Columns   []string         `json:"columns,omitempty"`
	Sample    []map[string]any `json:"sample,omitempty"`
	Error     string           `json:"error,omitempty"`
	ElapsedMS float64          `json:"elapsed_ms"`
}

// maxTestRules is how many rules one test runs, one after another.
const maxTestRules = 50

func (s *Server) handleTestDetections(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, true)
	if !ok {
		return
	}
	var req testRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Hours == 0 {
		req.Hours = 24
	}
	if req.Hours < 1 || req.Hours > 720 {
		writeError(w, http.StatusBadRequest, "hours: 1 to 720")
		return
	}
	if len(req.IDs) > maxTestRules {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d rules in one test", maxTestRules))
		return
	}
	t, err := s.cfg.Detections.Table()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type job struct {
		id  string
		d   detections.Detection
		err error
	}
	var todo []job
	for _, id := range req.IDs {
		d, err := s.cfg.Detections.Get(id)
		todo = append(todo, job{id: id, d: d, err: err})
	}
	if strings.TrimSpace(req.YAML) != "" {
		rule, text, err := detections.Parse(req.YAML)
		d := detections.Detection{YAML: text}
		if err == nil {
			d.Title, d.Level, d.Name, d.Correlation = rule.Title, rule.Level, rule.Name, rule.Correlation
			if req.Settings != nil {
				st := *req.Settings
				if err = st.Check(); err == nil {
					d.Settings = st
				}
			}
		}
		todo = append(todo, job{d: d, err: err})
	}
	if len(todo) == 0 {
		writeError(w, http.StatusBadRequest, "nothing to test: ids or yaml")
		return
	}
	all, err := s.cfg.Detections.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Timeout+2*time.Minute)
	defer cancel()
	earliest := fmt.Sprintf("-%dh", req.Hours)
	out := make([]testResult, 0, len(todo))
	total := 0
	for _, j := range todo {
		res := testResult{ID: j.id, Title: j.d.Title}
		if j.err != nil {
			res.Error = j.err.Error()
			out = append(out, res)
			continue
		}
		conv := detections.Convert(j.d, t, all)
		// A correlation rule is tested over every window of the range,
		// not only its schedule's last minutes: the count is of the
		// groups that crossed the threshold.
		query := conv.Query
		if conv.Test != "" {
			query = conv.Test
		}
		res.Query, res.Problems = query, conv.Problems
		if len(conv.Problems) == 0 {
			start := time.Now()
			count, err := s.runAs(ctx, r, p, query+" | stats count", earliest, "now", 1)
			if err == nil && count != nil && len(count.Rows) == 1 {
				res.Count = int(toInt(count.Rows[0]["count"]))
			}
			if err == nil && res.Count > 0 {
				var sample *SearchResponse
				sample, err = s.runAs(ctx, r, p, query, earliest, "now", 5)
				if err == nil {
					res.Columns, res.Sample = sample.Columns, sample.Rows
				}
			}
			if err != nil {
				res.Error = err.Error()
			}
			res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000
			total += res.Count
		}
		out = append(out, res)
	}
	s.audit(r, "detection.test", strings.Join(req.IDs[:min(len(req.IDs), 20)], ","), nil, map[string]any{"rules": len(todo), "hours": req.Hours, "matches": total})
	writeJSON(w, http.StatusOK, map[string]any{"results": out, "earliest": earliest})
}

// runAs runs a search as the caller, as a search job under the caps and
// the caller's index access, and waits for it.
func (s *Server) runAs(ctx context.Context, r *http.Request, p principal, query, earliest, latest string, limit int) (*SearchResponse, error) {
	req := SearchRequest{Query: query, Earliest: earliest, Latest: latest, Limit: limit}
	if _, err := s.normalizeSearch(&req, roleLimits(r).MaxEvents); err != nil {
		return nil, err
	}
	if err := s.checkQuota(ctx, p.User.Name, p.Access.SearchLimits); err != nil {
		return nil, err
	}
	owner := jobs.Owner{User: p.User.Name, Admin: p.can(auth.CapSearchesAdmin), Via: p.Via, IP: clientIP(r), RequestID: RequestID(r.Context()),
		SearchCap: p.Access.SearchLimits.Concurrent, JobsCap: p.Access.SearchLimits.Jobs, Indexes: p.Token.Indexes}
	j, err := s.jobs.Submit(owner, req.Query, req, time.Minute)
	if err != nil {
		return nil, err
	}
	defer s.jobs.Delete(j.ID)
	snap, ok := s.jobs.Wait(ctx, j.ID)
	if !ok {
		return nil, errors.New("the search job went away")
	}
	switch snap.State {
	case jobs.Done:
		return snap.Result.(*SearchResponse), nil
	case jobs.Failed:
		return nil, snap.Err
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("the search did not finish in time (%s)", snap.State)
	}
	return nil, errors.New("the search ended in state " + string(snap.State))
}

// ---- the logsource table -----------------------------------------------------------

type mappingRow struct {
	sigma.Mapping
	Origin string `json:"origin"` // builtin, own, replaces
}

func (s *Server) handleDetectionMapping(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, false)
	if !ok {
		return
	}
	own, err := s.cfg.Detections.OwnRows()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	builtin := map[string]bool{}
	for _, b := range sigma.Builtin() {
		builtin[b.Key()] = true
	}
	mine := map[string]bool{}
	for _, o := range own {
		mine[o.Key()] = true
	}
	var rows []mappingRow
	for _, m := range sigma.NewTable(own).Sorted() {
		origin := "builtin"
		if mine[m.Key()] {
			origin = "own"
			if builtin[m.Key()] {
				origin = "replaces"
			}
		}
		rows = append(rows, mappingRow{Mapping: m, Origin: origin})
	}
	if own == nil {
		own = []sigma.Mapping{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "own": own, "builtin": sigma.Builtin(), "can_edit": canWriteDetections(p)})
}

func (s *Server) handlePutDetectionMapping(w http.ResponseWriter, r *http.Request) {
	p, ok := s.detectionsOn(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Rows []sigma.Mapping `json:"rows"`
	}
	if !decode(w, r, &req) {
		return
	}
	err := s.cfg.Detections.SetOwnRows(req.Rows, p.User.Name)
	s.audit(r, "detection.mapping", "", err, map[string]any{"rows": len(req.Rows)})
	if err != nil {
		writeDetectionError(w, err)
		return
	}
	s.handleDetectionMapping(w, r)
}
