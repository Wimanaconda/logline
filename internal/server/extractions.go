// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// ---- field extractions (docs/EXTRACTIONS.md, #335) --------------------------------
// Everyone who may search reads the extractions and uses the extractor
// (detect, generate, preview, explain); fields.write saves, changes,
// turns off and deletes them. Offsets into sample events are in UTF-16
// code units on the wire, as the page's JavaScript counts them.

// Bounds on what the extractor's requests carry.
const (
	maxExtractBody = 8 << 20
)

func (s *Server) extractionsOn(w http.ResponseWriter) bool {
	if s.cfg.Extractions == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

// sourcetypeInfo is a sourcetype as the Field extractions page lists it:
// where its definition comes from and what its own search-time half
// holds, beside the extractions made here.
type sourcetypeInfo struct {
	Name   string `json:"name"`
	Origin string `json:"origin"` // builtin, library, custom, or none (events only)
	// Own counts the definition's own search-time pieces.
	OwnExtract    int      `json:"own_extract"`
	OwnAliases    int      `json:"own_aliases"`
	OwnCalculated int      `json:"own_calculated"`
	OwnFields     []string `json:"own_fields,omitempty"`
}

func (s *Server) handleExtractions(w http.ResponseWriter, r *http.Request) {
	if !s.extractionsOn(w) {
		return
	}
	all, err := s.cfg.Extractions.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := principalFrom(r.Context())
	var sts []sourcetypeInfo
	if s.cfg.Store != nil {
		if list, err := s.cfg.Store.Sourcetypes(); err == nil {
			for _, st := range list {
				info := sourcetypeInfo{Name: st.Name, Origin: "custom"}
				switch {
				case st.Builtin:
					info.Origin = "builtin"
				case st.Library != nil:
					info.Origin = "library"
				}
				if st.SearchTime != nil {
					info.OwnExtract, info.OwnAliases, info.OwnCalculated = len(st.SearchTime.Extract), len(st.SearchTime.Aliases), len(st.SearchTime.Calculated)
					info.OwnFields = st.SearchTime.Fields()
				}
				sts = append(sts, info)
			}
		}
	}
	var roles []string
	if s.cfg.Auth != nil {
		for _, d := range s.cfg.Auth.Roles() {
			roles = append(roles, string(d.Name))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"extractions": all, "sourcetypes": sts, "roles": roles, "methods": extract.Methods,
		"can_edit": p.can(auth.CapFieldsWrite), "can_history": p.can(auth.CapConfigHistory),
	})
}

func (s *Server) handleExtraction(w http.ResponseWriter, r *http.Request) {
	if !s.extractionsOn(w) {
		return
	}
	x, err := s.cfg.Extractions.Get(r.PathValue("id"))
	if errors.Is(err, extract.ErrNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"extraction": x, "search_time": x.SearchTime(), "explain": explainAll(x), "used_by": s.fieldUsers(x.FieldNames())})
}

func explainAll(x extract.Extraction) []extract.Explanation {
	var out []extract.Explanation
	for _, re := range x.Regexes() {
		out = append(out, extract.Explain(re))
	}
	return out
}

// checkRoles refuses roles that do not exist.
func (s *Server) checkRoles(roles []string) error {
	if s.cfg.Auth == nil {
		return nil
	}
	for _, r := range roles {
		if !s.cfg.Auth.RoleExists(auth.Role(r)) {
			return errors.New("there is no role " + r)
		}
	}
	return nil
}

func (s *Server) writeExtractionErr(w http.ResponseWriter, err error) {
	var ve *extract.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, extract.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	case errors.Is(err, extract.ErrExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "exists"})
	case errors.Is(err, extract.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) handleCreateExtraction(w http.ResponseWriter, r *http.Request) {
	if !s.extractionsOn(w) {
		return
	}
	var x extract.Extraction
	if !decode(w, r, &x) {
		return
	}
	if err := s.checkRoles(x.Roles); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	p, _ := principalFrom(r.Context())
	saved, err := s.cfg.Extractions.Create(x, p.User.Name)
	target := saved.ID
	if target == "" {
		target = x.ID
	}
	s.audit(r, "extraction.create", target, err, map[string]any{"sourcetype": x.Sourcetype, "method": x.Method, "fields": saved.FieldNames()})
	if err != nil {
		s.writeExtractionErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"extraction": saved})
}

func (s *Server) handleUpdateExtraction(w http.ResponseWriter, r *http.Request) {
	if !s.extractionsOn(w) {
		return
	}
	var req struct {
		extract.Extraction
		UpdatedAt time.Time `json:"updated_at"`
	}
	if !decode(w, r, &req) {
		return
	}
	x := req.Extraction
	x.ID = r.PathValue("id")
	if err := s.checkRoles(x.Roles); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	p, _ := principalFrom(r.Context())
	saved, err := s.cfg.Extractions.Update(x, p.User.Name, req.UpdatedAt)
	s.audit(r, "extraction.update", x.ID, err, map[string]any{"sourcetype": x.Sourcetype, "method": x.Method, "fields": saved.FieldNames()})
	if err != nil {
		s.writeExtractionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"extraction": saved})
}

func (s *Server) handleToggleExtraction(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.extractionsOn(w) {
			return
		}
		p, _ := principalFrom(r.Context())
		id := r.PathValue("id")
		x, err := s.cfg.Extractions.SetDisabled(id, disabled, p.User.Name)
		event := "extraction.enable"
		if disabled {
			event = "extraction.disable"
		}
		s.audit(r, event, id, err, nil)
		if err != nil {
			s.writeExtractionErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"extraction": x})
	}
}

// fieldUser is a saved search, detection or dashboard whose search
// names one of the fields.
type fieldUser struct {
	Kind   string   `json:"kind"`
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Fields []string `json:"fields"`
}

// fieldUsers are the saved searches (detections' included) and dashboards
// whose searches name one of the fields as a word.
func (s *Server) fieldUsers(fields []string) []fieldUser {
	if len(fields) == 0 {
		return []fieldUser{}
	}
	res := make([]*regexp.Regexp, len(fields))
	for i, f := range fields {
		res[i] = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])` + regexp.QuoteMeta(f) + `(?:$|[^A-Za-z0-9_])`)
	}
	named := func(texts ...string) []string {
		var out []string
		for i, re := range res {
			for _, t := range texts {
				if re.MatchString(t) {
					out = append(out, fields[i])
					break
				}
			}
		}
		return out
	}
	out := []fieldUser{}
	if s.cfg.Saved != nil {
		if all, err := s.cfg.Saved.List(); err == nil {
			for _, sv := range all {
				if f := named(sv.Query); len(f) > 0 {
					kind := "saved search"
					if sv.Detection != "" {
						kind = "detection"
					}
					out = append(out, fieldUser{Kind: kind, ID: sv.ID, Title: sv.Title, Fields: f})
				}
			}
		}
	}
	if s.cfg.Dashboards != nil {
		if all, err := s.cfg.Dashboards.List(); err == nil {
			for _, d := range all {
				if f := named(dashboardQueries(d)...); len(f) > 0 {
					out = append(out, fieldUser{Kind: "dashboard", ID: d.ID, Title: d.Title, Fields: f})
				}
			}
		}
	}
	return out
}

// handleDeleteExtraction removes one; with ?dry_run=1 it says what goes
// with it first: the fields, the searches and dashboards that name them,
// and whether the sourcetype or another extraction still gives each.
func (s *Server) handleDeleteExtraction(w http.ResponseWriter, r *http.Request) {
	if !s.extractionsOn(w) {
		return
	}
	id := r.PathValue("id")
	x, err := s.cfg.Extractions.Get(id)
	if err != nil {
		s.writeExtractionErr(w, err)
		return
	}
	if r.URL.Query().Get("dry_run") != "" {
		still := map[string][]string{}
		if all, err := s.cfg.Extractions.List(); err == nil {
			for _, o := range all {
				if o.ID == id || o.Sourcetype != x.Sourcetype || o.Disabled {
					continue
				}
				for _, f := range o.FieldNames() {
					if slices.Contains(x.FieldNames(), f) {
						still[f] = append(still[f], "extraction "+o.ID)
					}
				}
			}
		}
		if s.cfg.Store != nil {
			if st, err := s.cfg.Store.Sourcetype(x.Sourcetype); err == nil && st.SearchTime != nil {
				for _, f := range st.SearchTime.Fields() {
					if slices.Contains(x.FieldNames(), f) {
						still[f] = append(still[f], "the sourcetype "+x.Sourcetype)
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"extraction": x, "fields": x.FieldNames(), "used_by": s.fieldUsers(x.FieldNames()), "still_given": still})
		return
	}
	_, err = s.cfg.Extractions.Delete(id)
	s.audit(r, "extraction.delete", id, err, map[string]any{"sourcetype": x.Sourcetype, "fields": x.FieldNames()})
	if err != nil {
		s.writeExtractionErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- the extractor ------------------------------------------------------------------

// checkSamples bounds the samples a request carries.
func checkSamples(samples []string) string {
	if len(samples) == 0 {
		return "no sample events"
	}
	if len(samples) > extract.MaxSamples {
		return "at most 1000 sample events"
	}
	for _, s := range samples {
		if len(s) > extract.MaxSampleBytes {
			return "a sample event is longer than 32 KiB"
		}
	}
	return ""
}

// u16ToByte turns an offset in UTF-16 code units into one in bytes.
func u16ToByte(s string, n int) int {
	if n <= 0 {
		return 0
	}
	units := 0
	for i, r := range s {
		if units >= n {
			return i
		}
		units++
		if r >= 0x10000 {
			units++
		}
	}
	return len(s)
}

// byteToU16 turns an offset in bytes into one in UTF-16 code units.
func byteToU16(s string, b int) int {
	if b < 0 {
		return b
	}
	if b > len(s) {
		b = len(s)
	}
	units := 0
	for _, r := range s[:b] {
		units++
		if r >= 0x10000 {
			units++
		}
	}
	return units
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// examplesToBytes converts the examples' offsets in place.
func examplesToBytes(samples []string, list []extract.Example) {
	for i := range list {
		e := &list[i]
		if e.Event < 0 || e.Event >= len(samples) || isASCII(samples[e.Event]) {
			continue
		}
		e.Start, e.End = u16ToByte(samples[e.Event], e.Start), u16ToByte(samples[e.Event], e.End)
	}
}

func labelsToBytes(samples []string, fields []extract.FieldExamples) {
	for i := range fields {
		examplesToBytes(samples, fields[i].Examples)
		examplesToBytes(samples, fields[i].Wrong)
	}
}

func (s *Server) handleExtractDetect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Samples []string `json:"samples"`
	}
	if !decodeUpTo(w, r, &req, maxExtractBody) {
		return
	}
	if msg := checkSamples(req.Samples); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	writeJSON(w, http.StatusOK, extract.Detect(req.Samples))
}

func (s *Server) handleExtractGenerate(w http.ResponseWriter, r *http.Request) {
	var req extract.GenerateRequest
	if !decodeUpTo(w, r, &req, maxExtractBody) {
		return
	}
	if msg := checkSamples(req.Samples); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	labelsToBytes(req.Samples, req.Fields)
	res, err := extract.Generate(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleExtractPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Extraction   extract.Extraction `json:"extraction"`
		Samples      []string           `json:"samples"`
		Labels       *extract.Labels    `json:"labels"`
		EventsPerDay float64            `json:"events_per_day"`
	}
	if !decodeUpTo(w, r, &req, maxExtractBody) {
		return
	}
	if msg := checkSamples(req.Samples); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if req.Labels != nil {
		labelsToBytes(req.Samples, req.Labels.Fields)
	}
	res, err := extract.Preview(req.Extraction, req.Samples, req.Labels, req.EventsPerDay)
	if err != nil {
		var ve *extract.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Back to the page's offsets.
	for i := range res.Events {
		raw := req.Samples[i]
		if isASCII(raw) {
			continue
		}
		for k := range res.Events[i].Hits {
			h := &res.Events[i].Hits[k]
			if h.Start >= 0 {
				h.Start, h.End = byteToU16(raw, h.Start), byteToU16(raw, h.End)
			}
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// handleExtractExplain explains a regex in words with its warnings, and
// says when RE2 refuses it.
func (s *Server) handleExtractExplain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Regex string `json:"regex"`
	}
	if !decode(w, r, &req) {
		return
	}
	out := map[string]any{"explain": extract.Explain(req.Regex)}
	names, err := extract.GroupNames(req.Regex)
	if err != nil {
		out["error"] = err.Error()
	} else {
		out["fields"] = names
		if len(names) == 0 {
			out["error"] = "the regular expression has no named group: put (?<name>...) around each value to keep"
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- applying them ------------------------------------------------------------------

// rolesOf are the roles of the account a search runs as.
func (s *Server) rolesOf(user string) []string {
	if s.cfg.Auth == nil || user == "" {
		return nil
	}
	u, err := s.cfg.Auth.User(user)
	if err != nil {
		return nil
	}
	out := []string{string(u.Role)}
	for _, r := range u.Roles {
		out = append(out, string(r))
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// withExtractions adds the extractions a search of a's applies to the
// sourcetypes' search-time halves.
func (s *Server) withExtractions(sts []ingest.Sourcetype, a actor) []ingest.Sourcetype {
	if s.cfg.Extractions == nil {
		return sts
	}
	all, err := s.cfg.Extractions.List()
	if err != nil {
		s.cfg.Logger.Warn("searching without the field extractions", "err", err)
		return sts
	}
	if len(all) == 0 {
		return sts
	}
	var roles []string
	lazy := false
	return extract.Merge(sts, all, func(x *extract.Extraction) bool {
		if len(x.Roles) > 0 && !lazy {
			roles, lazy = s.rolesOf(a.user), true
		}
		return x.Applies(roles, a.system)
	})
}
