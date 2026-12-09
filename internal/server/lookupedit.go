// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/lookup"
)

// What the Lookups page's table editor and "Try it" box need beyond the
// upload and the row edit (docs/LOOKUPS.md, "Settings, Lookups"): a
// whole-table replace guarded by the hash the editor read, a key looked
// up the way `lookup` matches it, and which searches use each lookup.

// replaceLookupIf stores t over the lookup only while it still has
// hash (lookup.Store.ReplaceIf): the editor's save when its columns
// changed. The upload's limits and checks have already run (Parse).
func (s *Server) replaceLookupIf(w http.ResponseWriter, r *http.Request, t *lookup.Table, hash, description string, definition json.RawMessage, by string) {
	m, err := s.cfg.Lookups.ReplaceIf(t, hash, by)
	if err == nil && description != "" {
		m, err = s.cfg.Lookups.Describe(t.Name, description, by)
	}
	if err == nil && len(definition) > 0 {
		m, err = s.defineLookup(t.Name, definition, by)
	}
	s.audit(r, "lookup.update", t.Name, err, map[string]any{"rows": len(t.Rows), "fields": t.Fields, "bytes": m.Bytes, "replace": "editor"})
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

// tryMaxKeys bounds the key fields one try may name.
const tryMaxKeys = 10

// handleTryLookup answers GET /api/lookups/{name}/try?field=&value=
// (the pair repeated for several key fields): the rows `lookup` would
// give for those key values now, matched with the lookup's definition
// (case, wildcard, CIDR, several matches, time-based against the
// present) by the same matcher the in-process lookup uses. Nothing is
// written and no search runs.
func (s *Server) handleTryLookup(w http.ResponseWriter, r *http.Request) {
	if !s.lookupsOn(w) {
		return
	}
	name, ok := lookupName(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	fields, values := q["field"], q["value"]
	if len(fields) == 0 || len(fields) != len(values) || len(fields) > tryMaxKeys {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name 1 to 10 key fields, each field= with its value=", "kind": "invalid"})
		return
	}
	t, err := s.cfg.Lookups.Read(name)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	for _, f := range fields {
		if t.Col(f) < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the lookup has no field " + f, "kind": "invalid"})
			return
		}
	}
	m, err := lookup.NewMatcher(t, t.Def, fields, func(v, format string) (float64, bool) {
		if format == "" {
			f, err := json.Number(strings.TrimSpace(v)).Float64()
			return f, err == nil
		}
		tm, ok := exec.Strptime(v, format, time.UTC)
		return float64(tm.UnixMilli()) / 1000, ok
	})
	if err != nil {
		writeLookupError(w, err)
		return
	}
	rows := m.Match(values, float64(time.Now().UnixMilli())/1000)
	if rows == nil {
		rows = [][]string{}
	}
	var def *lookup.Definition
	if t.Def != nil && !t.Def.IsZero() {
		def = t.Def
	}
	writeJSON(w, http.StatusOK, map[string]any{"fields": t.Fields, "keys": fields, "rows": rows, "definition": def})
}

// lookupUse is one place a lookup is used, as the list shows it: a saved
// search (or alert, or report) whose query names it, or a sourcetype
// whose automatic lookups do.
type lookupUse struct {
	Kind  string `json:"kind"` // "saved" or "sourcetype"
	ID    string `json:"id"`
	Title string `json:"title"`
	// Command is the command that names it: lookup, inputlookup,
	// outputlookup, or "automatic".
	Command string `json:"command"`
}

// lookupCmdRe finds the lookup commands of a query and the table each
// names: the command at the start, after a pipe or a subsearch's
// bracket, its options (key=value) skipped.
var lookupCmdRe = regexp.MustCompile(`(?i)(?:^|[|\[])\s*(lookup|inputlookup|outputlookup)\s+(?:[a-z_]+\s*=\s*(?:"[^"]*"|\S+)\s+)*"?([A-Za-z0-9_][A-Za-z0-9_.-]*)`)

// lookupsInQuery are the lookups a query names, each with the command
// that names it, the first time.
func lookupsInQuery(q string) map[string]string {
	out := map[string]string{}
	for _, m := range lookupCmdRe.FindAllStringSubmatch(q, -1) {
		name, err := lookup.CleanName(m[2])
		if err != nil {
			continue
		}
		if _, seen := out[name]; !seen {
			out[name] = strings.ToLower(m[1])
		}
	}
	return out
}

// lookupUses maps each lookup name to where it is used, among what p may
// see: the saved searches p sees, and the sourcetypes when p may read
// the inputs. Best effort: a store that cannot be read adds nothing, and
// a lookup named through a macro is not found.
func (s *Server) lookupUses(p principal) map[string][]lookupUse {
	uses := map[string][]lookupUse{}
	if s.cfg.Saved != nil {
		if all, err := s.cfg.Saved.List(); err == nil {
			for _, sv := range all {
				if sv.Query == "" || !canSeeSaved(p, sv) {
					continue
				}
				for name, cmd := range lookupsInQuery(sv.Query) {
					uses[name] = append(uses[name], lookupUse{Kind: "saved", ID: sv.ID, Title: sv.Title, Command: cmd})
				}
			}
		}
	}
	if s.cfg.Store != nil && p.can(auth.CapInputsRead) {
		if sts, err := s.cfg.Store.Sourcetypes(); err == nil {
			for _, st := range sts {
				if st.SearchTime == nil {
					continue
				}
				seen := map[string]bool{}
				for _, line := range st.SearchTime.Lookups {
					f := strings.Fields(line)
					if len(f) == 0 {
						continue
					}
					name, err := lookup.CleanName(f[0])
					if err != nil || seen[name] {
						continue
					}
					seen[name] = true
					uses[name] = append(uses[name], lookupUse{Kind: "sourcetype", ID: st.Name, Title: st.Name, Command: "automatic"})
				}
			}
		}
	}
	for _, list := range uses {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Kind != list[j].Kind {
				return list[i].Kind > list[j].Kind // sourcetypes (automatic) first
			}
			return strings.ToLower(list[i].Title) < strings.ToLower(list[j].Title)
		})
	}
	return uses
}
