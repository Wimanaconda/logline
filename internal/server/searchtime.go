// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"sort"
	"time"

	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
)

// searchTime is the search-time half of the store's sourcetypes, with
// the field extractions the account a search runs as sees (extract.Merge),
// read on every search (two small documents) so that a saved change
// applies to the next search. A search runs without them, and the log
// says so, when the sourcetypes cannot be read.
func (s *Server) searchTime(a actor) []plan.SearchTimeDef {
	var sts []ingest.Sourcetype
	if s.cfg.Store != nil {
		var err error
		if sts, err = s.cfg.Store.Sourcetypes(); err != nil {
			s.cfg.Logger.Warn("searching without search-time fields", "err", err)
			return nil
		}
	}
	return search.SearchTimeDefs(s.withExtractions(sts, a))
}

// searchTimePreview is what the search-time half gives one event, for the
// workbench: the extractions and aliases in Go, the calculated fields
// through the eval engine over the event's fields with those added. The
// planner does the same in SQL when the event is searched.
func searchTimePreview(st *ingest.SearchTime, ev map[string]any) map[string]any {
	raw, _ := ev["_raw"].(string)
	out := st.Extracted(raw, ev)
	if len(st.Calculated) == 0 {
		return out
	}
	row := exec.Row{}
	for k, v := range ev {
		row[k] = v
	}
	for k, v := range out {
		row[k] = v
	}
	cols := make([]string, 0, len(row))
	for k := range row {
		cols = append(cols, k)
	}
	sort.Strings(cols)
	fields := make([]string, 0, len(st.Calculated))
	for f := range st.Calculated {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	var assigns []spl.Assign
	for _, f := range fields {
		a, err := ingest.ParseCalculated(f, st.Calculated[f])
		if err != nil {
			continue // cannot fail: Validate parsed the same expression
		}
		assigns = append(assigns, a)
	}
	ev2 := &exec.Eval{Assigns: assigns, Env: &exec.Env{Now: time.Now(), Loc: time.UTC}}
	res, err := ev2.Apply(&exec.Table{Columns: cols, Rows: []exec.Row{row}})
	if err != nil || len(res.Rows) != 1 {
		return out // best effort: an expression that fails on this event gives it no value
	}
	for _, f := range fields {
		if v, ok := res.Rows[0][f]; ok && v != nil {
			out[f] = v
		}
	}
	return out
}
