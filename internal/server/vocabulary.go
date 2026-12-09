// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/spl"
)

// GET /api/spl/vocabulary answers what the engine knows by name, for the
// search editor (docs/SEARCH.md, "The editor"): the commands the parser
// dispatches, the options each takes, the clause keywords, the eval
// functions and the aggregations the SQL compiler knows, and the
// pattern a percentile aggregation matches. The UI colours and
// completes from this answer rather than carrying a list of its own,
// so a command added to the engine turns on in the editor with no UI
// change. The answer is static for a build; the browser may keep it.
func (s *Server) handleVocabulary(w http.ResponseWriter, r *http.Request) {
	v := spl.Words()
	w.Header().Set("Cache-Control", "private, max-age=3600")
	writeJSON(w, http.StatusOK, map[string]any{
		"commands":     v.Commands,
		"options":      v.Options,
		"keywords":     v.Keywords,
		"functions":    chsql.EvalFunctions(),
		"aggregations": chsql.AggFunctions(),
		"percentiles":  chsql.PercentilePattern(),
	})
}
