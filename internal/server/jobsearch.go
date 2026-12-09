// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
)

// POST /api/v1/jobs/{id}/search runs commands over a done job's result
// in the engine, without going back to ClickHouse: the result is the
// job's rows as they are, so a dashboard runs its base search once as a
// job and slices the result for each panel. The commands are a pipeline
// that starts with a pipe (`| stats count by status`); every command
// with an in-process form is allowed (docs/COMPATIBILITY.md, "In-process
// execution"). The job's rows are at most what its caps let through, so
// a base that returns raw events is cut at the event cap; a dashboard
// keeps to bases that end in a transforming command.

// JobSearchRequest is the body of POST /api/v1/jobs/{id}/search.
type JobSearchRequest struct {
	Query string `json:"query"`
}

func (s *Server) handleJobSearch(w http.ResponseWriter, r *http.Request) {
	jr, ok := s.readableJob(r, r.PathValue("id"))
	j := jr.Snapshot
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
		return
	}
	var req JobSearchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error(), "kind": "invalid"})
		return
	}
	req.Query = strings.TrimSpace(req.Query)
	if req.Query == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "query is empty", "kind": "invalid"})
		return
	}
	switch j.State {
	case jobs.Queued, jobs.Running:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the job is " + string(j.State) + "; its results are not ready", "kind": string(j.State), "job": jobView(j)})
		return
	case jobs.Cancelled:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the job was cancelled", "kind": "cancelled", "job": jobView(j)})
		return
	case jobs.Failed:
		status, body := searchErrorBody(j.Err)
		body["job"] = jobView(j)
		writeJSON(w, status, body)
		return
	}
	base, _ := j.Result.(*SearchResponse)
	if base == nil {
		writeJSON(w, http.StatusGone, map[string]any{"error": "the job's result expired; its record stays in the history", "kind": "expired"})
		return
	}
	if !s.mayRead(w, r, &jr, base) {
		return
	}
	if base.kept {
		// The rows are in ClickHouse: load them for the slice.
		k, err := s.kept.get(r.Context(), j.ID)
		if err == nil {
			var t *exec.Table
			if t, err = s.kept.table(r.Context(), k, base.keptShared); err == nil {
				b := *base
				b.Table = t
				base = &b
			}
		}
		if err != nil {
			writeError(w, http.StatusBadGateway, "reading the kept result: "+err.Error())
			return
		}
	}
	req0 := j.Request.(SearchRequest)
	loc, _ := timeZone(req0.TZ) // validated on submit
	start := time.Now()
	resp, err := s.searchJobResult(base, req.Query, loc)
	details := map[string]any{"query": req.Query, "job": j.ID, "in_process": true}
	if resp != nil {
		resp.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000
		details["count"] = len(resp.Rows)
		details["elapsed_ms"] = resp.ElapsedMS
		details["residual"] = resp.Residual
	}
	s.audit(r, "search", "", err, details)
	if err != nil {
		s.searchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// searchJobResult runs the commands over a job's result. The rows are
// copied first, since the steps change rows in place and the job keeps
// its result for the next caller.
func (s *Server) searchJobResult(base *SearchResponse, query string, loc *time.Location) (*SearchResponse, error) {
	pl, err := spl.Parse(query)
	if err != nil {
		return nil, err
	}
	if base.Table == nil {
		return nil, fmt.Errorf("the job's result cannot be searched")
	}
	env := &exec.Env{Now: time.Now(), Loc: loc, Earliest: base.Earliest, Latest: base.Latest}
	var steps []exec.Step
	for i, cmd := range pl.Commands {
		if sc, ok := cmd.(*spl.SearchCmd); ok && i == 0 && sc.Expr == nil && sc.Earliest == "" && sc.Latest == "" {
			continue // a bare leading search matches everything
		}
		step, err := exec.FromCommand(cmd, env)
		if err != nil {
			return nil, fmt.Errorf("command %d (%s) cannot run over a job's result: %v", i+1, cmd.Name(), err)
		}
		steps = append(steps, step)
	}
	table := &exec.Table{Columns: append([]string(nil), base.Table.Columns...), Rows: make([]exec.Row, len(base.Table.Rows))}
	for i, row := range base.Table.Rows {
		nr := make(exec.Row, len(row))
		for k, v := range row {
			nr[k] = v
		}
		table.Rows[i] = nr
	}
	var stages []search.Stage
	table, err = exec.RunTimed(table, steps, func(s exec.Step, rows int, d time.Duration) {
		stages = append(stages, search.NewStage("residual", s.Describe(), rows, d))
	})
	if err != nil {
		return nil, err
	}
	events := base.Events && !exec.Transforms(steps)
	limited, limitedBy := base.Limited, base.LimitedBy
	if cap := s.cfg.Limits.TableRows; !events && cap > 0 && len(table.Rows) > cap {
		limited, limitedBy = true, "rows"
		table.Rows = table.Rows[:cap]
	}
	resp := &SearchResponse{
		Query: base.Query + " " + query, Events: events, Columns: table.Columns, Count: len(table.Rows), Limited: limited, LimitedBy: limitedBy,
		Earliest: base.Earliest, Latest: base.Latest, SQL: base.SQL, Stages: stages, Table: table,
	}
	for _, st := range steps {
		resp.Residual = append(resp.Residual, st.Describe())
	}
	resp.Rows = make([]map[string]any, len(table.Rows))
	for i, row := range table.Rows {
		resp.Rows[i] = jsonRow(row)
	}
	return resp, nil
}
