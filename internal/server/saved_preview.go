// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
)

// ---- what an alert's actions would send (docs/ALERTS.md, "Tokens, modes and limits") ----

// savedPreviewRequest is what the preview renders: the search as the
// editor has it, or a saved one by id (whose webhook URLs fill a draft's
// empty ones), and optionally the rows to render it with; without rows
// the search runs now, as the caller.
type savedPreviewRequest struct {
	ID      string           `json:"id"`
	Search  *saved.Search    `json:"search"`
	Rows    []map[string]any `json:"rows"`
	Columns []string         `json:"columns"`
}

// MaxPreviewRows bounds the rows a preview request may bring.
const MaxPreviewRows = 10000

// handlePreviewSaved renders what each of an alert's actions would send
// over the search's rows, without sending anything (D390-8).
func (s *Server) handlePreviewSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	var req savedPreviewRequest
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	var sv saved.Search
	if req.ID != "" {
		stored, err := s.cfg.Saved.Get(req.ID)
		if err != nil || !canSeeSaved(p, stored) {
			writeError(w, http.StatusNotFound, saved.ErrNotFound.Error())
			return
		}
		sv = stored
		if req.Search != nil {
			sv = *req.Search
			sv.ID, sv.Owner, sv.Builtin = stored.ID, stored.Owner, stored.Builtin
			sv.Detection, sv.Attack, sv.Baseline, sv.Correlation = stored.Detection, stored.Attack, stored.Baseline, stored.Correlation
			saved.KeepURLs(&sv, stored)
		}
	} else {
		if req.Search == nil {
			writeError(w, http.StatusBadRequest, "send the search to preview, or the id of a saved one")
			return
		}
		sv = *req.Search
		sv.ID, sv.Builtin, sv.Detection, sv.Attack, sv.Baseline, sv.Correlation = "", false, "", nil, "", nil
		sv.Owner = p.User.Name
	}
	if strings.TrimSpace(sv.Title) == "" {
		sv.Title = "Preview"
	}
	if sv.Alert == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the search has no alert, so no actions to preview", "kind": "invalid"})
		return
	}
	if err := sv.Validate(); err != nil {
		writeSavedError(w, err)
		return
	}
	if len(req.Rows) > MaxPreviewRows {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d rows", MaxPreviewRows))
		return
	}
	var res saved.Result
	source := "rows"
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Timeout+30*time.Second)
	defer cancel()
	switch {
	case req.Rows != nil:
		res = saved.Result{Count: len(req.Rows), Columns: req.Columns, Rows: req.Rows}
		if res.Columns == nil {
			res.Columns = columnsOf(req.Rows)
		}
	case sv.Health != "":
		source = "check"
		var err error
		if res, err = s.scheduler.CheckResult(ctx, sv); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
	default:
		// The search runs as the caller, under the caller's index access,
		// queued like any other search; the actions never run.
		source = "run"
		pv := sv
		pv.Owner, pv.Builtin = p.User.Name, false
		var err error
		res, err = savedRunner{s}.RunSearch(ctx, pv, saved.Actor{User: p.User.Name, Via: "preview", IP: clientIP(r), RequestID: RequestID(r.Context())})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "the search did not run: " + err.Error(), "kind": "failure"})
			return
		}
	}
	notes := []string{}
	if !s.scheduler.Holds(sv, res) {
		notes = append(notes, "The condition does not hold over these rows, so a run now would not fire; the actions are shown as they would send if it did.")
	}
	if s.alertBaseURL() == "" {
		notes = append(notes, "No public URL is set (Settings, Authentication), so $alert.link$, $alert.page$ and $alert.item_link$ read as empty.")
	}
	if len(sv.Alert.ThrottleFields) > 0 {
		notes = append(notes, "The rows are grouped by "+strings.Join(sv.Alert.ThrottleFields, ", ")+" as a firing would, with no combination held by the throttle.")
	}
	shown := res.Rows
	if len(shown) > 5 {
		shown = shown[:5]
	}
	if shown == nil {
		shown = []map[string]any{}
	}
	warnings := sv.TokenWarnings()
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"source": source, "count": res.Count, "rows": len(res.Rows), "columns": res.Columns, "first_rows": shown,
		"actions": s.scheduler.Preview(sv, res, nil), "warnings": warnings, "notes": notes})
}

// columnsOf are the fields of rows, in the order first seen.
func columnsOf(rows []map[string]any) []string {
	cols := []string{}
	seen := map[string]bool{}
	for _, row := range rows {
		keys := make([]string, 0, len(row))
		for k := range row {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !seen[k] {
				seen[k] = true
				cols = append(cols, k)
			}
		}
	}
	return cols
}

// ---- the inbox's notice of a limit (D390-7) ---------------------------------------------

// ActionLimit files one inbox notice for a run whose actions' limits
// held sends back: an item of the alert's own, "limit=actions", which
// later runs that hit a limit count on, linking to the saved search.
func (k inboxSink) ActionLimit(ctx context.Context, sv saved.Search, run saved.Run, hits []saved.LimitHit) {
	in := k.s.cfg.Inbox
	if in == nil || sv.Alert == nil || len(hits) == 0 {
		return
	}
	sev := sv.Alert.Severity
	if inbox.SeverityRank(sev) < inbox.SeverityRank("medium") {
		sev = "medium"
	}
	var parts []string
	rows := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		mode := h.Mode
		if mode == "" {
			mode = saved.ModeOnce
		}
		parts = append(parts, fmt.Sprintf("action %d (%s) sent %d and held back %d at %s", h.Action, h.Type, h.Sent, h.Skipped, h.Limit))
		rows = append(rows, map[string]any{"limit": "actions", "action": fmt.Sprintf("%d %s", h.Action, h.Type), "mode": mode, "sent": h.Sent, "held_back": h.Skipped, "at": h.Limit})
	}
	msg := fmt.Sprintf("Action limits held back %d sends: %s. Check the search's rows before raising a limit.", run.Limited, strings.Join(parts, "; "))
	page := ""
	if k.s.scheduler != nil {
		page = k.s.scheduler.Page(sv)
	}
	if page != "" {
		msg += " " + page
	}
	host, _ := os.Hostname() // best effort: "" for a host without a name
	set, err := in.Settings()
	if err != nil {
		k.s.cfg.Logger.Warn("inbox: the settings do not read; using the defaults", "err", err.Error())
	}
	f := inbox.Firing{Source: inbox.SourceAlert, Rule: sv.ID, RuleTitle: sv.Title, Detection: sv.Detection, Attack: sv.Attack, Severity: sev, Message: msg,
		At: run.At, Via: run.Via, Host: host, Link: page, Columns: []string{"limit", "action", "mode", "sent", "held_back", "at"}, Rows: rows, Count: len(rows),
		GroupBy: []string{"limit"}, MaxOpen: set.MaxOpen}
	if _, err := in.Record(f); err != nil {
		k.s.cfg.Logger.Error("inbox: the action limit notice was not filed", "rule", sv.ID, "err", err.Error())
	}
}
