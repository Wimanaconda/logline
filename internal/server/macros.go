// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- macros (docs/SEARCH.md, "Macros"; D131-6) ------------------------------------
// Everyone who may search reads and uses the macros; macros.write
// creates, changes and deletes them. A macro in use by a saved search or
// a dashboard is deleted only with force, which names the users.

func (s *Server) macrosOn(w http.ResponseWriter) bool {
	if s.cfg.Macros == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func (s *Server) handleMacros(w http.ResponseWriter, r *http.Request) {
	if !s.macrosOn(w) {
		return
	}
	all, err := s.cfg.Macros.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type view struct {
		macro.Macro
		ID string `json:"id"`
	}
	out := make([]view, len(all))
	for i, m := range all {
		out[i] = view{Macro: m, ID: m.ID()}
	}
	writeJSON(w, http.StatusOK, map[string]any{"macros": out})
}

func (s *Server) handlePutMacro(w http.ResponseWriter, r *http.Request) {
	if !s.macrosOn(w) {
		return
	}
	var req struct {
		macro.Macro
		UpdatedAt time.Time `json:"updated_at"`
	}
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	m := req.Macro
	if err := m.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	if id := r.PathValue("id"); id != m.ID() {
		writeError(w, http.StatusBadRequest, "the path names "+id+" but the body is "+m.ID()+"; a macro is known by its name and how many arguments it takes")
		return
	}
	saved, created, err := s.cfg.Macros.Put(m, p.User.Name, req.UpdatedAt)
	event := "macro.update"
	if created {
		event = "macro.create"
	}
	s.audit(r, event, m.ID(), err, map[string]any{"args": m.Args})
	var ve *macro.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, macro.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		writeJSON(w, status, map[string]any{"macro": saved, "id": saved.ID()})
	}
}

// macroUsers are the saved searches and dashboards whose queries call
// the macro id directly.
func (s *Server) macroUsers(id string) []string {
	var out []string
	if s.cfg.Saved != nil {
		if all, err := s.cfg.Saved.List(); err == nil {
			for _, sv := range all {
				if slices.Contains(macro.References(sv.Query), id) {
					out = append(out, "saved search "+sv.ID)
				}
			}
		}
	}
	if s.cfg.Dashboards != nil {
		if all, err := s.cfg.Dashboards.List(); err == nil {
			for _, d := range all {
				for _, q := range dashboardQueries(d) {
					if slices.Contains(macro.References(q), id) {
						out = append(out, "dashboard "+d.ID)
						break
					}
				}
			}
		}
	}
	return out
}

func (s *Server) handleDeleteMacro(w http.ResponseWriter, r *http.Request) {
	if !s.macrosOn(w) {
		return
	}
	id := r.PathValue("id")
	if _, err := s.cfg.Macros.Get(id); errors.Is(err, macro.ErrNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if users := s.macroUsers(id); len(users) > 0 && r.URL.Query().Get("force") == "" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the macro is used by " + strings.Join(users, ", ") + "; delete it with force to leave them failing", "kind": "in_use", "used_by": users})
		return
	}
	err := s.cfg.Macros.Delete(id)
	s.audit(r, "macro.delete", id, err, nil)
	switch {
	case errors.Is(err, macro.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// handleExpandMacros shows a query with its macros expanded, for the
// search page and the macro editor.
func (s *Server) handleExpandMacros(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query string `json:"query"`
	}
	if !decode(w, r, &req) {
		return
	}
	out, err := spl.Expand(req.Query)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "macro"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"expanded": out, "changed": out != req.Query})
}

// dashboardQueries are every query text of a dashboard: its inputs', its
// base searches' and its panels'.
func dashboardQueries(d dashboard.Dashboard) []string {
	var out []string
	for _, in := range d.Inputs {
		if in.Search != "" {
			out = append(out, in.Search)
		}
	}
	for _, b := range d.Searches {
		out = append(out, b.Query)
	}
	for _, p := range d.Panels {
		out = append(out, p.Query)
	}
	return out
}
