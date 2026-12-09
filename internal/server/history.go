// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"net/http"

	"github.com/Wimanaconda/logline/internal/history"
)

// ---- search history -----------------------------------------------------------
// An account's own searches from the search page (SearchRequest.History
// marks one), newest first; nobody else's are readable through the API.

func (s *Server) history(w http.ResponseWriter) bool {
	if s.cfg.History == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if !s.history(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	all, err := s.cfg.History.List(p.User.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"history": all})
}

func (s *Server) handleDeleteHistory(w http.ResponseWriter, r *http.Request) {
	if !s.history(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	err := s.cfg.History.Delete(p.User.Name, r.PathValue("id"))
	if errors.Is(err, history.ErrNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleClearHistory(w http.ResponseWriter, r *http.Request) {
	if !s.history(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	if err := s.cfg.History.Clear(p.User.Name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// recordHistory remembers a search that ran from the search page in
// the caller's history. A failure is logged, never the search's.
func (s *Server) recordHistory(r *http.Request, req SearchRequest, resp *SearchResponse) {
	p, _ := principalFrom(r.Context())
	s.recordHistoryFor(p.User.Name, RequestID(r.Context()), req, resp)
}

// recordHistoryFor remembers a search in an account's history when the
// request asked for it (history: true).
func (s *Server) recordHistoryFor(user, reqID string, req SearchRequest, resp *SearchResponse) {
	if !req.History || s.cfg.History == nil || user == "" {
		return
	}
	e := history.Entry{Query: req.Query, Earliest: req.Earliest, Latest: req.Latest, Count: resp.Count, Events: resp.Events, Limited: resp.Limited, ElapsedMS: resp.ElapsedMS}
	if _, err := s.cfg.History.Record(user, e); err != nil {
		s.cfg.Logger.Error("search history write failed", "request_id", reqID, "user", user, "err", err.Error())
	}
}
