// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"time"

	"github.com/Wimanaconda/logline/internal/retention"
)

// handleRetention is GET /api/retention: the policy, what the events
// table carries, and whether the two match (docs/RETENTION.md).
func (s *Server) handleRetention(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Retention == nil {
		writeError(w, http.StatusNotFound, "retention is off")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.cfg.Retention.Status(ctx))
}

// handlePutRetention is PUT /api/retention: the whole policy. It is
// saved, the engine's reconciler is kicked, and the answer says
// "applying": the ALTER can take minutes on a large table, and the page
// polls until the state settles.
func (s *Server) handlePutRetention(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Retention == nil {
		writeError(w, http.StatusNotFound, "retention is off")
		return
	}
	var p retention.Policy
	if !decode(w, r, &p) {
		return
	}
	before, err := s.cfg.Retention.Store.Policy()
	if err == nil {
		err = p.Validate()
	}
	if err == nil {
		err = s.cfg.Retention.Store.Replace(p)
	}
	s.audit(r, "retention.update", "", err, map[string]any{"policy": p.Normalized().Describe(), "before": before.Describe()})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cfg.Retention.Kick()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.cfg.Retention.Status(ctx))
}
