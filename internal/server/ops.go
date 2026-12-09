// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/ops"
	"github.com/Wimanaconda/logline/internal/retention"
)

// The steps the Settings pages run as root (docs/SETTINGS.md, "Steps
// through the helper"): the engine checks the fields, asks the helper,
// which starts the CLI's command as a job, and passes the job's output
// back as the page polls. The helper's refusal and the command's own
// words are what the page shows.

func (s *Server) opsClient() ops.Client { return ops.Client{Helper: s.helper()} }

// opsError answers a helper failure: 503 without the helper, 409 with
// its refusal, 502 otherwise.
func opsError(w http.ResponseWriter, err error) {
	var ref *ops.Refusal
	switch {
	case errors.Is(err, install.ErrNoHelper):
		writeError(w, http.StatusServiceUnavailable, "the root helper is not running on this host (logline-helper.service), so the steps that need root cannot run from this page; on a host logline install did not set up there is none")
	case errors.As(err, &ref):
		if ref.Message == "no such job" {
			writeError(w, http.StatusNotFound, ref.Message)
			return
		}
		writeError(w, http.StatusConflict, ref.Message)
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

// handleOps is GET /api/ops: the steps there are and the recent jobs.
func (s *Server) handleOps(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out := map[string]any{"ops": ops.All(), "available": true, "jobs": []*ops.Job{}}
	jobs, err := s.opsClient().List(ctx)
	switch {
	case errors.Is(err, install.ErrNoHelper):
		out["available"] = false
		out["error"] = "the root helper is not running on this host (logline-helper.service): the steps that need root cannot run from this page"
	case err != nil:
		out["error"] = err.Error()
	default:
		out["jobs"] = jobs
	}
	writeJSON(w, http.StatusOK, out)
}

// handleStartOp is POST /api/ops: {"op": "backup", "params": {...}}.
func (s *Server) handleStartOp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Op     string     `json:"op"`
		Params ops.Params `json:"params"`
	}
	if !decodeUpTo(w, r, &req, 64<<10) {
		return
	}
	op, ok := ops.Lookup(req.Op)
	if !ok {
		writeError(w, http.StatusNotFound, "no such step")
		return
	}
	if p, _ := principalFrom(r.Context()); !p.can(opCapability(op)) {
		c := string(opCapability(op))
		s.auditRefusal(r, "auth.forbidden", p.User.Name, p.Via, "the step "+op.Name+" requires the "+c+" capability")
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "the step " + op.Name + " requires the " + c + " capability", "kind": "forbidden", "capability": []string{c}})
		return
	}
	if req.Params == nil {
		req.Params = ops.Params{}
	}
	if err := op.Check(req.Params); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a := actorOf(r)
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	job, err := s.opsClient().Start(ctx, ops.Request{Op: op.Name, Params: req.Params, Actor: a.user, Via: a.via, RequestID: a.reqID})
	details := map[string]any{"params": op.Public(req.Params)}
	if job != nil {
		details["job"], details["command"] = job.ID, job.Command
	}
	// The start is audited here; the end by the job itself, as
	// ops.<step> with the command's outcome.
	s.audit(r, "ops.start", op.Name, err, details)
	if err != nil {
		opsError(w, err)
		return
	}
	// An upgrade or a rollback tells every signed-in session.
	s.noticeForOp(op.Name, req.Params, job, a)
	writeJSON(w, http.StatusAccepted, job)
}

// handleOp is GET /api/ops/{id}?offset=N: the job with its output from
// offset on.
func (s *Server) handleOp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !ops.ValidID(id) {
		writeError(w, http.StatusNotFound, "no such job")
		return
	}
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64) // best effort: no offset, or a bad one, reads from the start
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	job, err := s.opsClient().Status(ctx, id, offset)
	if err != nil {
		opsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// handleRetentionPreview is POST /api/retention/preview: what a policy
// (the body's, or the stored one without a body) removes, rule by rule
// (docs/RETENTION.md, "The preview").
func (s *Server) handleRetentionPreview(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Retention == nil || s.cfg.Client == nil {
		writeError(w, http.StatusNotFound, "retention is off")
		return
	}
	var req struct {
		Policy *retention.Policy `json:"policy"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	p := retention.Policy{}
	if req.Policy != nil {
		p = *req.Policy
	} else {
		stored, err := s.cfg.Retention.Store.Policy()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		p = stored
	}
	if err := p.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	table := "events"
	if loc, ok, err := install.LoadCluster(s.paths()); err == nil && ok {
		table = install.EventsTable(&loc)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	pv, err := retention.RunPreview(ctx, s.cfg.Client, s.cfg.Database, table, p)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pv)
}
