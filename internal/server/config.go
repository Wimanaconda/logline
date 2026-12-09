// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Wimanaconda/logline/internal/confgit"
)

// The configuration history (docs/CONFIG-HISTORY.md): the commits of
// config.git and the diff between them, for accounts with
// config.history. Writes are committed from auditAs, after the audit
// line of a successful configuration change.

// handleConfigLog is GET /api/config/log?n=&path=.
func (s *Server) handleConfigLog(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ConfGit == nil {
		writeError(w, http.StatusNotFound, "the configuration history is off")
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("n")) // best effort: a bad n= is the default
	entries, err := s.cfg.ConfGit.Log(r.Context(), n, r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"commits": entries, "status": s.cfg.ConfGit.Status()})
}

// handleConfigDiff is GET /api/config/diff?from=&to=&path=: the diff of
// one commit against its parent, or between two commits.
func (s *Server) handleConfigDiff(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ConfGit == nil {
		writeError(w, http.StatusNotFound, "the configuration history is off")
		return
	}
	q := r.URL.Query()
	from, to := q.Get("from"), q.Get("to")
	if from == "" {
		writeError(w, http.StatusBadRequest, "from= is required: a commit, with to= for a range")
		return
	}
	diff, err := s.cfg.ConfGit.Diff(r.Context(), from, to, q.Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": to, "path": q.Get("path"), "diff": diff})
}

// handleConfigRestore is POST /api/config/restore: put the
// configuration back as it was at a commit, whole or by path, after a
// dry run that says what would change.
func (s *Server) handleConfigRestore(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ConfGit == nil {
		writeError(w, http.StatusNotFound, "the configuration history is off")
		return
	}
	var req struct {
		Ref    string   `json:"ref"`
		Paths  []string `json:"paths"`
		Users  bool     `json:"users"`
		DryRun bool     `json:"dry_run"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Ref == "" {
		writeError(w, http.StatusBadRequest, "ref is required: the commit to go back to")
		return
	}
	p, _ := principalFrom(r.Context())
	stores := confgit.Stores{Inputs: s.cfg.Store, Dashboards: s.cfg.Dashboards, Auth: s.cfg.Auth, SSO: s.cfg.SSO, Saved: s.cfg.Saved, Mail: s.cfg.Mail, Egress: s.cfg.Egress, Deploy: s.cfg.Deploy, Lookups: s.cfg.Lookups, Macros: s.cfg.Macros, Extractions: s.cfg.Extractions}
	if s.cfg.Retention != nil {
		stores.Retention = s.cfg.Retention.Store
	}
	// A restored firewall.json goes through the self-check and the trial
	// of a change from the page.
	stores.Firewall = s.restoreFirewall(r)
	res, err := s.cfg.ConfGit.Restore(r.Context(), stores, confgit.RestoreOptions{Ref: req.Ref, Paths: req.Paths, Users: req.Users, DryRun: req.DryRun, Actor: p.User.Name})
	if !req.DryRun {
		target := req.Ref
		details := map[string]any{"paths": req.Paths, "users": req.Users}
		if res != nil {
			target = res.Short
			details["changes"] = len(res.Changes)
			details["note"] = res.Note()
		}
		s.audit(r, "config.restore", target, err, details)
		if err == nil {
			// The restore is a commit of its own, made now rather than by
			// the worker in a moment: the page lists the history right
			// after, and the answer should already be in it.
			s.cfg.ConfGit.Flush(r.Context()) // best effort: Flush logs a failure and the status file records it
			// A restored retention policy goes on the events table now,
			// not at the engine's next round.
			if res != nil && res.Retention && s.cfg.Retention != nil {
				s.cfg.Retention.Kick()
			}
		}
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleConfigRemote is GET /api/config/remote: the mirror's state.
func (s *Server) handleConfigRemote(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ConfGit == nil {
		writeError(w, http.StatusNotFound, "the configuration history is off")
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.ConfGit.Remote())
}

// handleSetConfigRemote is PUT /api/config/remote: point the mirror at
// a URL. An SSH server's host key must be confirmed: without
// accept_host_key the answer is 409 with the keys it presents.
func (s *Server) handleSetConfigRemote(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ConfGit == nil {
		writeError(w, http.StatusNotFound, "the configuration history is off")
		return
	}
	var req struct {
		URL           string `json:"url"`
		AcceptHostKey string `json:"accept_host_key"`
	}
	if !decode(w, r, &req) {
		return
	}
	st, err := s.cfg.ConfGit.SetRemote(r.Context(), req.URL, req.AcceptHostKey)
	var hk *confgit.HostKeyError
	if errors.As(err, &hk) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "host_key", "host": hk.Host, "keys": hk.Keys, "public_key": st.PublicKey})
		return
	}
	s.audit(r, "config.remote.update", req.URL, err, map[string]any{"host_key": st.HostKey, "pushed": st.Error == ""})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleDeleteConfigRemote is DELETE /api/config/remote.
func (s *Server) handleDeleteConfigRemote(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ConfGit == nil {
		writeError(w, http.StatusNotFound, "the configuration history is off")
		return
	}
	url := s.cfg.ConfGit.Remote().URL
	err := s.cfg.ConfGit.RemoveRemote(r.Context())
	s.audit(r, "config.remote.delete", url, err, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.ConfGit.Remote())
}

// commitConfig records a successful configuration change for the
// repository's worker, which commits it with the actor as the author
// and the request id in the message; a restore's note lists what it
// restored.
func (s *Server) commitConfig(a actor, event, target string, details map[string]any) {
	if s.cfg.ConfGit == nil || !confgit.IsConfigEvent(event) {
		return
	}
	note, _ := details["note"].(string)
	s.cfg.ConfGit.Enqueue(confgit.Change{Event: event, Target: target, Actor: a.user, Via: a.via, RequestID: a.reqID, Note: note})
}
