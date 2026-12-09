// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/limits"
)

// handleSettings answers what the engine runs with, for the Settings
// pages: the authentication policy, the search limits, where Vector's
// configuration lives, and the engine's own build and paths. Everything
// here is set from engine.env or the installer today; the pages show it
// and say where it is changed. It needs settings.write because the
// addresses and limits are an administrator's business.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}

	root := s.cfg.Root
	if root == "" {
		root = "/"
	}
	engine := map[string]any{"version": s.cfg.Version, "started": s.started, "uptime_s": int64(time.Since(s.started) / time.Second), "root": root}
	if s.cfg.Store != nil {
		engine["data_dir"] = s.cfg.Store.Dir
	}
	if s.cfg.StoreBackend != "" {
		engine["store"] = s.cfg.StoreBackend
	}
	engine["license"] = openLicense()
	out["engine"] = engine

	if a := s.cfg.Auth; a != nil {
		providers, enabled := 0, []any{}
		if s.cfg.SSO != nil {
			providers = len(s.cfg.SSO.Providers())
			for _, p := range s.cfg.SSO.Enabled() {
				enabled = append(enabled, p)
			}
		}
		out["auth"] = map[string]any{
			"session_ttl_s":       int64(a.SessionTTL / time.Second),
			"session_idle_s":      int64(a.SessionIdle / time.Second),
			"max_failures":        a.MaxFailures,
			"lockout_s":           int64(a.Lockout / time.Second),
			"min_password_length": auth.MinPasswordLength,
			"local":               true,
			// The SSO providers that are turned on, and how many exist;
			// /api/sso/providers has them in full.
			"providers":       enabled,
			"providers_total": providers,
		}
	}

	jobsPerUser := s.cfg.JobsPerUser
	if jobsPerUser <= 0 {
		jobsPerUser = jobs.PerUser
	}
	limitsOut := map[string]any{
		"search":        s.cfg.Limits,
		"max_events":    s.cfg.MaxEvents,
		"timeout_s":     int64(s.cfg.Timeout / time.Second),
		"jobs_per_user": jobsPerUser,
	}
	// The variables the page may override and the overrides set, from
	// engine.local.env (D135-2); the derived values are the rest.
	vars := []map[string]string{}
	for _, kv := range s.cfg.Limits.WithDefaults(limits.Defaults()).Env() {
		vars = append(vars, map[string]string{"name": kv[0], "value": kv[1]})
	}
	limitsOut["variables"] = vars
	if over, err := install.LimitOverrides(s.paths()); err == nil {
		limitsOut["overrides"] = over
	}
	out["limits"] = limitsOut

	if v := s.cfg.Vector; v != nil {
		metrics := v.Render.MetricsAddress
		if metrics == "" {
			metrics = ingest.DefaultMetricsAddress
		}
		out["vector"] = map[string]any{
			"config_dir":   v.Render.ConfigDir,
			"out_dir":      v.OutDir,
			"data_dir":     v.Render.DataDir,
			"api":          v.Render.APIAddress,
			"metrics":      metrics,
			"buffer_bytes": v.Render.BufferBytes,
			"clickhouse":   v.Render.ClickHouseEndpoint,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handlePutLimits takes the Search limits page's overrides, by variable
// name ("" clears one, back to the derived value), and hands them to the
// root helper, which writes engine.local.env and runs logline tune: the
// engine restarts with them (D135-2).
func (s *Server) handlePutLimits(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Overrides map[string]string `json:"overrides"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Overrides) == 0 {
		writeError(w, http.StatusBadRequest, "no overrides given")
		return
	}
	if err := install.ValidateLimitOverrides(req.Overrides); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out, err := s.helper().Tune(ctx, req.Overrides)
	s.audit(r, "settings.limits", "search", err, map[string]any{"overrides": req.Overrides})
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, install.ErrNoHelper) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "message": out})
}
