// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// Group-wide upgrades from the Agents page (docs/AGENT.md, "Upgrading a
// group"; deploy/rollout.go has the rules).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/deploy"
)

// silentAfter is how long without a check-in makes an agent silent: three
// intervals, and at least five minutes (the page's rule).
func silentAfter(checkinS int) time.Duration {
	if checkinS <= 0 {
		checkinS = agent.DefaultCheckinSeconds
	}
	return max(3*time.Duration(checkinS)*time.Second, 5*time.Minute)
}

// handleStartRollout starts the upgrade of a group's agents to this
// engine's build (POST /api/agent-groups/{name}/upgrade, the options in
// the body).
func (s *Server) handleStartRollout(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var opt deploy.RolloutOptions
	if !decodeUpTo(w, r, &opt, 4096) {
		return
	}
	name := r.PathValue("name")
	builds := s.cfg.AgentBuilds.List()
	if len(builds) == 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "this engine carries no agent builds to upgrade to", "kind": "conflict"})
		return
	}
	version := builds[0].Version
	groups, err := s.cfg.Deploy.Groups()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	var group *deploy.Group
	for i := range groups {
		if groups[i].Name == name {
			group = &groups[i]
		}
	}
	if group == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such group", "kind": "not_found"})
		return
	}
	agents, err := s.cfg.Deploy.Agents()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	seen := s.lastCheckins(ctx)
	now := time.Now()
	var list []deploy.RolloutAgent
	for i := range agents {
		a := &agents[i]
		if !group.AppliesTo(a) || a.Refused() {
			continue
		}
		ra := deploy.RolloutAgent{ID: a.ID, Name: a.Name, From: a.Facts.Version}
		cfg, _, err := s.cfg.Deploy.ConfigFor(a)
		if err != nil {
			writeDeployError(w, err)
			return
		}
		b, ok := s.cfg.AgentBuilds.Find(a.Facts.OS, a.Facts.Arch)
		last := seen[a.ID].At
		switch {
		case a.Pin != "":
			ra.State, ra.Why = deploy.StepSkipped, "pinned to "+a.Pin
		case !ok:
			ra.State, ra.Why = deploy.StepSkipped, fmt.Sprintf("no build for %s/%s here", a.Facts.OS, a.Facts.Arch)
		case a.Facts.Version == b.Version:
			ra.State, ra.Why = deploy.StepSkipped, "already on "+b.Version
		case !agent.Older(a.Facts.Version, b.Version):
			ra.State, ra.Why = deploy.StepSkipped, "newer than "+b.Version
		case last.IsZero():
			ra.State, ra.Why = deploy.StepSkipped, "not seen yet"
		case now.Sub(last) > silentAfter(cfg.Settings.CheckinSeconds):
			ra.State, ra.Why = deploy.StepSkipped, "silent since "+last.UTC().Format(time.RFC3339)
		}
		list = append(list, ra)
	}
	if len(list) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "no agent matches the group " + name, "kind": "invalid"})
		return
	}
	p, _ := principalFrom(r.Context())
	ro, err := s.cfg.Deploy.StartRollout(name, version, list, opt, p.User.Name)
	s.audit(r, "agent.rollout.start", name, err, map[string]any{"version": version, "agents": len(list), "batch": ro.Options.Batch, "wait_s": ro.Options.WaitS,
		"health_s": ro.Options.HealthS, "require_events": ro.Options.RequireEvents})
	switch {
	case errors.Is(err, deploy.ErrRolloutRunning):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
		return
	case err != nil:
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rollout": ro})
}

// handleStopRollout stops a running group upgrade (POST
// /api/agent-rollouts/{id}/stop).
func (s *Server) handleStopRollout(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id := r.PathValue("id")
	p, _ := principalFrom(r.Context())
	ro, err := s.cfg.Deploy.StopRollout(id, p.User.Name)
	s.audit(r, "agent.rollout.stop", id, err, map[string]any{"group": ro.Group})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rollout": ro})
}

// rolloutUpgrade is the offer a rollout makes an agent: the build for its
// platform, when it is the rollout's version (an engine upgraded in the
// middle of a rollout offers nothing, and the rollout times out).
func (s *Server) rolloutUpgrade(a *deploy.Agent, version string) *agent.Upgrade {
	b, ok := s.cfg.AgentBuilds.Find(a.Facts.OS, a.Facts.Arch)
	if !ok || b.Version != version {
		return nil
	}
	return &agent.Upgrade{Version: b.Version, Path: agent.PathPrefix + "/builds/" + b.OS + "/" + b.Arch, SHA256: b.SHA256, Size: b.RawSize, Signature: b.Signature}
}
