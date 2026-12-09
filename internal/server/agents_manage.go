// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// Managing the fleet from the Agents page (docs/AGENT.md, "Managing
// agents", "Configurations"; D310-2 to D310-6): lifecycle actions on one
// agent or every agent a filter matches, each a job; the versioned
// configurations the builder writes, checked and rendered as the agents
// take them, with a diff against what a group runs; and their staged
// rollouts to groups.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/textdiff"
)

// registerFleetRoutes adds the fleet view's and the management's
// endpoints.
func (s *Server) registerFleetRoutes() {
	read, write := needs(auth.CapAgentsRead, auth.CapAgentsWrite), needs(auth.CapAgentsWrite)
	s.mux.HandleFunc("GET /api/agent-fleet", s.require(read, s.handleFleet))
	s.mux.HandleFunc("GET /api/agents/{id}", s.require(read, s.handleAgentDetail))
	s.mux.HandleFunc("GET /api/agents/{id}/history", s.require(read, s.handleAgentHistory))
	s.mux.HandleFunc("GET /api/agent-filters", s.require(read, s.handleAgentFilters))
	s.mux.HandleFunc("PUT /api/agent-filters/{name}", s.require(write, s.handlePutAgentFilter))
	s.mux.HandleFunc("DELETE /api/agent-filters/{name}", s.require(write, s.handleDeleteAgentFilter))
	s.mux.HandleFunc("POST /api/agent-actions", s.require(write, s.handleStartAgentJob))
	s.mux.HandleFunc("GET /api/agent-actions", s.require(read, s.handleAgentJobs))
	s.mux.HandleFunc("GET /api/agent-actions/{id}", s.require(read, s.handleAgentJob))
	s.mux.HandleFunc("POST /api/agent-actions/{id}/cancel", s.require(write, s.handleCancelAgentJob))
	s.mux.HandleFunc("GET /api/agent-configs", s.require(read, s.handleAgentConfigs))
	s.mux.HandleFunc("POST /api/agent-configs/check", s.require(read, s.handleCheckAgentConfig))
	s.mux.HandleFunc("GET /api/agent-configs/{name}", s.require(read, s.handleAgentConfig))
	s.mux.HandleFunc("PUT /api/agent-configs/{name}", s.require(write, s.handlePutAgentConfig))
	s.mux.HandleFunc("DELETE /api/agent-configs/{name}", s.require(write, s.handleDeleteAgentConfig))
	s.mux.HandleFunc("POST /api/agent-configs/{name}/diff", s.require(read, s.handleAgentConfigDiff))
	s.mux.HandleFunc("POST /api/agent-groups/{group}/configs/{config}", s.require(write, s.handleDeployAgentConfig))
	s.mux.HandleFunc("DELETE /api/agent-groups/{group}/configs/{config}", s.require(write, s.handleUnassignAgentConfig))
	s.mux.HandleFunc("GET /api/agent-config-rollouts", s.require(read, s.handleAgentConfigRollouts))
	s.mux.HandleFunc("POST /api/agent-config-rollouts/{id}/{action}", s.require(write, s.handleAgentConfigRolloutAction))
}

// ---- jobs ----------------------------------------------------------------------

// selection is how a job's agents are picked: by id, or every agent a
// filter matches (all of them across every page, D310-1), less some.
type selection struct {
	IDs    []string          `json:"ids"`
	Filter map[string]string `json:"filter"`
	Except []string          `json:"except"`
}

// resolve answers the agents' ids and the words for how they were picked.
func (s *Server) resolveSelection(ctx context.Context, sel selection) ([]string, string, error) {
	if sel.Filter == nil {
		switch len(sel.IDs) {
		case 0:
			return nil, "", &deploy.ValidationError{Msg: "no collectors selected"}
		case 1:
			return sel.IDs, "1 collector", nil
		}
		return sel.IDs, fmt.Sprintf("%d collectors picked", len(sel.IDs)), nil
	}
	q, err := parseFleetQuery(func(k string) string { return sel.Filter[k] })
	if err != nil {
		return nil, "", &deploy.ValidationError{Msg: err.Error()}
	}
	_, matching, err := s.selectFleet(ctx, q)
	if err != nil {
		return nil, "", err
	}
	var ids []string
	for _, r := range matching {
		if !slices.Contains(sel.Except, r.ID) {
			ids = append(ids, r.ID)
		}
	}
	var words []string
	for _, k := range []string{"q", "status", "os", "version", "group", "tag"} {
		if v := sel.Filter[k]; v != "" {
			words = append(words, k+"="+v)
		}
	}
	desc := "every collector"
	if len(words) > 0 {
		desc = "every collector matching " + strings.Join(words, " ")
	}
	if len(sel.Except) > 0 {
		desc += fmt.Sprintf(", less %d", len(sel.Except))
	}
	return ids, fmt.Sprintf("%s (%d)", desc, len(ids)), nil
}

// handleStartAgentJob asks an action of agents (POST /api/agent-actions):
// {"action", "args", "ids" | "filter" with "except", "preview"}. A
// preview answers what each would come to without doing anything.
func (s *Server) handleStartAgentJob(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Action  string            `json:"action"`
		Args    map[string]string `json:"args"`
		Preview bool              `json:"preview"`
		selection
	}
	if !decodeUpTo(w, r, &req, 4<<20) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	ids, desc, err := s.resolveSelection(ctx, req.selection)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	if req.Preview {
		counts, notable, err := s.cfg.Deploy.PreviewJob(req.Action, req.Args, ids, s.jobEnv())
		if err != nil {
			writeDeployError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"preview": map[string]any{"counts": counts, "notable": nonNilAny(notable), "agents": len(ids), "selection": desc}})
		return
	}
	p, _ := principalFrom(r.Context())
	job, err := s.cfg.Deploy.StartJob(req.Action, req.Args, ids, desc, s.jobEnv(), p.User.Name)
	details := map[string]any{"agents": len(ids), "selection": desc, "args": req.Args}
	if len(ids) <= 20 {
		details["ids"] = ids
	}
	if err == nil {
		details["counts"] = job.Counts
	}
	s.audit(r, "agent.action."+req.Action, job.ID, err, details)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	if req.Action == deploy.JobForget {
		st := s.agents()
		st.mu.Lock()
		for _, ja := range job.Agents {
			if ja.State == deploy.JADone {
				delete(st.seen, ja.ID)
			}
		}
		st.mu.Unlock()
	}
	writeJSON(w, http.StatusCreated, map[string]any{"job": jobPage(job, 0, 100, "")})
}

// jobPage is a job with a page of its agents, those of a state when one
// is asked.
func jobPage(j deploy.Job, offset, limit int, state string) map[string]any {
	list := j.Agents
	if state != "" {
		list = nil
		for _, a := range j.Agents {
			if a.State == state {
				list = append(list, a)
			}
		}
	}
	total := len(list)
	offset = max(0, min(offset, total))
	page := list[offset:min(offset+limit, total)]
	out := map[string]any{"id": j.ID, "kind": j.Kind, "args": j.Args, "by": j.By, "selection": j.Selection, "created": j.Created,
		"state": j.State, "counts": j.Counts, "total": len(j.Agents), "agents": nonNilAny(page), "agents_total": total, "offset": offset}
	if !j.Ended.IsZero() {
		out["ended"] = j.Ended
	}
	return out
}

// handleAgentJobs lists the jobs, without their agents.
func (s *Server) handleAgentJobs(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	jobs, err := s.cfg.Deploy.Jobs()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(jobs))
	for _, j := range jobs {
		jp := jobPage(j, 0, 0, "")
		delete(jp, "agents")
		out = append(out, jp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

// handleAgentJob is one job with a page of its agents
// (?offset&limit&state).
func (s *Server) handleAgentJob(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	j, err := s.cfg.Deploy.Job(r.PathValue("id"))
	if err != nil {
		writeDeployError(w, err)
		return
	}
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset")) // best effort: the first page
	limit, _ := strconv.Atoi(q.Get("limit"))   // best effort: the default
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": jobPage(j, offset, limit, q.Get("state"))})
}

func (s *Server) handleCancelAgentJob(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id := r.PathValue("id")
	p, _ := principalFrom(r.Context())
	j, err := s.cfg.Deploy.CancelJob(id, p.User.Name)
	s.audit(r, "agent.job.cancel", id, err, map[string]any{"kind": j.Kind})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": jobPage(j, 0, 100, "")})
}

// ---- what a check-in shows -------------------------------------------------------

// noteCheckinEvents keeps in an agent's history what changed at a
// check-in: its version, a configuration it went back from, its reading
// stopped or started, a new configuration taken.
func (s *Server) noteCheckinEvents(id string, had bool, prev, cur fleetStatus, expected string) {
	var ev []deploy.HistoryEntry
	now := time.Now()
	switch {
	case !had:
		// The engine has just started, or the agent is new: what it
		// was before is not known here.
		return
	case prev.Version != cur.Version && prev.Version != "":
		ev = append(ev, deploy.HistoryEntry{At: now, What: "version", State: deploy.JADone, Message: "now runs " + cur.Version + " (was " + prev.Version + ")"})
	}
	if cur.RolledBack != "" && cur.RolledBack != prev.RolledBack {
		ev = append(ev, deploy.HistoryEntry{At: now, What: "configuration rolled back", State: deploy.JAFailed, Message: "went back from " + short(cur.RolledBack) + ": " + cur.ConfigError})
	}
	if cur.Collection != prev.Collection {
		what := "reading started"
		if cur.Collection == "stopped" {
			what = "reading stopped"
		}
		ev = append(ev, deploy.HistoryEntry{At: now, What: what, State: deploy.JADone})
	}
	if cur.Reported != prev.Reported && cur.Reported == expected && cur.Reported != "" {
		ev = append(ev, deploy.HistoryEntry{At: now, What: "configuration taken", State: deploy.JADone, Message: "runs " + short(cur.Reported)})
	}
	if len(ev) > 0 {
		s.cfg.Deploy.Record(id, ev...)
	}
}

// auditRolloutsEnded audits the configuration rollouts a check-in or a
// look at the page ended, as the engine's own doing, so the change to
// their groups is a commit of its own in the configuration history.
func (s *Server) auditRolloutsEnded(ended []deploy.ConfigRollout) {
	for _, ro := range ended {
		event := "agent.config.rollout.done"
		if ro.State != deploy.CRDone {
			event = "agent.config.rollout.halted"
		}
		s.auditAs(actor{user: "logline", via: "system"}, event, ro.ID, nil,
			map[string]any{"group": ro.Group, "config": ro.Config, "from": ro.From, "to": ro.To, "state": ro.State, "why": ro.Why, "failures": ro.Failures})
	}
}

// ---- configurations ----------------------------------------------------------------

// configSummary is a configuration as the list shows it.
type configSummary struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Latest      int                    `json:"latest"`
	Versions    int                    `json:"versions"`
	Inputs      int                    `json:"inputs"`
	Updated     time.Time              `json:"updated"`
	UpdatedBy   string                 `json:"updated_by,omitempty"`
	Groups      []deploy.ConfigRef     `json:"groups"` // Name is the group's here
	Rollouts    []deploy.ConfigRollout `json:"rollouts,omitempty"`
}

func configSummaries(configs []deploy.Configuration, groups []deploy.Group, rolls []deploy.ConfigRollout) []configSummary {
	out := make([]configSummary, 0, len(configs))
	for _, c := range configs {
		cs := configSummary{Name: c.Name, Description: c.Description, Versions: len(c.Versions), Updated: c.Updated, UpdatedBy: c.UpdatedBy, Groups: []deploy.ConfigRef{}}
		if l := c.Latest(); l != nil {
			cs.Latest, cs.Inputs = l.Version, len(l.Inputs)
		}
		for _, g := range groups {
			for _, ref := range g.Configs {
				if ref.Name == c.Name {
					cs.Groups = append(cs.Groups, deploy.ConfigRef{Name: g.Name, Version: ref.Version})
				}
			}
		}
		for _, ro := range rolls {
			if ro.Config == c.Name && (ro.State == deploy.CRRunning || ro.State == deploy.CRPaused) {
				ro.Agents = nil
				cs.Rollouts = append(cs.Rollouts, ro)
			}
		}
		out = append(out, cs)
	}
	return out
}

func (s *Server) handleAgentConfigs(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	configs, err := s.cfg.Deploy.Configs()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	groups, err := s.cfg.Deploy.Groups()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	rolls, ended, err := s.cfg.Deploy.ConfigRollouts()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	s.auditRolloutsEnded(ended)
	writeJSON(w, http.StatusOK, map[string]any{"configs": configSummaries(configs, groups, rolls), "encodings": agent.Encodings})
}

// handleAgentConfig is one configuration with its versions and where it
// runs.
func (s *Server) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	c, err := s.cfg.Deploy.Config(r.PathValue("name"))
	if err != nil {
		writeDeployError(w, err)
		return
	}
	groups, err := s.cfg.Deploy.Groups()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	rolls, _, err := s.cfg.Deploy.ConfigRollouts()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	sum := configSummaries([]deploy.Configuration{c}, groups, rolls)[0]
	var mine []deploy.ConfigRollout
	for _, ro := range rolls {
		if ro.Config == c.Name {
			mine = append(mine, ro)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": c, "groups": sum.Groups, "rollouts": nonNilAny(mine)})
}

// handleCheckAgentConfig checks a configuration as the builder has it
// (POST /api/agent-configs/check, {"name", "inputs"}): every problem by
// input and field, the inputs as an agent runs them, and what agents of
// an older version would not take.
func (s *Server) handleCheckAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Name   string        `json:"name"`
		Inputs []agent.Input `json:"inputs"`
	}
	if !decodeUpTo(w, r, &req, 1<<20) {
		return
	}
	name := req.Name
	if name == "" {
		name = "<name>"
	}
	problems := deploy.CheckInputs(req.Inputs)
	rendered := deploy.Render(name, req.Inputs)
	var notes []string
	for _, in := range req.Inputs {
		if in.Encoding != "" {
			notes = append(notes, fmt.Sprintf("input %s names an encoding: agents before 1.3 read it as UTF-8", in.ID))
		}
		if in.Type == agent.InputJournald {
			notes = append(notes, fmt.Sprintf("input %s reads the journal: agents on Windows and macOS leave it out", in.ID))
		}
		if in.Type == agent.InputWinEventLog {
			notes = append(notes, fmt.Sprintf("input %s reads Windows event logs: agents on Linux and macOS leave it out", in.ID))
		}
	}
	pretty, _ := json.MarshalIndent(map[string]any{"inputs": rendered}, "", "  ") // cannot fail: plain data
	writeJSON(w, http.StatusOK, map[string]any{"problems": problems, "rendered": string(pretty), "notes": nonNilStrings(notes), "ok": len(problems) == 0})
}

// handlePutAgentConfig saves a configuration as its next version (PUT
// /api/agent-configs/{name}, {"description", "inputs", "note", "base"}).
func (s *Server) handlePutAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Description string        `json:"description"`
		Inputs      []agent.Input `json:"inputs"`
		Note        string        `json:"note"`
		Base        int           `json:"base"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error(), "kind": "invalid"})
		return
	}
	name := r.PathValue("name")
	p, _ := principalFrom(r.Context())
	c, v, err := s.cfg.Deploy.SaveConfig(name, req.Description, req.Inputs, req.Note, req.Base, p.User.Name)
	s.audit(r, "agent.config.update", name, err, map[string]any{"version": v.Version, "inputs": len(req.Inputs), "base": req.Base})
	if errors.Is(err, deploy.ErrStale) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
		return
	}
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": c, "version": v})
}

func (s *Server) handleDeleteAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	name := r.PathValue("name")
	err := s.cfg.Deploy.DeleteConfig(name)
	s.audit(r, "agent.config.delete", name, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAgentConfigDiff compares two states of a configuration, as an
// agent runs them (POST /api/agent-configs/{name}/diff): the version a
// group runs, or a version by number, against another version or the
// builder's inputs. {"group" | "from", "to" | "inputs"}.
func (s *Server) handleAgentConfigDiff(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Group  string        `json:"group"`
		From   int           `json:"from"`
		To     int           `json:"to"`
		Inputs []agent.Input `json:"inputs"`
	}
	if !decodeUpTo(w, r, &req, 1<<20) {
		return
	}
	name := r.PathValue("name")
	c, err := s.cfg.Deploy.Config(name)
	if err != nil && !errors.Is(err, deploy.ErrNotFound) {
		writeDeployError(w, err)
		return
	}
	from, fromLabel := req.From, ""
	if req.Group != "" {
		groups, err := s.cfg.Deploy.Groups()
		if err != nil {
			writeDeployError(w, err)
			return
		}
		from, fromLabel = 0, "nothing deployed to "+req.Group
		for _, g := range groups {
			if g.Name != req.Group {
				continue
			}
			for _, ref := range g.Configs {
				if ref.Name == name && ref.Version > 0 {
					from, fromLabel = ref.Version, fmt.Sprintf("version %d, deployed to %s", ref.Version, req.Group)
				}
			}
		}
	} else if from > 0 {
		fromLabel = fmt.Sprintf("version %d", from)
	}
	text := func(ins []agent.Input) string {
		if ins == nil {
			return ""
		}
		b, _ := json.MarshalIndent(map[string]any{"inputs": deploy.Render(name, ins)}, "", "  ") // cannot fail: plain data
		return string(b) + "\n"
	}
	var a, b string
	if from > 0 {
		v := c.Version(from)
		if v == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("%s has no version %d", name, from), "kind": "not_found"})
			return
		}
		a = text(v.Inputs)
	}
	toLabel := "the builder's inputs"
	if req.To > 0 {
		v := c.Version(req.To)
		if v == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("%s has no version %d", name, req.To), "kind": "not_found"})
			return
		}
		b, toLabel = text(v.Inputs), fmt.Sprintf("version %d", req.To)
	} else {
		if req.Inputs == nil {
			req.Inputs = []agent.Input{}
		}
		b = text(req.Inputs)
	}
	d := textdiff.Lines(a, b)
	type line struct {
		Op   string `json:"op"`
		Text string `json:"text"`
	}
	lines := []line{}
	for _, l := range textdiff.Compact(d, 3) {
		lines = append(lines, line{Op: l.Op, Text: l.Text})
	}
	writeJSON(w, http.StatusOK, map[string]any{"from": fromLabel, "to": toLabel, "changed": textdiff.Changed(d), "lines": lines})
}

// handleDeployAgentConfig starts the staged rollout of a configuration's
// version to a group (POST /api/agent-groups/{group}/configs/{config},
// {"version", ...the options}). The group's agents that do not check in
// now are left out and take the version once it is deployed.
func (s *Server) handleDeployAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Version int `json:"version"`
		deploy.ConfigRolloutOptions
	}
	if !decodeUpTo(w, r, &req, 256<<10) {
		return
	}
	group, config := r.PathValue("group"), r.PathValue("config")
	if req.Version == 0 {
		c, err := s.cfg.Deploy.Config(config)
		if err != nil {
			writeDeployError(w, err)
			return
		}
		req.Version = c.Latest().Version
	}
	groups, err := s.cfg.Deploy.Groups()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	gi := slices.IndexFunc(groups, func(g deploy.Group) bool { return g.Name == group })
	if gi < 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such group", "kind": "not_found"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rows, err := s.fleetRows(ctx)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	var plan []deploy.ConfigRolloutAgent
	for _, row := range rows {
		if !slices.Contains(row.Groups, group) {
			continue
		}
		ra := deploy.ConfigRolloutAgent{ID: row.ID, Name: row.Name}
		switch row.Status {
		case "new":
			ra.State, ra.Why = deploy.CSSkipped, "not seen yet"
		case "silent":
			ra.State, ra.Why = deploy.CSSkipped, "silent since "+row.LastSeen.UTC().Format(time.RFC3339)
		case "revoked", "decommissioned":
			ra.State, ra.Why = deploy.CSSkipped, row.Status
		case "stopped":
			ra.State, ra.Why = deploy.CSSkipped, "reading stopped: no input of it would run to be checked"
		}
		plan = append(plan, ra)
	}
	p, _ := principalFrom(r.Context())
	ro, err := s.cfg.Deploy.StartConfigRollout(group, config, req.Version, plan, req.ConfigRolloutOptions, p.User.Name)
	s.audit(r, "agent.config.deploy", group+"/"+config, err, map[string]any{"version": req.Version, "agents": len(plan), "canary_percent": req.CanaryPercent,
		"canary": len(req.Canary), "batch_percent": req.BatchPercent, "health_s": req.HealthS, "max_failures": req.MaxFailures, "pause": req.Pause, "rollout": ro.ID})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rollout": ro})
}

// handleUnassignAgentConfig takes a configuration off a group at once.
func (s *Server) handleUnassignAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	group, config := r.PathValue("group"), r.PathValue("config")
	p, _ := principalFrom(r.Context())
	err := s.cfg.Deploy.UnassignConfig(group, config, p.User.Name)
	s.audit(r, "agent.config.unassign", group+"/"+config, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAgentConfigRollouts(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	rolls, ended, err := s.cfg.Deploy.ConfigRollouts()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	s.auditRolloutsEnded(ended)
	writeJSON(w, http.StatusOK, map[string]any{"rollouts": rolls})
}

// handleAgentConfigRolloutAction rolls a configuration rollout back or
// continues a paused one (POST /api/agent-config-rollouts/{id}/{action}).
func (s *Server) handleAgentConfigRolloutAction(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id, action := r.PathValue("id"), r.PathValue("action")
	p, _ := principalFrom(r.Context())
	ro, err := s.cfg.Deploy.StopConfigRollout(id, action, p.User.Name)
	s.audit(r, "agent.config.rollout."+action, id, err, map[string]any{"group": ro.Group, "config": ro.Config, "to": ro.To})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rollout": ro})
}
