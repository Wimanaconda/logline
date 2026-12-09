// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/deploy"
	rguard "github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/ingest/library"
	"github.com/Wimanaconda/logline/internal/install"
)

// ---- the collection agents' deployment server (docs/AGENT.md) -----------------

// agentState is what one engine keeps in memory about the agents: the
// upstream it forwards to, the last check-in it saw of each, and the
// enrollment rate per address.
type agentState struct {
	mu       sync.Mutex
	fwd      *deploy.Forwarder
	up       deploy.Upstream
	upAt     time.Time
	upErr    error
	seen     map[string]agentSeen // by agent id
	enrolls  map[string][]time.Time
	statusOK time.Time // when a status event last went through
	// upgrading are the agents offered a build lately, by id: the
	// engine paces a fleet's upgrades (agentUpgradeSlot).
	upgrading map[string]time.Time
	// tails are the live tails someone watches, by agent id
	// (agents_tail.go); tailSeq numbers their lines.
	tails   map[string]*agentTail
	tailSeq int64
	// statusAt is when each agent's status last went to _internal: a
	// watched agent checks in every few seconds, and its status event
	// is still written at most once per its interval.
	statusAt map[string]time.Time
	// searched are the last check-ins the status events in _internal
	// held when they were last read (searchedAt): the agents other
	// engines saw, or this one before it started (lastCheckins).
	searched   map[string]agentSeen
	searchedAt time.Time
	searching  bool
}

type agentSeen struct {
	At     time.Time
	Status json.RawMessage
	Sum    fleetStatus
}

func (s *Server) agents() *agentState {
	s.agentOnce.Do(func() {
		s.agentSt = &agentState{seen: map[string]agentSeen{}, enrolls: map[string][]time.Time{}, upgrading: map[string]time.Time{},
			tails: map[string]*agentTail{}, statusAt: map[string]time.Time{}}
		s.agentSt.fwd = deploy.NewForwarder(s.agentUpstream)
	})
	return s.agentSt
}

// agentUpstream is the agents' HEC source (the logline-agents input) and
// its token, read from the inputs every 30 seconds at most.
func (s *Server) agentUpstream() (deploy.Upstream, error) {
	st := s.agents() // made here too: a page that reads no check-in may come first after a start
	st.mu.Lock()
	defer st.mu.Unlock()
	if time.Since(st.upAt) < 30*time.Second {
		return st.up, st.upErr
	}
	st.upAt = time.Now()
	st.up, st.upErr = deploy.Upstream{}, deploy.ErrNotReady
	if s.cfg.Store == nil {
		return st.up, st.upErr
	}
	in, err := s.cfg.Store.Input(deploy.InputID)
	if err != nil || !in.Enabled {
		return st.up, st.upErr
	}
	for _, t := range in.Tokens {
		if t.Name == deploy.AgentsToken && t.Enabled && t.Secret != "" {
			st.up, st.upErr = deploy.Upstream{Addr: in.HECUpstream(), Token: t.Secret}, nil
		}
	}
	return st.up, st.upErr
}

// agentError writes an error an agent understands (agent.Error).
func agentError(w http.ResponseWriter, status int, kind, msg string) {
	if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, status, agent.Error{Error: msg, Kind: kind})
}

// authAgent checks an agent's bearer credential.
func (s *Server) authAgent(w http.ResponseWriter, r *http.Request) (deploy.Agent, bool) {
	if s.cfg.Deploy == nil {
		agentError(w, http.StatusNotFound, "", "this engine has no deployment server")
		return deploy.Agent{}, false
	}
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		agentError(w, http.StatusUnauthorized, "revoked", "no agent credential")
		return deploy.Agent{}, false
	}
	a, err := s.cfg.Deploy.Authenticate(strings.TrimSpace(bearer))
	if err != nil {
		if errors.Is(err, deploy.ErrBadSecret) {
			agentError(w, http.StatusUnauthorized, "revoked", "unknown agent: it was removed, or its secret is wrong")
		} else {
			agentError(w, http.StatusServiceUnavailable, "busy", "the agent registry cannot be read now")
		}
		return deploy.Agent{}, false
	}
	if a.Refused() {
		// Revoked or decommissioned on the Agents page: the record stays,
		// the credential is refused as a removed agent's is.
		why := "this agent was revoked on the Agents page"
		if !a.Decommissioned.IsZero() {
			why = "this agent was decommissioned"
		}
		agentError(w, http.StatusUnauthorized, "revoked", why)
		return deploy.Agent{}, false
	}
	return a, true
}

func agentActor(r *http.Request, name string) actor {
	return actor{user: "agent:" + name, via: "agent", ip: clientIP(r), reqID: RequestID(r.Context())}
}

// handleAgentEnroll trades an enrollment key for an agent's identity. At
// most ten tries a minute from one address.
func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Deploy == nil {
		agentError(w, http.StatusNotFound, "", "this engine has no deployment server")
		return
	}
	if s.enrollLimited(r) {
		agentError(w, http.StatusTooManyRequests, "busy", "too many enrollments from this address; wait a minute")
		return
	}
	var req agent.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "invalid", "bad request body: "+err.Error())
		return
	}
	a, secret, err := s.cfg.Deploy.Enroll(req.Key, req)
	s.auditAs(agentActor(r, deploy.CleanName(firstNonEmpty(req.Name, req.Facts.Hostname))), "agent.enroll", a.ID, err,
		map[string]any{"name": a.Name, "key": a.Key, "os": req.Facts.OS, "version": req.Facts.Version})
	switch {
	case errors.Is(err, deploy.ErrBadKey):
		agentError(w, http.StatusForbidden, "invalid", err.Error())
		return
	case err != nil:
		var ve *deploy.ValidationError
		if errors.As(err, &ve) {
			agentError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		agentError(w, http.StatusServiceUnavailable, "busy", "enrollment failed: "+err.Error())
		return
	}
	res := agent.EnrollResponse{ID: a.ID, Secret: secret, Name: a.Name}
	// Its client certificate, unless TLS ends at a proxy (Settings,
	// Agents); an agent that sent no key gets one at a check-in.
	if set, err := s.cfg.Deploy.Settings(); err == nil && set.ClientCerts != deploy.CertsOff {
		res.Certificate = s.issueCert(r, &a, req.PublicKey, "", "enrollment")
	}
	writeJSON(w, http.StatusOK, res)
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// handleAgentCheckin answers a check-in with the agent's configuration
// when it changed, the engines to send to and an upgrade when one is
// due, and records the status as an event in _internal.
func (s *Server) handleAgentCheckin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	var req agent.CheckinRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "invalid", "bad request body: "+err.Error())
		return
	}
	// The results of the actions it was asked, and the actions to send
	// it now (deploy/jobs.go); a result may change the record (a new key
	// waits for its certificate), so it is read again.
	actions, err := s.cfg.Deploy.CheckinActions(a.ID, req.Results, req.Facts)
	if err != nil {
		s.cfg.Logger.Warn("an agent's actions were not settled", "agent", a.ID, "err", err.Error())
	}
	if len(req.Results) > 0 || len(actions) > 0 {
		if fresh, err := s.cfg.Deploy.Agent(a.ID); err == nil {
			a = fresh
		}
	}
	a.Facts = req.Facts
	cfg, groups, err := s.cfg.Deploy.ConfigFor(&a)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", "the groups cannot be read now")
		return
	}
	issue, presented, ok := s.certGate(w, r, &a, cfg.Settings.RequireCert, true)
	if !ok {
		return
	}
	if issue && req.PublicKey == "" && cfg.Settings.RequireCert && peerCert(r) == nil {
		// An agent too old to hold a certificate, in a group that
		// requires one.
		agentError(w, http.StatusForbidden, "certificate", "this agent's group requires a client certificate and this agent sends no key for one; upgrade it")
		return
	}
	if err := s.cfg.Deploy.UpdateFacts(a.ID, req.Facts); err != nil && !errors.Is(err, deploy.ErrNotFound) {
		s.cfg.Logger.Warn("agent facts not saved", "agent", a.ID, "err", err.Error())
	}
	hash := cfg.Hash()
	// A configuration rollout's say (deploy/configrollout.go): what this
	// check-in reports of the configuration, against the one it should
	// run; a rollout that moved may change that, so it is worked out
	// again.
	failing := deploy.ReportOf(req).Failing
	moved, ended, err := s.cfg.Deploy.ConfigRolloutCheckin(a.ID, deploy.ConfigReport{Hash: req.ConfigHash, Expected: hash, RolledBack: req.Status.ConfigRolledBack,
		ConfigErr: req.Status.ConfigError, Failing: failing})
	if err != nil {
		s.cfg.Logger.Warn("the configuration rollouts were not updated", "agent", a.ID, "err", err.Error())
	}
	s.auditRolloutsEnded(ended)
	if moved {
		if c, g, err := s.cfg.Deploy.ConfigFor(&a); err == nil {
			cfg, groups, hash = c, g, c.Hash()
		}
	}
	res := agent.CheckinResponse{Name: a.Name, ConfigHash: hash, Servers: s.agentServers(r), Actions: actions}
	if halted, why := s.ingestHalted(); halted {
		res.Pause = &agent.Pause{Reason: "ingestion is halted on the engine: " + why, RetryS: rguard.RetryAfter}
	}
	if req.ConfigHash != hash {
		res.Config = &cfg
		// Tried before it is kept, by an agent that can (D310-4).
		res.ConfigTrialS = agent.DefaultConfigTrialS
	}
	if issue {
		why := "rotation"
		if presented == "" {
			why = "first"
		}
		res.Certificate = s.issueCert(r, &a, req.PublicKey, presented, why)
	}
	res.Upgrade = s.agentUpgrade(&a, cfg.Settings)
	// A group upgrade's say: the offer when its batch comes, a rollback
	// when its health check failed (agents_rollout.go).
	if act, err := s.cfg.Deploy.RolloutCheckin(a.ID, deploy.ReportOf(req)); err != nil {
		s.cfg.Logger.Warn("the group upgrades were not updated", "agent", a.ID, "err", err.Error())
	} else {
		if act.Offer != "" && res.Upgrade == nil {
			res.Upgrade = s.rolloutUpgrade(&a, act.Offer)
		}
		if act.Rollback {
			res.Upgrade = nil
			res.Commands = append(res.Commands, agent.CommandRollback)
		}
	}
	if s.tailLog(a.ID, req.LogTail) {
		res.TailSeconds = tailCheckinS
	}
	// The status as an event (D118-11), best effort: a check-in is
	// answered even when the event cannot be written. A watched agent
	// checks in every few seconds; its status still goes to _internal
	// at most once per its interval.
	now := time.Now()
	ev := deploy.StatusEvent(&a, req, groups, hash, now)
	st := s.agents()
	st.mu.Lock()
	prev, had := st.seen[a.ID]
	sum := summarize(req, &prev, now)
	st.seen[a.ID] = agentSeen{At: now, Status: json.RawMessage(ev.Event), Sum: sum}
	interval := time.Duration(cfg.Settings.WithDefaults().CheckinSeconds) * time.Second
	write := now.Sub(st.statusAt[a.ID]) >= interval-interval/5
	if write {
		st.statusAt[a.ID] = now
	}
	if len(st.statusAt) > deploy.MaxAgents {
		st.statusAt = map[string]time.Time{}
	}
	st.mu.Unlock()
	s.noteCheckinEvents(a.ID, had, prev.Sum, sum, hash)
	if !write {
		writeJSON(w, http.StatusOK, res)
		return
	}
	s.goBackground(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := st.fwd.Send(ctx, []deploy.HECEvent{ev}); err != nil {
			st.mu.Lock()
			quiet := time.Since(st.statusOK) < 10*time.Minute
			st.mu.Unlock()
			if !quiet {
				s.cfg.Logger.Warn("an agent's status was not written to _internal", "agent", a.ID, "err", err.Error())
			}
			return
		}
		st.mu.Lock()
		st.statusOK = time.Now()
		st.mu.Unlock()
	})
	writeJSON(w, http.StatusOK, res)
}

// agentServers are the engines an agent may send to: the one it reached
// first, then the cluster's other engines that take events, at the same
// port.
func (s *Server) agentServers(r *http.Request) []string {
	if r.Host == "" {
		return nil
	}
	self := "https://" + r.Host
	out := []string{self}
	if s.cfg.ClusterState == nil {
		return out
	}
	_, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		port = "443"
	}
	for _, addr := range s.clusterIngestAddrs() {
		u := "https://" + net.JoinHostPort(addr, port)
		if u != self {
			out = append(out, u)
		}
	}
	return out
}

// agentUpgrade is the upgrade for an agent, when one is due: a build for
// its platform is here, and an operator asked for it on the Agents page,
// or its group upgrades on its own and the agent is behind (D118-10).
func (s *Server) agentUpgrade(a *deploy.Agent, set agent.Settings) *agent.Upgrade {
	b, ok := s.cfg.AgentBuilds.Find(a.Facts.OS, a.Facts.Arch)
	st := s.agents()
	if !ok || a.Facts.Version == b.Version {
		st.mu.Lock()
		delete(st.upgrading, a.ID)
		st.mu.Unlock()
		return nil
	}
	if a.Upgrade == "" && !(set.Upgrade == "auto" && agent.Older(a.Facts.Version, b.Version)) {
		return nil
	}
	if a.Pin != "" && a.Pin != b.Version {
		return nil // held at its version until unpinned
	}
	if !s.agentUpgradeSlot(a.ID) {
		return nil
	}
	return &agent.Upgrade{Version: b.Version, Path: agent.PathPrefix + "/builds/" + b.OS + "/" + b.Arch, SHA256: b.SHA256, Size: b.RawSize, Signature: b.Signature}
}

// agentUpgradeWindow and agentUpgradeAtOnce pace a fleet's upgrades: at
// most so many agents are offered a build in a window, so an engine does
// not send a build to every agent at once.
const (
	agentUpgradeWindow = 10 * time.Minute
	agentUpgradeAtOnce = 20
)

func (s *Server) agentUpgradeSlot(id string) bool {
	st := s.agents()
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	for k, t := range st.upgrading {
		if now.Sub(t) > agentUpgradeWindow {
			delete(st.upgrading, k)
		}
	}
	if _, ok := st.upgrading[id]; ok {
		return true
	}
	if len(st.upgrading) >= agentUpgradeAtOnce {
		return false
	}
	st.upgrading[id] = now
	return true
}

// handleAgentBuild sends an agent the build it was offered: the program,
// checked against its manifest first.
func (s *Server) handleAgentBuild(w http.ResponseWriter, r *http.Request) {
	a, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	cfg, _, err := s.cfg.Deploy.ConfigFor(&a)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", "the groups cannot be read now")
		return
	}
	if _, _, ok := s.certGate(w, r, &a, cfg.Settings.RequireCert, false); !ok {
		return
	}
	b, ok := s.cfg.AgentBuilds.Find(r.PathValue("os"), r.PathValue("arch"))
	if !ok {
		agentError(w, http.StatusNotFound, "invalid", "no agent build for that platform on this engine")
		return
	}
	if err := s.cfg.AgentBuilds.Verify(b); err != nil {
		s.cfg.Logger.Error("agent build does not check", "os", b.OS, "arch", b.Arch, "err", err.Error())
		agentError(w, http.StatusServiceUnavailable, "busy", "the build does not match its manifest")
		return
	}
	prog, err := s.cfg.AgentBuilds.Open(b)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", err.Error())
		return
	}
	defer prog.Close() // best effort: read to the end below
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(b.RawSize, 10))
	if b.Signature != "" {
		// The release key's signature, as the upgrade offer names it.
		w.Header().Set("X-Logline-Build-Signature", b.Signature)
	}
	if _, err := io.Copy(w, prog); err != nil {
		s.cfg.Logger.Warn("an agent's build download ended early", "err", err.Error())
	}
}

// handleAgentEvents takes a batch of events, rewrites it (D118-4) and
// answers once Vector has it on disk.
func (s *Server) handleAgentEvents(w http.ResponseWriter, r *http.Request) {
	a, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	cfg, _, err := s.cfg.Deploy.ConfigFor(&a)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", "the groups cannot be read now")
		return
	}
	if _, _, ok := s.certGate(w, r, &a, cfg.Settings.RequireCert, false); !ok {
		return
	}
	// Resource protection holds new events back: the agent keeps them,
	// and its file positions, and sends again after Retry-After (an
	// agent of this version also pauses at its check-in).
	if halted, why := s.ingestHalted(); halted {
		w.Header().Set("Retry-After", strconv.Itoa(rguard.RetryAfter))
		writeJSON(w, http.StatusServiceUnavailable, agent.Error{Error: "ingestion is halted on this engine: " + why + "; the agent keeps its events and sends them when it resumes", Kind: "busy"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, deploy.MaxBatchBody)
	evs, err := deploy.ReadBatch(body, strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip"))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			agentError(w, http.StatusRequestEntityTooLarge, "too_large", "the batch is over the size limit")
			return
		}
		agentError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	now := time.Now()
	out := make([]deploy.HECEvent, 0, len(evs))
	for _, ev := range evs {
		out = append(out, deploy.Rewrite(&a, cfg.Settings, ev, now))
	}
	if err := s.agents().fwd.Send(r.Context(), out); err != nil {
		switch {
		case errors.Is(err, deploy.ErrNotReady):
			agentError(w, http.StatusServiceUnavailable, "busy", err.Error())
		case errors.Is(err, deploy.ErrBusy):
			agentError(w, http.StatusServiceUnavailable, "busy", err.Error())
		default:
			agentError(w, http.StatusBadGateway, "", err.Error())
		}
		return
	}
	s.tailEvents(a.ID, out)
	writeJSON(w, http.StatusOK, agent.EventsResponse{Accepted: len(out)})
}

// ---- the Agents page's API -----------------------------------------------------

func (s *Server) deployOn(w http.ResponseWriter) bool {
	if s.cfg.Deploy == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func writeDeployError(w http.ResponseWriter, err error) {
	var ve *deploy.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, deploy.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// agentView is an agent as the page shows it: the registry's record
// without the secret's hash, its groups, and its last check-in.
type agentView struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Facts    agent.Facts     `json:"facts"`
	Tags     []string        `json:"tags"`
	Key      string          `json:"key,omitempty"`
	Enrolled time.Time       `json:"enrolled"`
	Upgrade  string          `json:"upgrade,omitempty"`
	Groups   []string        `json:"groups"`
	LastSeen *time.Time      `json:"last_seen,omitempty"`
	Status   json.RawMessage `json:"status,omitempty"`
	// The client certificate the engine issued it, and whether it was
	// revoked (agents_tls.go).
	Cert        *deploy.CertRecord `json:"cert,omitempty"`
	CertRevoked bool               `json:"cert_revoked,omitempty"`
	RequireCert bool               `json:"require_cert,omitempty"`
}

// keyView is an enrollment key as the page shows it: without its hash,
// with its state and the uses it has left (-1 for any number).
type keyView struct {
	deploy.Key
	Hash     string `json:"hash,omitempty"`
	State    string `json:"state"`
	UsesLeft int    `json:"uses_left"`
}

// checkinsSearchEvery is how often the status events in _internal are
// read again for the fleet: this engine's own check-ins are in its
// memory at once, the ones other engines of a cluster saw within this.
const checkinsSearchEvery = time.Minute

// lastCheckins are the agents' last check-ins: this engine's own memory,
// and the status events in _internal for the ones other engines saw (on
// a cluster) or before this engine started. The search runs the first
// time and then at most once a minute, in the background, so a page of
// the fleet does not wait for it (D310-1).
func (s *Server) lastCheckins(ctx context.Context) map[string]agentSeen {
	st := s.agents()
	st.mu.Lock()
	searched, at, running := st.searched, st.searchedAt, st.searching
	stale := time.Since(at) > checkinsSearchEvery
	if stale && !running && searched != nil {
		st.searching = true
		s.goBackground(func(bctx context.Context) { // work that outlives the request on purpose
			sctx, cancel := context.WithTimeout(bctx, time.Minute)
			defer cancel()
			found := s.searchCheckins(sctx)
			st.mu.Lock()
			if found != nil {
				st.searched = found
			}
			st.searchedAt, st.searching = time.Now(), false
			st.mu.Unlock()
		})
	}
	st.mu.Unlock()
	if searched == nil {
		searched = s.searchCheckins(ctx)
		st.mu.Lock()
		if searched != nil {
			st.searched, st.searchedAt = searched, time.Now()
		}
		st.mu.Unlock()
	}
	out := make(map[string]agentSeen, len(searched))
	for id, seen := range searched {
		out[id] = seen
	}
	st.mu.Lock()
	for id, seen := range st.seen {
		if seen.At.After(out[id].At) {
			out[id] = seen
		}
	}
	st.mu.Unlock()
	return out
}

// searchCheckins reads the last status event of every agent from
// _internal; nil when the search failed.
func (s *Server) searchCheckins(ctx context.Context) map[string]agentSeen {
	q := `index=_internal sourcetype="logline:agent" | stats latest(_time) AS last, latest(_raw) AS raw by agent_id`
	res, err := s.runSearch(ctx, SearchRequest{Query: q, Earliest: "-7d", Latest: "now", Limit: 1}, nil, "agents-"+randomSuffix(), actor{user: "agents", via: "system", system: true}, nil)
	if err != nil {
		s.cfg.Logger.Warn("the agents' status events were not read", "err", err.Error())
		return nil
	}
	out := map[string]agentSeen{}
	for _, row := range res.Rows {
		id, _ := row["agent_id"].(string)
		raw, _ := row["raw"].(string)
		at := searchTime(row["last"])
		if id != "" {
			out[id] = agentSeen{At: at, Status: json.RawMessage(raw), Sum: summarizeEvent(json.RawMessage(raw))}
		}
	}
	return out
}

// searchTime reads a time a search row carries: latest(_time) comes back
// as epoch seconds (it was read only as text before, so after a restart
// every agent looked never seen until it checked in again).
func searchTime(v any) time.Time {
	switch v := v.(type) {
	case float64:
		return time.UnixMilli(int64(v * 1000)).UTC()
	case string:
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return t
		}
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return time.UnixMilli(int64(f * 1000)).UTC()
		}
	case time.Time:
		return v
	}
	return time.Time{}
}

func randomSuffix() string {
	b := make([]byte, 4)
	rand.Read(b) // cannot fail: crypto/rand panics rather than return short
	return hex.EncodeToString(b)
}

// handleAgents is the page: the agents with their status, the groups, the
// keys, whether agents are set up, and the agent version this engine
// carries.
func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	// ?agents=false leaves the agents out: the fleet view pages them
	// (GET /api/agent-fleet) and reads the rest here.
	withAgents := r.URL.Query().Get("agents") != "false"
	agents, err := s.cfg.Deploy.Agents()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	if !withAgents {
		agents = nil
	}
	groups, err := s.cfg.Deploy.Groups()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	keys, err := s.cfg.Deploy.Keys()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	seen := map[string]agentSeen{}
	if withAgents {
		seen = s.lastCheckins(ctx)
	}
	views := make([]agentView, 0, len(agents))
	for i := range agents {
		a := &agents[i]
		v := agentView{ID: a.ID, Name: a.Name, Facts: a.Facts, Tags: nonNilStrings(a.Tags), Key: a.Key, Enrolled: a.Enrolled, Upgrade: a.Upgrade, Groups: []string{},
			Cert: a.Cert, CertRevoked: a.CertRevoked}
		for _, g := range groups {
			if g.AppliesTo(a) {
				v.Groups = append(v.Groups, g.Name)
				v.RequireCert = v.RequireCert || g.Settings.RequireCert
			}
		}
		if sn, ok := seen[a.ID]; ok && !sn.At.IsZero() {
			t := sn.At
			v.LastSeen = &t
			if json.Valid(sn.Status) {
				v.Status = sn.Status
			}
		}
		views = append(views, v)
	}
	_, upErr := s.agentUpstream()
	ready := upErr == nil
	if ready {
		// The source answers on loopback: Vector runs the input.
		up, _ := s.agentUpstream() // cannot fail: just read
		if c, err := net.DialTimeout("tcp", up.Addr, 2*time.Second); err == nil {
			c.Close()
		} else {
			ready, upErr = false, fmt.Errorf("the collectors' input is configured but Vector does not answer on %s: apply the inputs, or check Vector on the Health page", up.Addr)
		}
	}
	ca, public := s.agentTrust()
	now := time.Now()
	kv := make([]keyView, 0, len(keys))
	for _, k := range keys {
		kv = append(kv, keyView{Key: k, State: k.State(now), UsesLeft: k.UsesLeft()})
	}
	set, err := s.cfg.Deploy.Settings()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	rollouts, err := s.cfg.Deploy.Rollouts()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	configRollouts, ended, err := s.cfg.Deploy.ConfigRollouts()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	s.auditRolloutsEnded(ended)
	configs, err := s.cfg.Deploy.Configs()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	certs := map[string]any{"mode": set.ClientCerts, "tls": r.TLS != nil}
	if !set.Updated.IsZero() {
		certs["updated"], certs["updated_by"] = set.Updated, set.UpdatedBy
	}
	if set.ClientCerts != deploy.CertsOff {
		if c, err := s.cfg.Deploy.CA(); err == nil {
			certs["ca_expires"] = c.Expires()
		}
	}
	out := map[string]any{"agents": views, "groups": groups, "keys": kv, "ready": ready, "version": s.cfg.Version,
		"builds": s.agentBuildList(), "builds_source": s.cfg.AgentBuilds.Source(), "certificates": certs, "rollouts": rollouts,
		"config_rollouts": configRollouts, "configs": configSummaries(configs, groups, configRollouts), "actions": deploy.JobKinds,
		"download": map[string]any{"servers": s.agentDownloadServers(r), "pinned": ca != "" && !public, "ca": ca != ""}}
	if upErr != nil {
		out["setup"] = upErr.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// agentBuildList is the platforms this engine carries agent builds for
// (agent_downloads.go); none in a build without them.
func (s *Server) agentBuildList() []map[string]any {
	out := []map[string]any{}
	for _, b := range s.cfg.AgentBuilds.List() {
		out = append(out, map[string]any{"os": b.OS, "arch": b.Arch, "version": b.Version, "size": b.Size, "signed": b.Signature != ""})
	}
	return out
}

// agentLibrarySourcetypes are the library entries the agents' events use:
// the Windows event log's flat JSON. Files carry the group's sourcetype and
// the journal's is built in.
var agentLibrarySourcetypes = []string{"windows:event:json"}

// handleAgentsSetup makes the loopback HEC input the engine forwards the
// agents' events to and applies Vector, once; it changes nothing when the
// input is there.
func (s *Server) handleAgentsSetup(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) || !s.inputsWritable(w) {
		return
	}
	created := false
	if _, err := s.cfg.Store.Input(deploy.InputID); err != nil {
		secret := make([]byte, 16)
		rand.Read(secret) // cannot fail: crypto/rand panics rather than return short
		tok := hex.EncodeToString(secret)
		in := ingest.Input{ID: deploy.InputID, Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: deploy.InputPort,
			Tokens: []ingest.HECToken{{Name: deploy.AgentsToken, Enabled: true, Secret: tok[0:8] + "-" + tok[8:12] + "-" + tok[12:16] + "-" + tok[16:20] + "-" + tok[20:32], Created: time.Now().UTC()}}}
		if err := s.cfg.Store.AddInput(in); err != nil {
			s.audit(r, "agents.setup", deploy.InputID, err, nil)
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "making the collectors' input: " + err.Error(), "kind": "invalid"})
			return
		}
		created = true
	}
	// The sourcetypes the agents' events name and the engine does not
	// build in come from the library, imported once; a tenant's own copy
	// is left as it is.
	var imported []string
	for _, name := range agentLibrarySourcetypes {
		if _, err := library.Import(s.cfg.Store, name, ""); err == nil {
			imported = append(imported, name)
		} else if !errors.Is(err, library.ErrImported) {
			s.audit(r, "agents.setup", deploy.InputID, err, map[string]any{"sourcetype": name})
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "importing the sourcetype " + name + ": " + err.Error(), "kind": "internal"})
			return
		}
	}
	runner, err := s.cfg.Vector.runner()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Vector is not available to apply the input: " + err.Error(), "kind": "unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, health, err := s.applyVector(ctx, runner, s.cfg.Node)
	s.audit(r, "agents.setup", deploy.InputID, err, map[string]any{"created": created, "imported": imported, "reload": res.Outcome})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "kind": "vector"})
		return
	}
	st := s.agents()
	st.mu.Lock()
	st.upAt = time.Time{} // read the input again now
	st.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "created": created, "imported": imported, "reload": res.Outcome, "health": health})
}

// handlePatchAgent renames an agent or asks it to upgrade.
func (s *Server) handlePatchAgent(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Name    *string `json:"name"`
		Upgrade *bool   `json:"upgrade"`
	}
	if !decodeUpTo(w, r, &req, 4096) {
		return
	}
	id := r.PathValue("id")
	var up *string
	if req.Upgrade != nil {
		v := ""
		if *req.Upgrade {
			// The build for the agent's platform says the version.
			var found *deploy.Agent
			if all, err := s.cfg.Deploy.Agents(); err == nil {
				for i := range all {
					if all[i].ID == id {
						found = &all[i]
					}
				}
			}
			if found == nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such agent", "kind": "not_found"})
				return
			}
			b, ok := s.cfg.AgentBuilds.Find(found.Facts.OS, found.Facts.Arch)
			if !ok {
				writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("this engine has no agent build for %s/%s to upgrade to", found.Facts.OS, found.Facts.Arch), "kind": "conflict"})
				return
			}
			v = b.Version
		}
		up = &v
	}
	a, err := s.cfg.Deploy.UpdateAgent(id, req.Name, up)
	s.audit(r, "agent.update", id, err, map[string]any{"name": req.Name, "upgrade": req.Upgrade})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agentView{ID: a.ID, Name: a.Name, Facts: a.Facts, Tags: nonNilStrings(a.Tags), Key: a.Key, Enrolled: a.Enrolled, Upgrade: a.Upgrade, Groups: []string{}}})
}

// handleDeleteAgent removes an agent: its credential is refused from its
// next request.
func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id := r.PathValue("id")
	err := s.cfg.Deploy.RemoveAgent(id)
	s.audit(r, "agent.remove", id, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	st := s.agents()
	st.mu.Lock()
	delete(st.seen, id)
	st.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// handlePutAgentGroup creates or replaces a group.
func (s *Server) handlePutAgentGroup(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var g deploy.Group
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error(), "kind": "invalid"})
		return
	}
	g.Name = r.PathValue("name")
	p, _ := principalFrom(r.Context())
	var before *agent.Proxy
	if all, err := s.cfg.Deploy.Groups(); err == nil {
		for _, x := range all {
			if x.Name == g.Name {
				before = x.Settings.Proxy
			}
		}
	}
	out, err := s.cfg.Deploy.PutGroup(g, p.User.Name)
	detail := map[string]any{"inputs": len(g.Inputs), "match": g.Match}
	if out.Settings.Proxy != nil {
		detail["proxy"] = out.Settings.Proxy.String()
	}
	s.audit(r, "agent.group.update", g.Name, err, detail)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	res := map[string]any{"group": out}
	// A change of the proxy says how many agents it reaches: those that
	// take their settings from this group (each falls back on its own
	// when it cannot reach the engine that way, D-PX-19).
	if !sameProxy(before, out.Settings.Proxy) {
		if n, err := s.cfg.Deploy.SettingsReach(g.Name); err == nil {
			res["proxy_agents"] = n
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func sameProxy(a, b *agent.Proxy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Server) handleDeleteAgentGroup(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	name := r.PathValue("name")
	err := s.cfg.Deploy.DeleteGroup(name)
	s.audit(r, "agent.group.delete", name, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleOrderAgentGroups sets the groups' order.
func (s *Server) handleOrderAgentGroups(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Names []string `json:"names"`
	}
	if !decodeUpTo(w, r, &req, 64<<10) {
		return
	}
	err := s.cfg.Deploy.OrderGroups(req.Names)
	s.audit(r, "agent.group.order", "", err, map[string]any{"names": req.Names})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleCreateAgentKey makes an enrollment key; its value is in the
// answer, once.
func (s *Server) handleCreateAgentKey(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Name    string   `json:"name"`
		Tags    []string `json:"tags"`
		Days    int      `json:"days"`
		MaxUses int      `json:"max_uses"`
	}
	if !decodeUpTo(w, r, &req, 16<<10) {
		return
	}
	p, _ := principalFrom(r.Context())
	k, value, err := s.cfg.Deploy.CreateKey(req.Name, req.Tags, time.Duration(req.Days)*24*time.Hour, req.MaxUses, p.User.Name)
	s.audit(r, "agent.key.create", req.Name, err, map[string]any{"days": req.Days, "max_uses": req.MaxUses, "tags": req.Tags})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	// The one-line install for Linux and macOS, with the key in it: shown
	// once, as the key is.
	// Through a proxy, the same lines with agentbuilds.ProxyPlaceholder
	// where the page puts the proxy's URL: its credentials, when it has
	// them, stay in the browser.
	install := s.installCommand(r, value)
	writeJSON(w, http.StatusCreated, map[string]any{"key": keyView{Key: k, State: k.State(time.Now()), UsesLeft: k.UsesLeft()}, "value": value,
		"install": install, "install_windows": s.installCommandWindows(r, value), "uninstall_windows": agentbuilds.WindowsUninstall,
		"install_proxy": installViaProxy(install), "install_windows_proxy": s.installCommandWindowsViaProxy(r, value), "proxy_placeholder": agentbuilds.ProxyPlaceholder})
}

func (s *Server) handleRevokeAgentKey(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	name := r.PathValue("name")
	err := s.cfg.Deploy.RevokeKey(name)
	s.audit(r, "agent.key.revoke", name, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteAgentKey(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	name := r.PathValue("name")
	err := s.cfg.Deploy.DeleteKey(name)
	s.audit(r, "agent.key.delete", name, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// registerAgentRoutes adds the agents' endpoints (their own credentials)
// and the page's (a session or a token with the capabilities).
func (s *Server) registerAgentRoutes() {
	p := agent.PathPrefix
	s.registerFleetRoutes()
	s.public("POST "+p+"/enroll", "the agent API: an enrollment key in the request", s.handleAgentEnroll)
	s.public("POST "+p+"/checkin", "the agent API: the agent's client certificate or token", s.handleAgentCheckin)
	s.public("POST "+p+"/events", "the agent API: the agent's client certificate or token", s.handleAgentEvents)
	s.public("GET "+p+"/builds/{os}/{arch}", "the agent API: the agent's client certificate or token", s.handleAgentBuild)
	s.public("GET "+p+"/package/{os}/{arch}", "the agent install: an enrollment key in the request", s.handleAgentPackage)
	s.public("GET "+p+"/install.ps1", "the agent install: an enrollment key in the request", s.handleAgentInstallScript)
	read, write := needs(auth.CapAgentsRead, auth.CapAgentsWrite), needs(auth.CapAgentsWrite)
	s.mux.HandleFunc("GET /api/agents", s.require(read, s.handleAgents))
	s.mux.HandleFunc("POST /api/agents/setup", s.require(needs(auth.CapAgentsWrite), s.handleAgentsSetup))
	s.mux.HandleFunc("PATCH /api/agents/{id}", s.require(write, s.handlePatchAgent))
	s.mux.HandleFunc("DELETE /api/agents/{id}", s.require(write, s.handleDeleteAgent))
	s.mux.HandleFunc("GET /api/agents/{id}/tail", s.require(read, s.handleAgentTail))
	s.mux.HandleFunc("POST /api/agents/{id}/certificate/{action}", s.require(write, s.handleAgentCert))
	s.mux.HandleFunc("PUT /api/agent-settings", s.require(write, s.handlePutAgentSettings))
	s.mux.HandleFunc("POST /api/agent-groups/{name}/upgrade", s.require(write, s.handleStartRollout))
	s.mux.HandleFunc("POST /api/agent-rollouts/{id}/stop", s.require(write, s.handleStopRollout))
	s.mux.HandleFunc("PUT /api/agent-groups/{name}", s.require(write, s.handlePutAgentGroup))
	s.mux.HandleFunc("DELETE /api/agent-groups/{name}", s.require(write, s.handleDeleteAgentGroup))
	s.mux.HandleFunc("POST /api/agent-groups/order", s.require(write, s.handleOrderAgentGroups))
	s.mux.HandleFunc("POST /api/agent-keys", s.require(write, s.handleCreateAgentKey))
	s.mux.HandleFunc("POST /api/agent-keys/{name}/revoke", s.require(write, s.handleRevokeAgentKey))
	s.mux.HandleFunc("DELETE /api/agent-keys/{name}", s.require(write, s.handleDeleteAgentKey))
	s.mux.HandleFunc("POST /api/agent-downloads", s.require(write, s.handleAgentDownload))
}

// clusterIngestAddrs are the addresses of the cluster's engines that take
// events, this one included.
func (s *Server) clusterIngestAddrs() []string {
	loc, ok, err := install.LoadCluster(s.paths())
	if err != nil || !ok {
		return nil
	}
	var self string
	var out []string
	for _, n := range loc.With(cluster.RoleIngest) {
		if !n.Has(cluster.RoleEngine) || n.Addr == "" {
			continue
		}
		if n.Name == s.cfg.Node {
			self = n.Addr
			continue
		}
		out = append(out, n.Addr)
	}
	sort.Strings(out)
	// This engine first: the one the operator is looking at.
	if self != "" {
		out = append([]string{self}, out...)
	}
	return out
}
