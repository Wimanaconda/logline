// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	rguard "github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/vector"
)

// Resource protection (docs/RESOURCE-PROTECTION.md): the guard
// (internal/guard) watches the disks and the memory; the server makes
// its hold real (the agents' endpoint, Vector's inputs, the connectors,
// the scheduled searches and backfills while load is shed), tells
// everyone (the banner's notice, the health check the built-in alert
// rides on) and serves the page.

// guardState is the server's side of the guard: how Vector's inputs
// last followed the hold.
type guardState struct {
	mu        sync.Mutex
	vectorErr string
	applied   bool // Vector runs the halted configuration
}

// ingestHalted says new events are held back on this node, and why.
func (s *Server) ingestHalted() (bool, string) {
	if s.cfg.Guard == nil {
		return false, ""
	}
	return s.cfg.Guard.Halted()
}

// vectorRender is the render options Vector's configuration is made
// with now: the engine's, halted while the guard holds ingestion back.
func (s *Server) vectorRender() ingest.RenderOptions {
	opts := s.cfg.Vector.Render
	if halted, _ := s.ingestHalted(); halted {
		opts.Halted = true
	}
	return opts
}

// GuardHold is the guard's OnHold: Vector's inputs follow the hold on
// this node (an apply of this node's own, not recorded for the other
// nodes, which guard themselves), and the HEC front and the agents'
// endpoint read it on every request.
func (s *Server) GuardHold(h rguard.Hold) {
	if s.cfg.Vector == nil || s.cfg.Store == nil {
		return
	}
	runner, err := s.cfg.Vector.runner()
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		var res vector.ReloadResult
		res, _, err = s.applyVector(ctx, runner, "")
		cancel()
		if err == nil && (res.Outcome == "refused" || res.Outcome == "down") {
			err = fmt.Errorf("Vector %s the configuration: %s", res.Outcome, res.Error)
		}
	}
	s.guardSt.mu.Lock()
	defer s.guardSt.mu.Unlock()
	if err != nil {
		s.guardSt.vectorErr = err.Error()
		s.cfg.Logger.Error("resource guard: Vector's inputs do not follow the hold; HEC and the agents still do", "halted", h.Halted, "err", err.Error())
		return
	}
	s.guardSt.vectorErr, s.guardSt.applied = "", h.Halted
	if h.Halted {
		s.cfg.Logger.Warn("resource guard: Vector's inputs are held back")
	} else {
		s.cfg.Logger.Info("resource guard: Vector's inputs take events again")
	}
}

// GuardVector says how Vector's inputs follow the hold, "" when they
// do: the guard's Options.Vector.
func (s *Server) GuardVector() string {
	if s.cfg.Vector == nil || s.cfg.Store == nil {
		return "this engine writes no Vector configuration"
	}
	s.guardSt.mu.Lock()
	defer s.guardSt.mu.Unlock()
	return s.guardSt.vectorErr
}

// GuardUDPDropped reads, from Vector's own counters, the UDP events the
// halted configuration dropped: the guard's Options.UDPDropped.
func (s *Server) GuardUDPDropped(ctx context.Context) (int64, bool) {
	if s.cfg.Vector == nil {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ms, err := vector.Scrape(ctx, s.cfg.Vector.metricsAddress())
	if err != nil {
		return 0, false
	}
	var n float64
	found := false
	for _, m := range ms {
		if m.Name == "vector_component_received_events_total" && m.Labels["component_id"] == ingest.HaltedUDPSink {
			n += m.Value
			found = true
		}
	}
	return int64(n), found
}

// errShed is why a search the guard stopped ended.
var errShed = fmt.Errorf("%w by resource protection: memory is critical and this was the heaviest search running; run it again once memory is back", search.ErrCancelled)

// GuardShed stops the running search that holds the most of
// ClickHouse's memory, once it has run a few seconds: the guard's
// Options.Shed while memory is critical and its action is to shed load.
func (s *Server) GuardShed(ctx context.Context) string {
	running := s.searches.Status().Searches
	if len(running) == 0 || s.cfg.Client == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	res, err := s.cfg.Client.Query(ctx, "SELECT query_id, memory_usage FROM system.processes")
	if err != nil {
		return ""
	}
	mem := map[string]int64{}
	for _, row := range res.Rows {
		if len(row) < 2 {
			continue
		}
		id := fmt.Sprint(row[0])
		n := int64(num(row[1])) // however the client decoded the Int64
		for _, x := range running {
			if id == x.ID || strings.HasPrefix(id, x.ID) {
				mem[x.ID] += n
			}
		}
	}
	type candidate struct {
		id, user, query string
		mem             int64
	}
	var heavy *candidate
	for _, x := range running {
		if time.Since(x.Started) < 3*time.Second || mem[x.ID] == 0 {
			continue
		}
		if heavy == nil || mem[x.ID] > heavy.mem {
			heavy = &candidate{x.ID, x.User, x.Query, mem[x.ID]}
		}
	}
	if heavy == nil {
		return ""
	}
	if _, ok := s.searches.Cancel(heavy.id, errShed); !ok {
		return ""
	}
	q := heavy.query
	if len(q) > 120 {
		q = q[:120] + "..."
	}
	return fmt.Sprintf("stopped %s's search holding %s (%s)", heavy.user, rguard.Human(heavy.mem), q)
}

// guardCheck is the "resource guard" health check, which the built-in
// resource-guard alert rides on: a failure while this node or another
// halts ingestion, sheds load or has a resource at critical; a warning
// at a warning level or with the guard off.
func (s *Server) guardCheck() (health.Check, bool) {
	g := s.cfg.Guard
	if g == nil {
		return health.Check{}, false
	}
	st := g.Status()
	c := health.Check{Name: "resource guard"}
	var fails, warns []string
	add := func(node string, x rguard.Status) {
		prefix := ""
		if node != "" {
			prefix = "node " + node + ": "
		}
		switch {
		case x.Halted:
			fails = append(fails, fmt.Sprintf("%singestion halted since %s: %s", prefix, x.Since.Format("2006-01-02 15:04 UTC"), x.Reason))
		case x.Shedding:
			fails = append(fails, prefix+"memory is critical; load is being shed (the heaviest searches stopped, scheduled searches and backfills paused)")
		default:
			for _, r := range x.Resources {
				switch r.Level {
				case rguard.LevelCritical:
					if r.Grace {
						// Watched only since the first start (D448-21):
						// still a failure, so the alert tells the
						// administrators.
						fails = append(fails, prefix+r.GraceSentence())
						continue
					}
					fails = append(fails, prefix+r.Sentence())
				case rguard.LevelWarning:
					w := r.Sentence()
					if !r.Headroom && r.Pct < r.Thresholds.Warn {
						w = fmt.Sprintf("the filesystem at %s has %s free, less than its largest day of events (%s): ClickHouse may not find room to merge it", r.Name, rguard.Human(r.Free), rguard.Human(r.LargestDay))
					}
					warns = append(warns, prefix+w)
				}
			}
		}
		if x.Off && node == "" {
			warns = append(warns, "resource protection is off: the disks and the memory are watched and nothing is done when they fill")
		}
	}
	add("", st)
	if s.cfg.State != nil && s.cfg.Node != "" {
		if nodes, err := rguard.Nodes(s.cfg.State); err == nil {
			for _, n := range nodes {
				if n.Node == st.Node || time.Since(n.Checked) > rguard.StaleAfter {
					continue
				}
				add(n.Node, n)
			}
		}
	}
	switch {
	case len(fails) > 0:
		c.Status, c.Message = health.Fail, strings.Join(fails, "; ")
		c.Fix = "Settings, Resource protection: free space, or switch the disks to roll off old logs (the page previews what would go); ingestion resumes by itself once there is room"
	case len(warns) > 0:
		c.Status, c.Message = health.Warn, strings.Join(warns, "; ")
		c.Fix = "add space or shorten retention before it reaches critical (Settings, Resource protection has the gauges)"
	default:
		var parts []string
		for _, r := range st.Resources {
			parts = append(parts, fmt.Sprintf("%s %.0f%%", r.Name, r.Pct))
		}
		c.Status, c.Message = health.OK, "every resource below its warning: "+strings.Join(parts, ", ")
	}
	return c, true
}

// ---- the banner's notice ------------------------------------------------------

// noticeNode is one node's halt as the banner shows it.
type noticeNode struct {
	Node       string               `json:"node"`
	Halted     bool                 `json:"halted"`
	Shedding   bool                 `json:"shedding,omitempty"`
	Kinds      []string             `json:"kinds,omitempty"`
	Reason     string               `json:"reason"`
	Since      time.Time            `json:"since"`
	Held       []string             `json:"held,omitempty"`
	UDPDropped int64                `json:"udp_dropped,omitempty"`
	RollOff    *rguard.RollOffState `json:"rolloff,omitempty"`
	NoRollOff  string               `json:"no_rolloff,omitempty"`
	// Resources are the critical ones, for an administrator.
	Resources []rguard.Resource `json:"resources,omitempty"`
	// Grace says what is watched only since resource protection first
	// started on the node, past critical (D448-21): one sentence each.
	Grace []string `json:"grace,omitempty"`
	// Room says every resource is below critical, so Resume would work.
	Room bool `json:"room"`
	This bool `json:"this,omitempty"`
}

// handleGuardNotice is GET /api/guard/notice, which every signed-in
// session polls: the nodes that halt ingestion or shed load, what, where
// and since when; for an administrator also what is critical, whether
// there is room to resume, and the disk action in force.
func (s *Server) handleGuardNotice(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"active": false}
	g := s.cfg.Guard
	if g == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	p, _ := principalFrom(r.Context())
	admin := p.can(auth.CapSettingsWrite)
	var nodes []noticeNode
	for _, st := range s.guardNodes() {
		var grace []string
		for _, x := range st.Resources {
			if x.Grace && x.Level == rguard.LevelCritical {
				grace = append(grace, x.GraceSentence())
			}
		}
		if !st.Halted && !st.Shedding && len(grace) == 0 {
			continue
		}
		n := noticeNode{Node: st.Node, Halted: st.Halted, Shedding: st.Shedding, Kinds: st.Kinds, Reason: st.Reason, Since: st.Since,
			Held: st.Held, UDPDropped: st.UDPDropped, Grace: grace, This: st.Node == g.Status().Node}
		if st.Shedding && !st.Halted {
			for _, x := range st.Resources {
				if x.Level == rguard.LevelCritical && x.Kind == rguard.KindMemory {
					n.Reason, n.Since = x.Sentence(), x.Since
				}
			}
		}
		if admin {
			n.RollOff, n.NoRollOff = st.RollOff, st.NoRollOff
			n.Room = true
			for _, x := range st.Resources {
				if x.Level == rguard.LevelCritical {
					n.Resources = append(n.Resources, x)
					if x.Pct >= x.Thresholds.Critical && !x.Grace {
						n.Room = false
					}
				}
			}
		}
		nodes = append(nodes, n)
	}
	out["active"] = len(nodes) > 0
	out["nodes"] = nodes
	out["admin"] = admin
	if admin {
		set := g.Settings()
		out["disk_action"], out["memory_action"] = set.DiskAction, set.MemoryAction
	}
	writeJSON(w, http.StatusOK, out)
}

// guardNodes is this node's status and, on a cluster, the others' last
// written ones (a stale one left out: its node is down or gone, which
// the Cluster page says).
func (s *Server) guardNodes() []rguard.Status {
	own := s.cfg.Guard.Status()
	out := []rguard.Status{own}
	if s.cfg.State == nil || s.cfg.Node == "" {
		return out
	}
	nodes, err := rguard.Nodes(s.cfg.State)
	if err != nil {
		return out
	}
	for _, n := range nodes {
		if n.Node == own.Node || time.Since(n.Checked) > rguard.StaleAfter {
			continue
		}
		out = append(out, n)
	}
	return out
}

// ---- the page's API -------------------------------------------------------------

func (s *Server) guardOn(w http.ResponseWriter) bool {
	if s.cfg.Guard == nil || s.cfg.State == nil {
		writeError(w, http.StatusNotFound, "resource protection is not running in this engine")
		return false
	}
	return true
}

// handleGuard is GET /api/guard: this node's resources and hold, every
// node's last status on a cluster, the settings and the history.
func (s *Server) handleGuard(w http.ResponseWriter, r *http.Request) {
	if !s.guardOn(w) {
		return
	}
	g := s.cfg.Guard
	own := g.Status()
	nodes := []map[string]any{}
	if s.cfg.Node != "" {
		all, err := rguard.Nodes(s.cfg.State)
		if err == nil {
			for _, n := range all {
				if n.Node == own.Node {
					continue
				}
				nodes = append(nodes, map[string]any{"status": n, "stale": time.Since(n.Checked) > rguard.StaleAfter})
			}
		}
	}
	hist, err := rguard.History(s.cfg.State, 200)
	if err != nil {
		hist = nil
	}
	set := g.Settings()
	writeJSON(w, http.StatusOK, map[string]any{"node": own.Node, "status": own, "nodes": nodes, "settings": set, "defaults": rguard.Defaults(),
		"platform_indexes": rguard.PlatformIndexes, "history": hist, "retry_after_s": rguard.RetryAfter, "every_s": int(rguard.Every.Seconds())})
}

// handlePutGuardSettings is PUT /api/guard/settings: the whole settings,
// validated, saved for every node, audited and in the configuration
// history; the guard acts on them at once.
func (s *Server) handlePutGuardSettings(w http.ResponseWriter, r *http.Request) {
	if !s.guardOn(w) {
		return
	}
	var req rguard.Settings
	if !decode(w, r, &req) {
		return
	}
	before, ver, err := rguard.ReadSettings(s.cfg.State)
	if err == nil {
		p, _ := principalFrom(r.Context())
		req.UpdatedAt, req.UpdatedBy = time.Now().UTC(), p.User.Name
		err = rguard.SaveSettings(s.cfg.State, req, ver)
	}
	s.audit(r, "guard.update", rguard.SettingsDoc, err, map[string]any{"settings": req.Normalized().Describe(), "before": before.Describe()})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cfg.Guard.Record(rguard.Entry{Event: "settings", By: actorOf(r).user, Detail: req.Normalized().Describe()})
	s.cfg.Guard.Kick()
	set, _, _ := rguard.ReadSettings(s.cfg.State) // best effort: the saved settings, or the defaults if the read fails
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": set})
}

// guardTarget is what the preview and the roll-off take: the
// filesystem ("" for the fullest with events), the share to reach (0
// for the resume point) and the node ("" for this one).
type guardTarget struct {
	FS        string  `json:"fs"`
	TargetPct float64 `json:"target_pct"`
	Node      string  `json:"node"`
	// Settings, for the preview, plans with settings not saved yet (the
	// page's draft).
	Settings *rguard.Settings `json:"settings,omitempty"`
}

func (t guardTarget) check() error {
	if t.TargetPct != 0 && (t.TargetPct < 1 || t.TargetPct > 99) {
		return errors.New("target_pct: from 1 to 99, or 0 for the resume point")
	}
	return nil
}

// handleGuardPreview is POST /api/guard/preview: what a roll-off would
// take now from this node's filesystem, changing nothing.
func (s *Server) handleGuardPreview(w http.ResponseWriter, r *http.Request) {
	if !s.guardOn(w) {
		return
	}
	var req guardTarget
	if !decode(w, r, &req) {
		return
	}
	if err := req.check(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Node != "" && req.Node != s.cfg.Guard.Status().Node {
		writeError(w, http.StatusBadRequest, "a preview reads this node's own disks; open the page on node "+req.Node)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	var pl rguard.Plan
	var err error
	if req.Settings != nil {
		set := req.Settings.Normalized()
		if err := set.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		pl, err = s.cfg.Guard.PreviewWith(ctx, req.FS, req.TargetPct, set)
	} else {
		pl, err = s.cfg.Guard.Preview(ctx, req.FS, req.TargetPct)
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "plan": pl})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": pl, "summary": pl.Summary()})
}

// handleGuardRollOff is POST /api/guard/rolloff: roll off now, on this
// node (or ask another node to). It starts and answers with the plan;
// the page follows the status.
func (s *Server) handleGuardRollOff(w http.ResponseWriter, r *http.Request) {
	if !s.guardOn(w) {
		return
	}
	var req guardTarget
	if !decode(w, r, &req) {
		return
	}
	if err := req.check(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	who := actorOf(r).user
	if req.Node != "" && req.Node != s.cfg.Guard.Status().Node {
		err := rguard.Ask(s.cfg.State, req.Node, rguard.Request{Action: rguard.RequestRollOff, FS: req.FS, TargetPct: req.TargetPct, By: who})
		s.audit(r, "guard.rolloff.start", req.Node, err, map[string]any{"node": req.Node, "fs": req.FS, "target_pct": req.TargetPct, "asked": true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "asked": req.Node})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	pl, err := s.cfg.Guard.RollOffNow(ctx, req.FS, req.TargetPct, who)
	s.audit(r, "guard.rolloff.start", pl.Mount, err, map[string]any{"fs": pl.FS, "target_pct": pl.TargetPct, "plan": pl.Summary(), "days": len(pl.Steps)})
	switch {
	case errors.Is(err, rguard.ErrBusy):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "a roll-off is running on this node; wait for it", "kind": "busy"})
		return
	case err != nil:
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "plan": pl})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "plan": pl, "summary": pl.Summary(), "started": len(pl.Steps) > 0})
}

// handleGuardResume is POST /api/guard/resume: lift the halt now, which
// works only when every resource is below critical (there is room).
func (s *Server) handleGuardResume(w http.ResponseWriter, r *http.Request) {
	if !s.guardOn(w) {
		return
	}
	var req struct {
		Node string `json:"node"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	who := actorOf(r).user
	if req.Node != "" && req.Node != s.cfg.Guard.Status().Node {
		err := rguard.Ask(s.cfg.State, req.Node, rguard.Request{Action: rguard.RequestResume, By: who})
		s.audit(r, "guard.resume.now", req.Node, err, map[string]any{"node": req.Node, "asked": true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "asked": req.Node})
		return
	}
	err := s.cfg.Guard.Resume(who)
	s.audit(r, "guard.resume.now", s.cfg.Guard.Status().Node, err, nil)
	if errors.Is(err, rguard.ErrNoRoom) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "no_room"})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
