// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/ops"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/state"
)

// A node's upgrade from the Cluster page (docs/decisions/UPGRADE-UI.md,
// "A cluster"). The page is served by one engine and the upgrade runs on
// another node, through that node's own helper, so the request travels
// through the cluster's state store: the engine the page is on writes
// cluster/upgrades/requests/<node>.json, the engine of that node reads
// it (RunClusterUpgrades), starts the same jobs a single host's page
// starts, and writes what they print to cluster/upgrades/status/<node>.json,
// which the page reads back. The node's engine restarts during its
// upgrade; the new one finds the status and goes on following the job.

const (
	upgradeRequestPrefix = "cluster/upgrades/requests/"
	upgradeStatusPrefix  = "cluster/upgrades/status/"
	// upgradeRequestTTL is how old a request may be when its node first
	// sees it: a request written while the node was down is not run
	// hours later.
	upgradeRequestTTL = 15 * time.Minute
	// upgradeOutputMax bounds the output a status carries.
	upgradeOutputMax = 64 << 10
	// upgradePoll is how often a node looks for a request, and follows
	// its job.
	upgradePoll = 2 * time.Second
)

// The steps a node can be asked for.
const (
	stepCheck         = "check"
	stepUpgrade       = "upgrade"
	stepRollbackCheck = "rollback-check"
	stepRollback      = "rollback"
)

// nodeUpgradeRequest is what the page asks of a node.
type nodeUpgradeRequest struct {
	ID            string    `json:"id"`
	Node          string    `json:"node"`
	Step          string    `json:"step"`
	Version       string    `json:"version"`
	Force         bool      `json:"force,omitempty"`
	AcceptLicense bool      `json:"accept_license,omitempty"`
	Actor         string    `json:"actor"`
	From          string    `json:"from"` // the node whose page asked
	At            time.Time `json:"at"`
}

// nodeUpgradeJob is one job a request ran on the node.
type nodeUpgradeJob struct {
	Op    string `json:"op"`
	ID    string `json:"id"`
	State string `json:"state"` // running, done, failed
	Error string `json:"error,omitempty"`
}

// nodeUpgradeStatus is what the node says of the request it ran.
type nodeUpgradeStatus struct {
	Node    string           `json:"node"`
	Request string           `json:"request"`
	Step    string           `json:"step"`
	Version string           `json:"version"`
	State   string           `json:"state"` // running, done, failed, expired
	Jobs    []nodeUpgradeJob `json:"jobs"`
	Offset  int64            `json:"offset"` // where the current job's output was read up to
	Output  string           `json:"output"` // the jobs' output, the last 64 KiB
	Stdout  string           `json:"stdout,omitempty"`
	Error   string           `json:"error,omitempty"`
	Engine  string           `json:"engine"` // the engine that wrote this, by version
	Started time.Time        `json:"started"`
	Updated time.Time        `json:"updated"`
	Ended   *time.Time       `json:"ended,omitempty"`
}

func readDoc[T any](st state.Store, name string) (*T, error) {
	data, _, err := st.Read(name)
	if errors.Is(err, state.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &v, nil
}

func writeDoc(st state.Store, name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = st.Write(name, data, state.Any)
	return err
}

// handleClusterUpgrades is GET /api/cluster/upgrades: each node's last
// request and what it says of it.
func (s *Server) handleClusterUpgrades(w http.ResponseWriter, r *http.Request) {
	st := s.cfg.ClusterState
	loc, ok, err := install.LoadCluster(s.paths())
	if st == nil || err != nil || !ok {
		writeError(w, http.StatusNotFound, "this host is not a cluster node")
		return
	}
	type nodeView struct {
		Node    string              `json:"node"`
		Request *nodeUpgradeRequest `json:"request,omitempty"`
		Status  *nodeUpgradeStatus  `json:"status,omitempty"`
	}
	out := []nodeView{}
	for _, n := range loc.Nodes {
		v := nodeView{Node: n.Name}
		v.Request, _ = readDoc[nodeUpgradeRequest](st, upgradeRequestPrefix+n.Name+".json") // best effort: an unreadable request shows as none
		v.Status, _ = readDoc[nodeUpgradeStatus](st, upgradeStatusPrefix+n.Name+".json")    // best effort: as above
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out, "this": loc.This})
}

// handleClusterUpgradeRequest is POST /api/cluster/upgrades/{node}:
// {"step": "check|upgrade|rollback-check|rollback", "version", "confirm",
// "force", "accept_license"}. The order the cluster is upgraded in is
// the page's refusal before the node's own (D234-2); force passes both.
func (s *Server) handleClusterUpgradeRequest(w http.ResponseWriter, r *http.Request) {
	st := s.cfg.ClusterState
	loc, ok, err := install.LoadCluster(s.paths())
	if st == nil || err != nil || !ok {
		writeError(w, http.StatusNotFound, "this host is not a cluster node")
		return
	}
	var req struct {
		Step          string `json:"step"`
		Version       string `json:"version"`
		Confirm       string `json:"confirm"`
		Force         bool   `json:"force"`
		AcceptLicense bool   `json:"accept_license"`
	}
	if !decodeUpTo(w, r, &req, 16<<10) {
		return
	}
	name := r.PathValue("node")
	node := loc.Node(name)
	if node == nil {
		writeError(w, http.StatusNotFound, "no node "+name+" in the cluster")
		return
	}
	// The witness runs no engine: this node relays the request through
	// Keeper (#330, D330-1), which the witness's minute timer reads
	// since 1.4.0. One on an older release is upgraded from its shell.
	if node.Has(cluster.RoleWitness) && !node.Has(cluster.RoleEngine) {
		self := loc.Self()
		if self == nil || !self.Has(cluster.RoleEngine) {
			writeError(w, http.StatusConflict, "this node cannot relay to the witness")
			return
		}
		vs := install.ClusterVersions(r.Context(), s.cfg.Client, st)
		if v, ok := vs[name]; !ok || v.Engine == "" {
			writeJSON(w, http.StatusConflict, map[string]any{"kind": "witness", "error": fmt.Sprintf("%s has no version record yet, so it cannot be told whether it takes requests from this page; upgrade it from its shell with the new binary (sudo ./logline upgrade --check, then sudo ./logline upgrade)", name)})
			return
		} else if c, ok := install.CompareVersions(v.Engine, witnessFromPage); ok && c < 0 {
			writeJSON(w, http.StatusConflict, map[string]any{"kind": "witness", "error": fmt.Sprintf("%s runs %s, which takes no request from this page (%s and later do); upgrade it from its shell this once with the new binary (sudo ./logline upgrade --check, then sudo ./logline upgrade)", name, v.Engine, witnessFromPage)})
			return
		}
	}
	switch req.Step {
	case stepCheck, stepUpgrade, stepRollbackCheck, stepRollback:
	default:
		writeError(w, http.StatusBadRequest, "the step is check, upgrade, rollback-check or rollback")
		return
	}
	if !release.ValidVersion(req.Version) && (req.Step != stepRollbackCheck || req.Version != "") {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not a release version, such as 1.4.1", req.Version))
		return
	}
	if (req.Step == stepUpgrade || req.Step == stepRollback) && strings.TrimSpace(req.Confirm) != req.Version {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("type the version, %s, to confirm", req.Version))
		return
	}
	// One node at a time: nothing runs on another node meanwhile, and
	// this node's last request has ended.
	for _, n := range loc.Nodes {
		cur, _ := readDoc[nodeUpgradeStatus](st, upgradeStatusPrefix+n.Name+".json") // best effort: an unreadable status does not hold the cluster up
		if cur != nil && cur.State == "running" && time.Since(cur.Updated) < 10*time.Minute {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s runs %s of %s now, asked by %s; one node at a time", n.Name, cur.Step, cur.Version, s.requestActor(st, n.Name)))
			return
		}
		pending, _ := readDoc[nodeUpgradeRequest](st, upgradeRequestPrefix+n.Name+".json") // best effort: as above
		if pending != nil && (cur == nil || cur.Request != pending.ID) && time.Since(pending.At) < time.Minute {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s has a request it has not taken yet (%s of %s); wait for it to start", n.Name, pending.Step, pending.Version))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if (req.Step == stepCheck || req.Step == stepUpgrade) && !req.Force {
		rep := s.clusterReport(ctx)
		if next := nextInOrder(rep.Order, req.Version); next != nil && next.Node != name {
			writeJSON(w, http.StatusConflict, map[string]any{"kind": "order", "next": next.Node,
				"error": fmt.Sprintf("%s comes first: the cluster is upgraded in order (%s), and %s is step %d; %s", next.Node, orderLine(rep.Order), next.Node, next.Step, next.Why)})
			return
		}
	}
	a := actorOf(r)
	nr := nodeUpgradeRequest{ID: ops.NewRequestID(time.Now()), Node: name, Step: req.Step, Version: req.Version, Force: req.Force, AcceptLicense: req.AcceptLicense, Actor: a.user, From: loc.This, At: time.Now().UTC()}
	err = writeDoc(st, upgradeRequestPrefix+name+".json", nr)
	s.audit(r, "cluster.upgrade.request", name, err, map[string]any{"step": nr.Step, "version": nr.Version, "force": nr.Force, "request": nr.ID})
	if err != nil {
		writeError(w, http.StatusBadGateway, "the cluster's state store: "+err.Error())
		return
	}
	// An upgrade or a rollback of a node tells every signed-in session on
	// every engine.
	from := ""
	if v, ok := install.ClusterVersions(ctx, s.cfg.Client, st)[name]; ok {
		from = v.Engine
	}
	s.noticeForRequest(nr, loc, node.Has(cluster.RoleWitness) && !node.Has(cluster.RoleEngine), from)
	writeJSON(w, http.StatusAccepted, nr)
}

func (s *Server) requestActor(st state.Store, node string) string {
	if r, _ := readDoc[nodeUpgradeRequest](st, upgradeRequestPrefix+node+".json"); r != nil { // best effort: the name is for the message
		return r.Actor
	}
	return "someone"
}

// nextInOrder is the first node in the upgrade order not yet on version
// (no record counts as behind); nil when every node is.
func nextInOrder(order []install.UpgradeStep, version string) *install.UpgradeStep {
	for i := range order {
		s := &order[i]
		if s.Engine == "" {
			return s
		}
		if c, ok := install.CompareVersions(s.Engine, version); ok && c < 0 {
			return s
		}
	}
	return nil
}

func orderLine(order []install.UpgradeStep) string {
	var names []string
	for _, s := range order {
		names = append(names, s.Node)
	}
	return strings.Join(names, ", ")
}

// RunClusterUpgrades takes the requests addressed to this node from the
// store and runs them through this node's helper until ctx ends. It
// keeps the status in the store, so an engine that restarts under the
// upgrade it runs picks the job up again.
func (s *Server) RunClusterUpgrades(ctx context.Context, node string) {
	st := s.cfg.ClusterState
	if st == nil || node == "" {
		return
	}
	t := time.NewTicker(upgradePoll)
	defer t.Stop()
	for {
		if err := s.clusterUpgradeTick(ctx, st, node); err != nil {
			s.cfg.Logger.Warn("cluster upgrade request", "err", err.Error())
		}
		// A witness's request is run by the node whose page asked: it
		// relays it through Keeper (#330).
		if loc, ok, err := install.LoadCluster(s.paths()); err == nil && ok {
			for _, n := range loc.With(cluster.RoleWitness) {
				if n.Has(cluster.RoleEngine) {
					continue
				}
				if err := s.witnessUpgradeTick(ctx, st, node, n.Name); err != nil {
					s.cfg.Logger.Warn("cluster upgrade request for the witness", "witness", n.Name, "err", err.Error())
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// clusterUpgradeTick advances this node's request by one look: a new
// request starts its first job, a running job's output is copied, an
// ended one starts the next or ends the request.
func (s *Server) clusterUpgradeTick(ctx context.Context, st state.Store, node string) error {
	return s.upgradeTick(ctx, st, node, false)
}

// witnessFromPage is the first release whose witness takes a request
// from the Cluster page.
const witnessFromPage = "1.4.0"

// witnessUpgradeTick advances a witness's request when this node's page
// asked for it: this node runs the jobs, relaying through Keeper.
func (s *Server) witnessUpgradeTick(ctx context.Context, st state.Store, self, witness string) error {
	req, err := readDoc[nodeUpgradeRequest](st, upgradeRequestPrefix+witness+".json")
	if err != nil || req == nil || req.From != self {
		return err
	}
	return s.upgradeTick(ctx, st, witness, true)
}

// upgradeTick is one look at node's request; relay says the jobs run
// here for a witness.
func (s *Server) upgradeTick(ctx context.Context, st state.Store, node string, relay bool) error {
	req, err := readDoc[nodeUpgradeRequest](st, upgradeRequestPrefix+node+".json")
	if err != nil || req == nil {
		return err
	}
	stName := upgradeStatusPrefix + node + ".json"
	cur, err := readDoc[nodeUpgradeStatus](st, stName)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if cur != nil && cur.Request == req.ID && cur.State != "running" {
		return nil
	}
	if cur == nil || cur.Request != req.ID {
		cur = &nodeUpgradeStatus{Node: node, Request: req.ID, Step: req.Step, Version: req.Version, State: "running", Jobs: []nodeUpgradeJob{}, Started: now}
		if now.Sub(req.At) > upgradeRequestTTL {
			cur.State, cur.Error, cur.Ended = "expired", fmt.Sprintf("the request of %s reached this node %s later; ask again", req.At.Format(time.RFC3339), now.Sub(req.At).Round(time.Second)), &now
			return s.putStatus(st, stName, cur)
		}
	}
	client := s.opsClient()
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if len(cur.Jobs) == 0 {
		first := s.firstNodeJob(req)
		if relay && first != "upgrade-fetch" {
			first = "cluster-witness-upgrade"
		}
		return s.startNodeJob(tctx, st, stName, cur, req, first)
	}
	last := &cur.Jobs[len(cur.Jobs)-1]
	j, err := client.Status(tctx, last.ID, cur.Offset)
	var ref *ops.Refusal
	switch {
	case errors.As(err, &ref) && ref.Message == "no such job":
		last.State, last.Error = "failed", "the job is gone from this node"
		cur.State, cur.Error, cur.Ended, cur.Updated = "failed", last.Error, &now, now
		return s.putStatus(st, stName, cur)
	case err != nil:
		// The helper restarting under the upgrade: the next look tries
		// again; the status says when this node last looked.
		if now.Sub(cur.Updated) < 10*time.Second {
			return nil
		}
		cur.Updated = now
		return s.putStatus(st, stName, cur)
	}
	if j.State == "running" && j.Output == "" && now.Sub(cur.Updated) < 10*time.Second {
		return nil
	}
	if j.Output != "" {
		cur.Output = tailText(cur.Output+j.Output, upgradeOutputMax)
	}
	cur.Offset = j.Offset
	cur.Updated = now
	if j.State == "running" {
		return s.putStatus(st, stName, cur)
	}
	last.State, last.Error = j.State, j.Error
	if j.Stdout != "" {
		cur.Stdout = j.Stdout
	}
	if j.State != "done" {
		cur.State, cur.Error, cur.Ended = "failed", j.Error, &now
		return s.putStatus(st, stName, cur)
	}
	switch {
	case last.Op == "upgrade-fetch" && relay:
		// The release is staged here now, for the witness to take in.
		cur.Offset = 0
		return s.startNodeJob(tctx, st, stName, cur, req, "cluster-witness-upgrade")
	case last.Op == "upgrade-fetch":
		cur.Offset = 0
		return s.startNodeJob(tctx, st, stName, cur, req, "upgrade-staged-check")
	case last.Op == "upgrade-rollback-check" && req.Step == stepRollback:
		// The rollback follows its own check of the same version here,
		// as the helper requires.
		cur.Offset = 0
		return s.startNodeJob(tctx, st, stName, cur, req, "upgrade-rollback")
	}
	cur.State, cur.Ended = "done", &now
	return s.putStatus(st, stName, cur)
}

// firstNodeJob is the step a request starts with: a check fetches the
// release first unless it is staged here already.
func (s *Server) firstNodeJob(req *nodeUpgradeRequest) string {
	switch req.Step {
	case stepCheck:
		if _, err := (release.Staging{Dir: s.paths().Upgrades()}).Read(req.Version); err == nil {
			return "upgrade-staged-check"
		}
		return "upgrade-fetch"
	case stepUpgrade:
		return "upgrade"
	default:
		// The rollback-check, and the rollback after its own check.
		return "upgrade-rollback-check"
	}
}

func (s *Server) startNodeJob(ctx context.Context, st state.Store, stName string, cur *nodeUpgradeStatus, req *nodeUpgradeRequest, op string) error {
	params := ops.Params{"version": req.Version}
	if req.Force && op != "upgrade-fetch" {
		params["force"] = "true"
	}
	switch op {
	case "upgrade", "upgrade-rollback":
		params["confirm"] = req.Version
		if op == "upgrade-rollback" {
			delete(params, "force")
		}
	case "upgrade-rollback-check":
		delete(params, "force")
	}
	if op == "upgrade" && req.AcceptLicense {
		params["accept_license"] = "true"
	}
	if op == "cluster-witness-upgrade" {
		params = ops.Params{"node": req.Node, "step": req.Step, "version": req.Version, "request": req.ID, "confirm": req.Version}
		if req.Force {
			params["force"] = "true"
		}
		if req.AcceptLicense {
			params["accept_license"] = "true"
		}
	}
	now := time.Now().UTC()
	j, err := s.opsClient().Start(ctx, ops.Request{Op: op, Params: params, Actor: req.Actor + " (from " + req.From + ")", Via: "cluster", RequestID: req.ID})
	if err != nil {
		cur.State, cur.Error, cur.Ended, cur.Updated = "failed", err.Error(), &now, now
		cur.Output = tailText(cur.Output+"error: "+err.Error()+"\n", upgradeOutputMax)
		return s.putStatus(st, stName, cur)
	}
	cur.Jobs = append(cur.Jobs, nodeUpgradeJob{Op: op, ID: j.ID, State: "running"})
	cur.Offset, cur.Updated = 0, now
	cur.Output = tailText(cur.Output+"$ "+j.Command+"\n", upgradeOutputMax)
	return s.putStatus(st, stName, cur)
}

func (s *Server) putStatus(st state.Store, name string, cur *nodeUpgradeStatus) error {
	cur.Engine = s.cfg.Version
	if cur.Updated.IsZero() {
		cur.Updated = time.Now().UTC()
	}
	return writeDoc(st, name, cur)
}

// tailText keeps the last max bytes of s, from a line's start.
func tailText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[len(s)-max:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}
