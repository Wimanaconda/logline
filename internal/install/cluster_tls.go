// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/state"
)

// `logline cluster tls` (docs/CLUSTER.md, "Encrypting the cluster's own
// traffic"; D414-15 on): the steps that move a running cluster's own
// traffic to TLS and back, run as root on a data or ingest node, from a
// shell or from the Cluster page through the root helper. A step finds
// what the cluster is like, plans (cluster.PlanTLS), says what it will do
// and how long writes may pause, then moves the nodes phase by phase
// through the membership, which every node's reconciler (the witness's
// sync) renders and, where the level needs it, restarts for. After each
// phase it waits until every node it moved shows the change from the
// outside, the quorum holds and a write goes through; a phase that does
// not get there undoes the whole step. Writes are tried through every
// node all along, and the longest time no write went through is said at
// the end.

// ClusterTLSOptions drive one run.
type ClusterTLSOptions struct {
	// Enable is the direction: true moves on, false steps back.
	Enable bool
	// All runs every step in that direction, one after the other.
	All bool
	// Step, when set, is the step the operator saw in the preview: a run
	// whose next step is another is refused (the page's preview is out of
	// date).
	Step   string
	DryRun bool
	Actor  string
	// Planned is shown each plan before it runs (the CLI prints it).
	Planned func(cluster.TLSPlan)
	// Confirm is asked before a step that changes something; nil goes on.
	Confirm func(cluster.TLSPlan) bool
	Client  *ch.Client
	// Poll and Wait are the pause between two looks and the bound of one
	// wait; zero is 2 s and 3 minutes.
	Poll, Wait time.Duration
	// FlipLead is how far ahead the flip's time is set: zero is 20 s, or
	// 80 s when a witness restarts in it (its sync runs every minute).
	FlipLead time.Duration
	Now      func() time.Time
}

// ClusterTLSResult is what a run did.
type ClusterTLSResult struct {
	Plans []cluster.TLSPlan `json:"plans"`
	Done  []string          `json:"done,omitempty"`
	// Pauses are the longest times no write went through, per phase.
	Pauses     []TLSPause `json:"pauses,omitempty"`
	RolledBack bool       `json:"rolled_back,omitempty"`
	Notes      []string   `json:"notes,omitempty"`
	// Bundles are the witness certificate files written.
	Bundles []string `json:"bundles,omitempty"`
}

// TLSPause is one phase's measured pause.
type TLSPause struct {
	Step  string `json:"step"`
	Phase string `json:"phase"`
	// Cluster is the longest time no node took a write; Nodes the
	// longest per node (a node whose own ClickHouse restarts takes none
	// meanwhile).
	Cluster time.Duration            `json:"cluster_ms"`
	Nodes   map[string]time.Duration `json:"nodes_ms,omitempty"`
}

// MarshalJSON writes the durations in milliseconds.
func (t TLSPause) MarshalJSON() ([]byte, error) {
	nodes := map[string]int64{}
	for k, v := range t.Nodes {
		nodes[k] = v.Milliseconds()
	}
	return json.Marshal(struct {
		Step    string           `json:"step"`
		Phase   string           `json:"phase"`
		Cluster int64            `json:"cluster_ms"`
		Nodes   map[string]int64 `json:"nodes_ms,omitempty"`
	}{t.Step, t.Phase, t.Cluster.Milliseconds(), nodes})
}

// ErrTLSRefused wraps a refusal of a step.
var ErrTLSRefused = errors.New("refused")

// ErrTLSCancelled is a step the operator said no to.
var ErrTLSCancelled = errors.New("cancelled")

type tlsRun struct {
	ctx    context.Context
	p      Paths
	sys    *Sys
	opt    ClusterTLSOptions
	loc    cluster.Local
	client *ch.Client
	st     state.Store
	res    *ClusterTLSResult
	conf   *tls.Config // root's, toward the other nodes
	bare   *tls.Config // the same without a certificate, to see who asks for one
	mon    *writeMonitor
	change *changeRun
	// before is the membership as the step found it.
	before *cluster.Membership
}

// ClusterTLS runs the next step (or every step, with All) one way.
func ClusterTLS(ctx context.Context, p Paths, sys *Sys, opt ClusterTLSOptions) (res ClusterTLSResult, err error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Poll <= 0 {
		opt.Poll = 2 * time.Second
	}
	if opt.Wait <= 0 {
		opt.Wait = 3 * time.Minute
	}
	run, err := openTLSRun(ctx, p, sys, opt, &res)
	if err != nil {
		return res, err
	}
	defer run.st.Close()
	for {
		done, err := run.one()
		if err != nil || !opt.All || done || opt.DryRun {
			return res, err
		}
	}
}

func openTLSRun(ctx context.Context, p Paths, sys *Sys, opt ClusterTLSOptions, res *ClusterTLSResult) (*tlsRun, error) {
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("this host is not in a cluster")
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleEngine) {
		return nil, fmt.Errorf("the TLS steps run on a data or ingest node; %s is a witness", loc.This)
	}
	r := &tlsRun{ctx: ctx, p: p, sys: sys, opt: opt, loc: loc, res: res}
	r.client = opt.Client
	if r.client == nil {
		if r.client, err = installedClient(p); err != nil {
			return nil, err
		}
	}
	st, _, err := OpenState(ctx, p, r.client)
	if err != nil {
		return nil, fmt.Errorf("state store: %w", err)
	}
	r.st = st
	if r.conf, err = RootClusterTLS(p); err != nil {
		return nil, err
	}
	r.bare = r.conf.Clone()
	r.bare.GetClientCertificate = nil
	r.change = &changeRun{ctx: ctx, p: p, sys: sys, loc: loc, client: r.client, st: st, res: &ClusterChangeResult{}, opt: ClusterChangeOptions{Poll: opt.Poll, Wait: opt.Wait, Now: opt.Now}}
	return r, nil
}

func (r *tlsRun) note(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	r.res.Notes = append(r.res.Notes, msg)
	r.sys.Log.Warnf("%s", msg)
}

// one plans and runs one step; done says there was nothing left to do.
func (r *tlsRun) one() (done bool, err error) {
	m, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return false, err
	}
	r.loc.Membership = m
	facts := r.gather(m)
	plan := cluster.PlanTLS(facts, r.opt.Enable)
	// A node that has just restarted (the step before, in a run of
	// --all) can take a few seconds to have its replicas writable and its
	// Keeper in the quorum again: a refusal is looked at again for up to
	// half a minute before it stands.
	for i := 0; plan.Refused() && !r.opt.DryRun && !r.sys.Rehearsal && i < 10; i++ {
		select {
		case <-r.ctx.Done():
			return false, r.ctx.Err()
		case <-time.After(3 * time.Second):
		}
		if m, _, err = readMembership(r.st, r.loc.ID); err != nil {
			return false, err
		}
		r.loc.Membership = m
		facts = r.gather(m)
		plan = cluster.PlanTLS(facts, r.opt.Enable)
	}
	r.res.Plans = append(r.res.Plans, plan)
	if r.opt.Planned != nil {
		r.opt.Planned(plan)
	}
	if plan.Step == "" {
		return true, nil
	}
	if r.opt.DryRun {
		return false, nil
	}
	if plan.Refused() {
		return false, fmt.Errorf("%w: %s (first: %s)", ErrTLSRefused, plan.Refuse[0].Why, plan.Refuse[0].First)
	}
	if r.opt.Step != "" && plan.Step != r.opt.Step && len(r.res.Done) == 0 {
		return false, fmt.Errorf("%w: the next step is %s, not %s (the preview is out of date; look again)", ErrTLSRefused, plan.Step, r.opt.Step)
	}
	if r.opt.Confirm != nil && !r.opt.Confirm(plan) {
		return false, ErrTLSCancelled
	}
	start := r.opt.Now()
	defer func() {
		if r.sys.Rehearsal {
			return
		}
		auditRoot(r.p, r.sys, auth.AuditEvent{Event: "cluster.tls." + strings.ReplaceAll(plan.Step, "-", "_"), Actor: r.opt.Actor, Via: "cli", Target: r.loc.Name, OK: err == nil, Error: errString(err),
			Details: map[string]any{"cluster": r.loc.ID, "step": plan.Step, "enable": plan.Enable, "phases": len(plan.Phases), "rolled_back": r.res.RolledBack, "pauses": r.res.Pauses, "bundles": r.res.Bundles, "seconds": int(r.opt.Now().Sub(start).Seconds())}})
	}()
	if err := r.runStep(plan); err != nil {
		return false, err
	}
	r.res.Done = append(r.res.Done, plan.Step)
	// A certificates step that left a witness without its certificate
	// stops there: the next one needs the witness's install.
	if plan.Step == cluster.StepCerts && len(plan.Bundles) > 0 {
		return true, nil
	}
	return false, nil
}

// runStep records the step, runs its phases with the write monitor on,
// and undoes it when a phase fails.
func (r *tlsRun) runStep(plan cluster.TLSPlan) (err error) {
	log := r.sys.Log
	before, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return err
	}
	r.before = &before
	if _, err := r.update(func(m *cluster.Membership) error {
		if m.TLS == nil {
			m.TLS = &cluster.TLSState{}
		}
		m.TLS.Step = &cluster.TLSStep{Name: plan.Step, By: r.loc.This, Started: r.opt.Now().UTC()}
		return nil
	}); err != nil {
		return err
	}
	defer func() {
		if _, cerr := r.update(func(m *cluster.Membership) error {
			if m.TLS != nil {
				m.TLS.Step = nil
				if *m.TLS == (cluster.TLSState{}) {
					m.TLS = nil
				}
			}
			return nil
		}); cerr != nil {
			r.note("the step's record was not cleared (%v); the next step takes it over after %s", cerr, cluster.TLSStepStale)
		}
	}()
	if plan.Step == cluster.StepCerts {
		for _, w := range plan.Bundles {
			path, err := r.witnessBundle(w)
			if err != nil {
				return fmt.Errorf("the witness %s's certificate: %w", w, err)
			}
			r.res.Bundles = append(r.res.Bundles, path)
		}
	}
	if !r.sys.Rehearsal {
		r.mon = startWriteMonitor(r.ctx, r.p, r.loc, before, r.client)
		defer r.mon.stop()
	}
	for i, ph := range plan.Phases {
		log.Step(fmt.Sprintf("[%d/%d] %s", i+1, len(plan.Phases), ph.Says))
		from := r.opt.Now()
		perr := r.runPhase(plan, ph)
		if r.mon != nil {
			pause := r.mon.pause(from, r.opt.Now())
			pause.Step, pause.Phase = plan.Step, ph.Says
			r.res.Pauses = append(r.res.Pauses, pause)
			log.Infof("writes: %s", pause.Describe())
		}
		if perr == nil {
			continue
		}
		r.note("%v", perr)
		log.Step("Undoing the step")
		r.res.RolledBack = true
		if uerr := r.undo(before, plan); uerr != nil {
			return fmt.Errorf("%w; undoing the step: %v (logline cluster tls status shows where each node is; enable or disable goes on from there)", perr, uerr)
		}
		return fmt.Errorf("%w; the step was undone and the cluster is as it was before it", perr)
	}
	return nil
}

// Describe says a pause in words.
func (t TLSPause) Describe() string {
	names := make([]string, 0, len(t.Nodes))
	for n := range t.Nodes {
		names = append(names, n)
	}
	sort.Strings(names)
	var per []string
	for _, n := range names {
		per = append(per, fmt.Sprintf("%s %.1f s", n, t.Nodes[n].Seconds()))
	}
	return fmt.Sprintf("the longest time no node took a write was %.1f s (the longest per node: %s)", t.Cluster.Seconds(), strings.Join(per, ", "))
}

// runPhase moves one phase's nodes and waits for them.
func (r *tlsRun) runPhase(plan cluster.TLSPlan, ph cluster.TLSPhase) error {
	log := r.sys.Log
	if plan.Clients != nil {
		on := *plan.Clients
		if _, err := r.update(func(m *cluster.Membership) error {
			if m.TLS == nil {
				m.TLS = &cluster.TLSState{}
			}
			m.TLS.Clients = on
			return nil
		}); err != nil {
			return err
		}
		return r.waitClients(on)
	}
	// A phase that restarts Keepers sets a time for it (D414-18): the
	// nodes it restarts wait for it, and meanwhile every Keeper client
	// moves its session off the Keepers that go (a reload), so none waits
	// for its session's timeout. At the flip the ones that go are those
	// left on the old side, which the quorum leaves; in a phase of one
	// they are the one that restarts.
	var at time.Time
	var avoid []string
	if ph.Restart {
		lead := r.opt.FlipLead
		if lead <= 0 {
			lead = 30 * time.Second
			for _, name := range ph.Nodes {
				if n := r.loc.Node(name); n != nil && n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine) {
					lead = 80 * time.Second // its sync runs every minute
				}
			}
		}
		if !ph.Flip {
			r.handOffLead(ph)
		}
		at = r.opt.Now().Add(lead).UTC()
		in := map[string]bool{}
		for _, n := range ph.Nodes {
			in[n] = true
		}
		for _, k := range r.loc.Keepers() {
			switch {
			case ph.Flip && !in[k.Name] && (k.TLS >= cluster.TLSKeeper) != (ph.To >= cluster.TLSKeeper):
				avoid = append(avoid, k.Name)
			case !ph.Flip && in[k.Name]:
				avoid = append(avoid, k.Name)
			}
		}
		if ph.Flip {
			log.Infof("the flip is at %s: %s restart then, and writes stop until they are back and the quorum has a leader", at.Format("15:04:05 UTC"), strings.Join(ph.Nodes, ", "))
		} else {
			log.Infof("%s restarts at %s, once the Keeper clients have moved off it", strings.Join(ph.Nodes, ", "), at.Format("15:04:05 UTC"))
		}
	}
	// This node's own files are applied beside the wait for the sessions
	// to move: a node the phase restarts restarts at its time.
	r.change.noApply = ph.Restart
	m, err := r.update(func(m *cluster.Membership) error {
		for _, name := range ph.Nodes {
			if n := m.Node(name); n != nil {
				n.TLS = ph.To
			}
		}
		if m.TLS != nil && m.TLS.Step != nil {
			m.TLS.Step.Batch, m.TLS.Step.At, m.TLS.Step.Avoid, m.TLS.Step.Flip = nil, time.Time{}, nil, false
			if ph.Restart {
				m.TLS.Step.Batch, m.TLS.Step.At, m.TLS.Step.Avoid, m.TLS.Step.Flip = ph.Nodes, at, avoid, ph.Flip
			}
		}
		return nil
	})
	r.change.noApply = false
	if err != nil {
		return err
	}
	if ph.Restart {
		applied := make(chan struct{})
		go func() {
			defer close(applied)
			r.change.applyHere(m)
		}()
		if len(avoid) > 0 {
			r.waitAvoided(avoid, at, ph.Flip)
		}
		// A last look before the time: a node the phase restarts, or a
		// Keeper the quorum needs, that stopped answering calls the phase
		// off before anything restarts (D414-19).
		why := r.lastLook(ph, at)
		if why == "" {
			// The go: the phase's nodes restart on it alone.
			if err := r.confirm(at); err != nil {
				why = "the phase could not be confirmed in Keeper: " + err.Error()
			}
		}
		if why != "" {
			// Written without this node's apply: the phase's own apply
			// holds this host's lock until the time, and finds no go.
			r.change.noApply = true
			_, err := r.update(func(m *cluster.Membership) error {
				for _, name := range ph.Nodes {
					if n, b := m.Node(name), r.prevLevel(name); n != nil {
						n.TLS = b
					}
				}
				if m.TLS != nil && m.TLS.Step != nil {
					m.TLS.Step.Batch, m.TLS.Step.At, m.TLS.Step.Avoid, m.TLS.Step.Flip = nil, time.Time{}, nil, false
				}
				return nil
			})
			r.change.noApply = false
			<-applied
			if err != nil {
				return fmt.Errorf("%s; nothing restarted, as the phase was not confirmed, but its record was not taken back: %w", why, err)
			}
			if m, _, rerr := readMembership(r.st, r.loc.ID); rerr == nil {
				r.change.applyHere(m)
			}
			return fmt.Errorf("the phase was called off before its time, nothing restarted: %s", why)
		}
		<-applied
	}
	// The wait for each node runs from the phase's time (or now, when
	// this node's own apply came back after it).
	wait := r.opt.Wait
	if ph.Restart {
		if d := at.Sub(r.opt.Now()); d > 0 {
			wait += d
		}
	}
	for _, name := range ph.Nodes {
		n := r.loc.Node(name)
		if n == nil {
			continue
		}
		if err := r.waitNode(*n, ph.To, ph.Restart, wait); err != nil {
			return err
		}
	}
	return r.waitHealthy(ph)
}

// lastLook waits until a few seconds before a restart phase's time and
// looks again at what it needs: every node it restarts answers (a data
// or ingest node's ClickHouse, a Keeper's port), and so does every other
// Keeper; "" when all do.
func (r *tlsRun) lastLook(ph cluster.TLSPhase, at time.Time) string {
	if r.sys.Rehearsal {
		return ""
	}
	if d := at.Add(-goReadAhead - 4*time.Second).Sub(r.opt.Now()); d > 0 {
		select {
		case <-r.ctx.Done():
			return r.ctx.Err().Error()
		case <-time.After(d):
		}
	}
	in := map[string]bool{}
	for _, n := range ph.Nodes {
		in[n] = true
	}
	var down []string
	for _, n := range r.loc.Nodes {
		ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
		switch {
		case n.KeeperID != 0 && !dialOK(ctx, cluster.KeeperSecureAddr(n)) && !dialOK(ctx, cluster.KeeperAddr(n)):
			down = append(down, fmt.Sprintf("Keeper %d (%s)", n.KeeperID, n.Name))
		case in[n.Name] && n.Has(cluster.RoleEngine) && !dialOK(ctx, net.JoinHostPort(n.Addr, strconv.Itoa(cluster.HTTPSPort))):
			down = append(down, n.Name+"'s ClickHouse")
		}
		cancel()
	}
	if len(down) == 0 {
		return ""
	}
	return strings.Join(down, ", ") + " stopped answering"
}

// confirm writes the go of the phase at at into Keeper, through this
// node's Keeper or another's.
func (r *tlsRun) confirm(at time.Time) error {
	if r.sys.Rehearsal {
		return nil
	}
	q := &Sys{Log: &Log{Out: io.Discard}}
	var last error = errors.New("no Keeper")
	for _, k := range r.loc.Keepers() {
		host := k.Addr
		if k.Name == r.loc.This {
			host = "127.0.0.1"
		}
		ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		err := keeperSet(ctx, q, r.p, host, TLSGoNode, at.UTC().Format(time.RFC3339Nano))
		cancel()
		if err == nil {
			r.sys.Log.Infof("the phase is confirmed for %s", at.Format("15:04:05 UTC"))
			return nil
		}
		last = err
	}
	return last
}

// prevLevel is a node's level when the step started.
func (r *tlsRun) prevLevel(name string) cluster.TLSLevel {
	if r.before != nil {
		if n := r.before.Node(name); n != nil {
			return n.TLS
		}
	}
	return cluster.TLSPlain
}

// waitAvoided waits, until the flip's time, for every data and ingest
// node's Keeper session to be off the Keepers the flip leaves behind; a
// node that has not moved by then is said, and the flip goes ahead.
func (r *tlsRun) waitAvoided(avoid []string, at time.Time, flip bool) {
	if r.sys.Rehearsal {
		return
	}
	hosts := map[string]string{}
	for _, name := range avoid {
		if n := r.loc.Node(name); n != nil {
			hosts[n.Addr] = name
		}
	}
	var behind []string
	for r.opt.Now().Before(at.Add(-2 * time.Second)) {
		behind = behind[:0]
		for _, n := range r.loc.With(cluster.RoleEngine) {
			c, err := r.open(n)
			if err != nil {
				behind = append(behind, n.Name+" (not reached)")
				continue
			}
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			res, err := c.Query(ctx, "SELECT host FROM system.zookeeper_connection")
			cancel()
			if err != nil || len(res.Rows) == 0 {
				behind = append(behind, n.Name+" (no session)")
				continue
			}
			host := strings.TrimPrefix(fmt.Sprint(res.Rows[0][0]), "secure://")
			if k, ok := hosts[host]; ok {
				behind = append(behind, n.Name+" (on "+k+")")
			}
		}
		if len(behind) == 0 {
			if flip {
				r.sys.Log.Infof("every Keeper session is off %s, which the flip leaves behind", strings.Join(avoid, ", "))
			} else {
				r.sys.Log.Infof("every Keeper session is off %s before it restarts", strings.Join(avoid, ", "))
			}
			return
		}
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(r.opt.Poll):
		}
	}
	if len(behind) > 0 {
		r.note("at the flip some Keeper sessions were still on %s: %s; they move after their timeout", strings.Join(avoid, ", "), strings.Join(behind, ", "))
	}
}

// update reads, changes and writes the membership, and brings this
// node's files to it at once, as a change to a node does.
//
// This node's own ClickHouse restarts during a step, so a write that
// fails is tried again for up to two minutes before the step gives up.
func (r *tlsRun) update(fn func(m *cluster.Membership) error) (cluster.Membership, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		m, err := r.change.update(fn)
		if err == nil {
			r.loc.Membership = m
			return m, nil
		}
		if r.sys.Rehearsal || time.Now().After(deadline) {
			return m, err
		}
		select {
		case <-r.ctx.Done():
			return m, err
		case <-time.After(2 * time.Second):
		}
	}
}

// waitNode waits until a node shows its new level from the outside.
func (r *tlsRun) waitNode(n cluster.Node, to cluster.TLSLevel, restart bool, wait time.Duration) error {
	if r.sys.Rehearsal {
		return nil
	}
	start := r.opt.Now()
	what := fmt.Sprintf("%s at %s", n.Name, to)
	var last error
	deadline := start.Add(wait)
	for {
		ok, why := r.shows(n, to, restart)
		if ok {
			r.sys.Log.Infof("%s: %s (%s)", n.Name, why, r.opt.Now().Sub(start).Round(time.Second))
			return nil
		}
		last = errors.New(why)
		if r.opt.Now().After(deadline) {
			return fmt.Errorf("%s: not within %s: %v", what, wait.Round(time.Second), last)
		}
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-time.After(r.opt.Poll):
		}
	}
}

// shows says whether a node's servers are at a level, as seen from here.
func (r *tlsRun) shows(n cluster.Node, to cluster.TLSLevel, restart bool) (bool, string) {
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	witness := n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine)
	if n.KeeperID != 0 {
		secure := dialOK(ctx, cluster.KeeperSecureAddr(n))
		plain := dialOK(ctx, cluster.KeeperAddr(n))
		switch {
		case to >= cluster.TLSKeeper && !secure:
			return false, "its Keeper's TLS port is not open yet"
		case to < cluster.TLSKeeper && secure:
			return false, "its Keeper's TLS port is still open"
		case to >= cluster.TLSStrict && plain:
			return false, "its Keeper's plain port is still open"
		case to < cluster.TLSStrict && !plain:
			return false, "its Keeper's plain port is not open yet"
		}
	}
	if !witness && (to >= cluster.TLSStrict) != r.refusesBare(ctx, n) {
		if to >= cluster.TLSStrict {
			return false, "its ClickHouse does not ask for a certificate yet"
		}
		return false, "its ClickHouse still asks for a certificate"
	}
	if witness && to >= cluster.TLSStrict && !r.refusesBare(ctx, n) {
		return false, "its Keeper does not ask for a certificate yet"
	}
	if !witness && to >= cluster.TLSCerts {
		c, err := r.peerCert(ctx, n)
		if err != nil {
			return false, "its certificate: " + err.Error()
		}
		if !c.Client {
			return false, "its certificate has the server purpose alone yet"
		}
		if rot := r.loc.TLSRotated(); !rot.IsZero() && !c.NotBefore.Add(time.Hour).After(rot) {
			return false, "its certificate is from before the rotation"
		}
	}
	switch {
	case to >= cluster.TLSStrict:
		return true, "asks every client for a certificate"
	case to >= cluster.TLSKeeper && n.KeeperID != 0:
		return true, "its Keeper is on TLS"
	case to >= cluster.TLSCerts:
		return true, "presents a certificate with both purposes"
	}
	return true, "plain"
}

// refusesBare says whether a node refuses a client with no certificate.
func (r *tlsRun) refusesBare(ctx context.Context, n cluster.Node) bool {
	if n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine) {
		_, err := cluster.ProbeKeeperTLS(ctx, cluster.KeeperSecureAddr(n), r.bare)
		return err != nil && certRequired(err)
	}
	return httpsRefusesBareClient(ctx, net.JoinHostPort(n.Addr, strconv.Itoa(cluster.HTTPSPort)), r.bare)
}

// peerCert reads the certificate a node's HTTPS port serves.
func (r *tlsRun) peerCert(ctx context.Context, n cluster.Node) (CertDetails, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: r.conf}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(n.Addr, strconv.Itoa(cluster.HTTPSPort)))
	if err != nil {
		return CertDetails{}, err
	}
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok || len(tc.ConnectionState().PeerCertificates) == 0 {
		return CertDetails{}, errors.New("no certificate")
	}
	return detailsOf(tc.ConnectionState().PeerCertificates[0]), nil
}

func dialOK(ctx context.Context, addr string) bool {
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close() // best effort: it answered
	return true
}

// waitClients waits until every data and ingest node's ClickHouse holds
// its Keeper session on the port the clients' flag names.
func (r *tlsRun) waitClients(on bool) error {
	if r.sys.Rehearsal {
		return nil
	}
	want := cluster.KeeperPort
	if on {
		want = cluster.KeeperSecurePort
	}
	for _, n := range r.loc.With(cluster.RoleEngine) {
		c, err := r.open(n)
		if err != nil {
			return fmt.Errorf("node %s: %w", n.Name, err)
		}
		start := r.opt.Now()
		err = r.change.waitFor(fmt.Sprintf("%s's Keeper session on port %d", n.Name, want), func() (bool, error) {
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
			defer cancel()
			res, err := c.Query(ctx, "SELECT port FROM system.zookeeper_connection")
			if err != nil {
				return false, err
			}
			if len(res.Rows) == 0 {
				return false, errors.New("no Keeper session")
			}
			if got := toInt(res.Rows[0][0]); got != int64(want) {
				return false, fmt.Errorf("on port %d", got)
			}
			return true, nil
		})
		if err != nil {
			return err
		}
		r.sys.Log.Infof("%s: its Keeper session is on port %d (%s)", n.Name, want, r.opt.Now().Sub(start).Round(time.Second))
	}
	return r.waitHealthy(cluster.TLSPhase{})
}

func (r *tlsRun) open(n cluster.Node) (*ch.Client, error) {
	if n.Name == r.loc.This {
		return r.client, nil
	}
	return DataNodeClient(r.p, n)
}

// waitHealthy waits until the quorum has a leader with a majority of
// the Keepers behind it and a write goes through.
func (r *tlsRun) waitHealthy(ph cluster.TLSPhase) error {
	if r.sys.Rehearsal {
		return nil
	}
	keepers := r.loc.Keepers()
	maj := len(keepers)/2 + 1
	start := r.opt.Now()
	err := r.change.waitFor("the quorum and a write", func() (bool, error) {
		in, leader := 0, ""
		for _, k := range keepers {
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			info, err := r.probe(ctx, k)
			cancel()
			if err == nil && info.InQuorum() {
				in++
				if info.State == "leader" {
					leader = k.Name
				}
			}
		}
		if len(keepers) > 0 && (in < maj || leader == "") {
			return false, fmt.Errorf("%d of %d Keepers in the quorum, leader %q", in, len(keepers), leader)
		}
		ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		defer cancel()
		if err := r.writeOnce(ctx); err != nil {
			return false, fmt.Errorf("a write: %w", err)
		}
		return true, nil
	})
	if err == nil && len(ph.Nodes) > 0 {
		r.sys.Log.Infof("the quorum holds and writes go through (%s)", r.opt.Now().Sub(start).Round(time.Second))
	}
	return err
}

// probe asks a Keeper on whichever client port answers: the TLS one
// first once it is open.
func (r *tlsRun) probe(ctx context.Context, k cluster.Node) (cluster.KeeperInfo, error) {
	if dialOK(ctx, cluster.KeeperSecureAddr(k)) {
		return cluster.ProbeKeeperTLS(ctx, cluster.KeeperSecureAddr(k), r.conf)
	}
	return cluster.ProbeKeeper(ctx, cluster.KeeperAddr(k))
}

// writeOnce writes the step's check document through this node, or
// another data node when this one's ClickHouse does not take it.
func (r *tlsRun) writeOnce(ctx context.Context) error {
	doc := []byte(fmt.Sprintf(`{"by":%q,"at":%q}`, r.loc.This, r.opt.Now().UTC().Format(time.RFC3339Nano)))
	if _, err := r.st.Write(tlsCheckDoc(r.loc.This), doc, state.Any); err == nil {
		return nil
	} else if len(r.loc.With(cluster.RoleData)) <= 1 {
		return err
	}
	var last error
	for _, n := range r.loc.With(cluster.RoleData) {
		if n.Name == r.loc.This {
			continue
		}
		c, err := DataNodeClient(r.p, n)
		if err != nil {
			last = err
			continue
		}
		st, err := state.OpenClickHouse(ctx, c, state.MetaDatabase, 0)
		if err != nil {
			last = err
			continue
		}
		_, err = st.Write(tlsCheckDoc(r.loc.This), doc, state.Any)
		_ = st.Close() // best effort: one write
		if err == nil {
			return nil
		}
		last = err
	}
	return last
}

func tlsCheckDoc(node string) string { return "cluster/tls-check/" + node + ".json" }

// handOffLead asks another Keeper to take the lead before a phase
// restarts the leader's node, so the quorum need not choose one while it
// is down.
func (r *tlsRun) handOffLead(ph cluster.TLSPhase) {
	if r.sys.Rehearsal {
		return
	}
	restarting := map[string]bool{}
	for _, n := range ph.Nodes {
		restarting[n] = true
	}
	var leader *cluster.Node
	var followers []cluster.Node
	for _, k := range r.loc.Keepers() {
		ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		info, err := r.probe(ctx, k)
		cancel()
		switch {
		case err != nil || !info.InQuorum():
		case info.State == "leader":
			k := k
			leader = &k
		case !restarting[k.Name]:
			followers = append(followers, k)
		}
	}
	if leader == nil || !restarting[leader.Name] || len(followers) == 0 {
		return
	}
	to := followers[0]
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	addr, conf := cluster.KeeperAddr(to), (*tls.Config)(nil)
	if dialOK(ctx, cluster.KeeperSecureAddr(to)) {
		addr, conf = cluster.KeeperSecureAddr(to), r.conf
	}
	if _, err := cluster.RequestLead(ctx, addr, conf); err != nil {
		r.note("Keeper %d (%s) did not take the lead before %s restarts (%v); the quorum chooses another when it goes", to.KeeperID, to.Name, leader.Name, err)
		return
	}
	deadline := r.opt.Now().Add(15 * time.Second)
	for r.opt.Now().Before(deadline) {
		pctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		info, err := r.probe(pctx, to)
		cancel()
		if err == nil && info.State == "leader" {
			r.sys.Log.Infof("Keeper %d (%s) took the lead from %s before its restart", to.KeeperID, to.Name, leader.Name)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	r.note("Keeper %d (%s) was asked to take the lead and has not yet; %s restarts anyway", to.KeeperID, to.Name, leader.Name)
}

// undo brings every node back to its level before the step, and the
// clients' flag too, with the same phases the other way.
func (r *tlsRun) undo(before cluster.Membership, plan cluster.TLSPlan) error {
	now, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return err
	}
	var back []cluster.TLSPhase
	switch {
	case plan.Clients != nil:
		back = []cluster.TLSPhase{{Nodes: plan.Phases[0].Nodes, To: -1, Says: "the Keeper clients back"}}
	case plan.Step == cluster.StepKeeper || plan.Step == cluster.StepKeeperOff:
		to := cluster.TLSCerts
		if plan.Step == cluster.StepKeeperOff {
			to = cluster.TLSKeeper
		}
		// From where the nodes are now: the ones the step moved go back,
		// through a flip of their own when the quorum moved with them.
		back = onlyMoved(cluster.FlipPhases(now, to, ""), now, before)
		for _, n := range now.Nodes {
			if b := before.Node(n.Name); b != nil && n.KeeperID == 0 && n.TLS != b.TLS {
				back = append(back, cluster.TLSPhase{Nodes: []string{n.Name}, To: b.TLS, Says: "marked back: " + n.Name})
			}
		}
	default:
		for _, n := range now.Nodes {
			b := before.Node(n.Name)
			if b == nil || b.TLS == n.TLS {
				continue
			}
			back = append(back, cluster.TLSPhase{Nodes: []string{n.Name}, To: b.TLS, Restart: plan.Phases[0].Restart, Says: n.Name + " back to " + b.TLS.String()})
		}
	}
	var errs []string
	for i, ph := range back {
		r.sys.Log.Step(fmt.Sprintf("[back %d/%d] %s", i+1, len(back), ph.Says))
		if plan.Clients != nil {
			was := before.TLSClients()
			if err := r.runPhase(cluster.TLSPlan{Clients: &was}, ph); err != nil {
				errs = append(errs, err.Error())
			}
			continue
		}
		if err := r.runPhase(cluster.TLSPlan{}, ph); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// onlyMoved keeps, of the phases, the nodes whose level the step changed.
func onlyMoved(phases []cluster.TLSPhase, now, before cluster.Membership) []cluster.TLSPhase {
	var out []cluster.TLSPhase
	for _, ph := range phases {
		var nodes []string
		for _, name := range ph.Nodes {
			n, b := now.Node(name), before.Node(name)
			if n != nil && b != nil && n.TLS != b.TLS {
				nodes = append(nodes, name)
			}
		}
		if len(nodes) > 0 {
			ph.Nodes = nodes
			out = append(out, ph)
		}
	}
	return out
}

// gather finds what the plan needs.
func (r *tlsRun) gather(m cluster.Membership) cluster.TLSFacts {
	now := r.opt.Now()
	f := cluster.TLSFacts{Membership: m, This: r.loc.This, Keepers: map[string]cluster.TLSKeeperFact{}, Replicas: map[string]cluster.ReplicaFact{}, Versions: map[string]string{}, Certs: map[string]cluster.CertFact{}, ClientCerts: map[string]bool{}, Now: now,
		Less: func(a, b string) bool {
			c, ok := CompareVersions(a, b)
			if !ok {
				return a < b
			}
			return c < 0
		}}
	if r.sys.Rehearsal {
		for _, n := range m.Nodes {
			f.Keepers[n.Name] = cluster.TLSKeeperFact{InQuorum: true, Reachable: true, Secure: n.TLS >= cluster.TLSKeeper}
			f.Replicas[n.Name] = cluster.ReplicaFact{Answering: true}
			f.Certs[n.Name] = cluster.CertFact{Client: true, NotAfter: now.AddDate(2, 0, 0)}
			f.ClientCerts[n.Name] = true
			f.Versions[n.Name] = MinTLSVersionForRehearsal
		}
		return f
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, k := range m.Keepers() {
		wg.Add(1)
		go func(k cluster.Node) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.ctx, 6*time.Second)
			defer cancel()
			fact := cluster.TLSKeeperFact{}
			info, err := r.probe(ctx, k)
			switch {
			case err == nil:
				fact.Reachable, fact.InQuorum, fact.State, fact.Leader = true, info.InQuorum(), info.State, info.State == "leader"
			case errors.Is(err, cluster.ErrKeeperNotServing):
				fact.Reachable, fact.Error = true, err.Error()
			default:
				fact.Error = shortErr(err)
			}
			fact.Secure = dialOK(ctx, cluster.KeeperSecureAddr(k))
			mu.Lock()
			f.Keepers[k.Name] = fact
			mu.Unlock()
		}(k)
	}
	for _, n := range m.With(cluster.RoleEngine) {
		wg.Add(1)
		go func(n cluster.Node) {
			defer wg.Done()
			fact := r.change.replicaFact(n)
			mu.Lock()
			f.Replicas[n.Name] = fact
			mu.Unlock()
			ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
			defer cancel()
			if c, err := r.peerCert(ctx, n); err == nil {
				mu.Lock()
				f.Certs[n.Name] = cluster.CertFact{NotAfter: c.NotAfter, Client: c.Client, Issued: c.NotBefore}
				mu.Unlock()
			}
		}(n)
	}
	wg.Wait()
	for name, v := range ClusterVersions(r.ctx, r.client, r.st) {
		f.Versions[name] = v.Engine
		if v.TLSClient != "" {
			f.ClientCerts[name] = true
			if n := m.Node(name); n != nil && n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine) {
				if t, err := time.Parse(time.RFC3339, v.TLSClient); err == nil {
					f.Certs[name] = cluster.CertFact{NotAfter: t, Client: true, Issued: t.AddDate(-2, 0, 0)}
				}
			}
		}
	}
	if round, _, err := cluster.ReadUpgradeRound(r.st); err == nil {
		f.Round = round
	}
	return f
}

// MinTLSVersionForRehearsal is the version a rehearsal's nodes are taken
// to run.
const MinTLSVersionForRehearsal = cluster.MinTLSVersion

// writeMonitor writes through every data and ingest node's ClickHouse
// twice a second and keeps when each write went through, so the step can
// say how long writes paused.
type writeMonitor struct {
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
	ok     map[string][]time.Time
}

func startWriteMonitor(ctx context.Context, p Paths, loc cluster.Local, m cluster.Membership, local *ch.Client) *writeMonitor {
	mctx, cancel := context.WithCancel(ctx)
	w := &writeMonitor{cancel: cancel, ok: map[string][]time.Time{}}
	for _, n := range m.With(cluster.RoleEngine) {
		c := local
		if n.Name != loc.This {
			var err error
			if c, err = DataNodeClient(p, n); err != nil {
				continue
			}
		}
		w.wg.Add(1)
		go func(name string, c *ch.Client) {
			defer w.wg.Done()
			doc := tlsCheckDoc("monitor-" + name)
			// The store is opened once (opening it runs its DDL) and
			// opened again only after a failure.
			var st *state.ClickHouse
			defer func() {
				if st != nil {
					_ = st.Close() // best effort: the monitor is done
				}
			}()
			for {
				var err error
				if st == nil {
					wctx, wcancel := context.WithTimeout(mctx, 5*time.Second)
					st, err = state.OpenClickHouse(wctx, c, state.MetaDatabase, time.Hour)
					wcancel()
				}
				if err == nil {
					_, err = st.Write(doc, []byte(`{"at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`"}`), state.Any)
				}
				if err == nil {
					w.mu.Lock()
					w.ok[name] = append(w.ok[name], time.Now())
					w.mu.Unlock()
				}
				select {
				case <-mctx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
			}
		}(n.Name, c)
	}
	return w
}

func (w *writeMonitor) stop() {
	w.cancel()
	w.wg.Wait()
}

// pause is the longest time between from and to no write went through,
// over every node and per node.
func (w *writeMonitor) pause(from, to time.Time) TLSPause {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := TLSPause{Nodes: map[string]time.Duration{}}
	var all []time.Time
	for name, ts := range w.ok {
		p.Nodes[name] = longestGap(ts, from, to)
		all = append(all, ts...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Before(all[j]) })
	p.Cluster = longestGap(all, from, to)
	return p
}

// longestGap is the longest stretch between from and to with no time in
// ts (sorted), the ends counting from the last before from and up to the
// first after to.
func longestGap(ts []time.Time, from, to time.Time) time.Duration {
	prev := from
	for _, t := range ts {
		if !t.After(from) {
			prev = t
		}
	}
	var gap time.Duration
	for _, t := range ts {
		if !t.After(prev) {
			continue
		}
		if d := t.Sub(prev); d > gap {
			gap = d
		}
		prev = t
		if t.After(to) {
			break
		}
	}
	if prev.Before(to) {
		if d := to.Sub(prev); d > gap {
			gap = d
		}
	}
	return gap
}

// TLSBundle is a witness's certificate, made on a data node: the witness
// has no CA key (docs/CLUSTER.md, "The witness"). Root's alone, used
// once, like a join bundle.
type TLSBundle struct {
	Cluster string `json:"cluster"`
	Node    string `json:"node"`
	Cert    string `json:"cert"`
	Key     string `json:"key"`
	CA      string `json:"ca"`
	Made    string `json:"made"`
}

// WitnessBundlePath is where a witness's certificate file is written.
func WitnessBundlePath(name string) string { return "/root/tls-" + name + ".json" }

// witnessBundle writes a witness's certificate file on this node.
func (r *tlsRun) witnessBundle(name string) (string, error) {
	return WriteWitnessBundle(r.p, r.sys, r.loc, name, r.opt.Now())
}

// WriteWitnessBundle issues a witness's certificate from this node's
// copy of the cluster's CA and writes it, with its key, to
// /root/tls-<name>.json (0600).
func WriteWitnessBundle(p Paths, sys *Sys, loc cluster.Local, name string, now time.Time) (string, error) {
	n := loc.Node(name)
	if n == nil {
		return "", fmt.Errorf("the cluster has no node named %s", name)
	}
	if !n.Has(cluster.RoleWitness) || n.Has(cluster.RoleEngine) {
		return "", fmt.Errorf("%s is not a witness: a data or ingest node issues its own certificate", name)
	}
	ca, err := LoadLocalCA(p.CACert(), p.CAKey())
	if err != nil {
		return "", fmt.Errorf("the cluster's CA: %w", err)
	}
	caPEM, err := os.ReadFile(p.CACert())
	if err != nil {
		return "", err
	}
	names, ips := []string{"localhost", name}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP(n.Addr)}
	certPEM, keyPEM, err := ca.NodeCert(names, ips)
	if err != nil {
		return "", err
	}
	b := TLSBundle{Cluster: loc.ID, Node: name, Cert: string(certPEM), Key: string(keyPEM), CA: string(caPEM), Made: now.UTC().Format(time.RFC3339)}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return "", err
	}
	path := p.j(strings.TrimPrefix(WitnessBundlePath(name), "/"))
	if err := sys.WriteFile(path, append(data, '\n'), 0o600, "", ""); err != nil {
		return "", err
	}
	return path, nil
}

// InstallWitnessBundle is `logline cluster tls install --bundle FILE` on
// a witness: the certificate, its key and the CA in place, readable by
// the Keeper's user, its record in Keeper saying so, and the file
// removed. Nothing restarts: the Keeper takes the certificate up at the
// keeper step.
func InstallWitnessBundle(ctx context.Context, p Paths, sys *Sys, path, version string) (CertDetails, error) {
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return CertDetails{}, err
	}
	if !ok {
		return CertDetails{}, errors.New("this host is not in a cluster")
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleWitness) || self.Has(cluster.RoleEngine) {
		return CertDetails{}, errors.New("this host is not a witness: a data or ingest node issues its own certificate")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the file root names on its own command line
	if err != nil {
		return CertDetails{}, err
	}
	var b TLSBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return CertDetails{}, fmt.Errorf("%s: %w", path, err)
	}
	if b.Cluster != loc.ID || b.Node != loc.This {
		return CertDetails{}, fmt.Errorf("the file is for node %s of cluster %s; this is node %s of %s", b.Node, b.Cluster, loc.This, loc.ID)
	}
	if _, err := tls.X509KeyPair([]byte(b.Cert), []byte(b.Key)); err != nil {
		return CertDetails{}, fmt.Errorf("the certificate and key do not go together: %w", err)
	}
	if err := sys.Dir(p.WitnessTLS(), 0o750, "", ClickHouseUser); err != nil {
		return CertDetails{}, err
	}
	for _, f := range []struct {
		path  string
		data  string
		mode  os.FileMode
		group string
	}{
		{p.WitnessCA(), b.CA, 0o644, ""},
		{p.WitnessKey(), b.Key, 0o640, ClickHouseUser},
		{p.WitnessCert(), b.Cert, 0o644, ""},
	} {
		if err := sys.WriteFile(f.path, []byte(f.data), f.mode, "", f.group); err != nil {
			return CertDetails{}, err
		}
	}
	d, err := ReadCertDetails(p.WitnessCert())
	if err != nil {
		return d, err
	}
	if !sys.Rehearsal {
		if _, err := RecordWitnessSelf(ctx, p, sys, loc, version); err != nil {
			sys.Log.Warnf("not recorded in Keeper yet (%v): the witness's sync records it within a minute", err)
		}
		if err := os.Remove(path); err != nil {
			sys.Log.Warnf("%s not removed: %v; remove it, it holds the key", path, err)
		}
	}
	return d, nil
}

// ClusterTLSStatus is `logline cluster tls status`: the plan of the next
// step both ways, with what was found, and nothing changed.
func ClusterTLSStatus(ctx context.Context, p Paths, sys *Sys, client *ch.Client) (cluster.Local, cluster.TLSPlan, cluster.TLSPlan, cluster.TLSFacts, error) {
	var res ClusterTLSResult
	r, err := openTLSRun(ctx, p, sys, ClusterTLSOptions{Client: client, Now: time.Now, Poll: 2 * time.Second, Wait: time.Minute}, &res)
	if err != nil {
		return cluster.Local{}, cluster.TLSPlan{}, cluster.TLSPlan{}, cluster.TLSFacts{}, err
	}
	defer r.st.Close()
	m, _, err := readMembership(r.st, r.loc.ID)
	if err != nil {
		return r.loc, cluster.TLSPlan{}, cluster.TLSPlan{}, cluster.TLSFacts{}, err
	}
	r.loc.Membership = m
	f := r.gather(m)
	return r.loc, cluster.PlanTLS(f, true), cluster.PlanTLS(f, false), f, nil
}

// ClusterTLSRotate is `logline cluster tls rotate`: every data and ingest
// node issues itself new certificates (a reload takes them up), and each
// witness gets a new certificate file to install. Nothing pauses.
func ClusterTLSRotate(ctx context.Context, p Paths, sys *Sys, actor string, client *ch.Client) (bundles []string, err error) {
	var res ClusterTLSResult
	r, err := openTLSRun(ctx, p, sys, ClusterTLSOptions{Client: client, Now: time.Now, Poll: 2 * time.Second, Wait: 3 * time.Minute}, &res)
	if err != nil {
		return nil, err
	}
	defer r.st.Close()
	defer func() {
		if !sys.Rehearsal {
			auditRoot(p, sys, auth.AuditEvent{Event: "cluster.tls.rotate", Actor: actor, Via: "cli", Target: r.loc.Name, OK: err == nil, Error: errString(err), Details: map[string]any{"cluster": r.loc.ID, "bundles": bundles}})
		}
	}()
	now := time.Now().UTC()
	m, err := r.update(func(m *cluster.Membership) error {
		if m.TLS == nil {
			m.TLS = &cluster.TLSState{}
		}
		m.TLS.Rotated = now
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, n := range m.Nodes {
		if n.TLS < cluster.TLSCerts {
			continue
		}
		if n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine) {
			path, err := WriteWitnessBundle(p, sys, r.loc, n.Name, now)
			if err != nil {
				return bundles, err
			}
			bundles = append(bundles, path)
			continue
		}
		if err := r.waitNode(n, n.TLS, false, r.opt.Wait); err != nil {
			return bundles, err
		}
	}
	return bundles, nil
}
