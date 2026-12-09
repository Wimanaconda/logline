// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// Group-wide upgrades (docs/AGENT.md, "Upgrading a group"; D278-4). A
// rollout takes a group's agents to the engine's build in their name
// order, a batch at a time: the next batch is offered once every agent
// of the one before has passed its health check and the wait between
// batches is over. An agent passes when, after it reports the new
// version, it checks in for the health window with no input failing
// that was not failing before, its configuration taken and, when the
// rollout asks, events sent. One that fails stops the rollout and is
// asked to go back to the build it ran before; the agents already
// upgraded stay, and the rest are not offered the build.
//
// The rollout lives in the state store, so every engine of a cluster
// drives it: each check-in moves it on (the agent's own verdict, and the
// next batch when one is due), and so does a look at the page. There is
// no timer of its own to stop with an engine.

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/state"
)

const rolloutsDoc = "agent-rollouts.json"

// The rollouts kept: the running one and the last ones that ended.
const keepRollouts = 20

// A rollout's states.
const (
	RolloutRunning = "running"
	RolloutDone    = "done"
	RolloutStopped = "stopped"
	RolloutFailed  = "failed"
)

// An agent's states in a rollout.
const (
	StepPending     = "pending"
	StepOffered     = "offered"  // the next check-in offers the build
	StepUpgraded    = "upgraded" // it reports the new version; the health check runs
	StepHealthy     = "healthy"  // passed
	StepFailed      = "failed"   // failed, nothing to undo (the agent did not take the build, or undid it itself)
	StepRollingBack = "rolling back"
	StepRolledBack  = "rolled back"
	StepSkipped     = "skipped"   // left out at the start, with why
	StepCancelled   = "cancelled" // offered when the rollout stopped, and not taken
)

// RolloutOptions are a rollout's pace and its health check.
type RolloutOptions struct {
	Batch         int  `json:"batch"`          // agents at a time; 1 by default
	WaitS         int  `json:"wait_s"`         // seconds between batches; 60 by default
	HealthS       int  `json:"health_s"`       // seconds an upgraded agent must stay healthy; 120 by default
	RequireEvents bool `json:"require_events"` // the health check needs events sent in that time
	TimeoutS      int  `json:"timeout_s"`      // from the offer to a verdict; 900 by default
}

// WithDefaults fills the zero options and checks them.
func (o RolloutOptions) WithDefaults() (RolloutOptions, error) {
	if o.Batch == 0 {
		o.Batch = 1
	}
	if o.WaitS == 0 {
		o.WaitS = 60
	}
	if o.HealthS == 0 {
		o.HealthS = 120
	}
	if o.TimeoutS == 0 {
		o.TimeoutS = max(900, o.HealthS+600)
	}
	switch {
	case o.Batch < 1 || o.Batch > 100:
		return o, invalid("batch is 1 to 100 agents at a time")
	case o.WaitS < 0 || o.WaitS > 86400:
		return o, invalid("wait_s is 0 to 86400")
	case o.HealthS < 30 || o.HealthS > 3600:
		return o, invalid("health_s is 30 to 3600")
	case o.TimeoutS < o.HealthS+60 || o.TimeoutS > 86400:
		return o, invalid("timeout_s is at least health_s plus a minute, and at most 86400")
	}
	return o, nil
}

// RolloutAgent is one agent's place in a rollout.
type RolloutAgent struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	From     string    `json:"from,omitempty"` // the version it ran when the rollout started
	State    string    `json:"state"`
	Why      string    `json:"why,omitempty"`
	Batch    int       `json:"batch,omitempty"`
	Offered  time.Time `json:"offered,omitzero"`
	Upgraded time.Time `json:"upgraded,omitzero"`
	Done     time.Time `json:"done,omitzero"`
	// Failing are the inputs that were failing before the upgrade, which
	// the health check does not hold against the new build.
	Failing []string `json:"failing,omitempty"`
	// Seen is set at the agent's first check-in after the offer, and
	// Before is its upgrade state then.
	Seen   bool   `json:"seen,omitempty"`
	Before string `json:"before,omitempty"`
}

// Rollout is one group-wide upgrade.
type Rollout struct {
	ID          string         `json:"id"`
	Group       string         `json:"group"`
	Version     string         `json:"version"`
	Options     RolloutOptions `json:"options"`
	State       string         `json:"state"`
	Why         string         `json:"why,omitempty"`
	Started     time.Time      `json:"started"`
	Ended       time.Time      `json:"ended,omitzero"`
	By          string         `json:"by,omitempty"`
	Batch       int            `json:"batch"`                 // the batch offered last
	LastHealthy time.Time      `json:"last_healthy,omitzero"` // when the last agent passed
	Agents      []RolloutAgent `json:"agents"`
}

// Report is what a check-in says about an agent, for the health check.
type Report struct {
	Version      string
	Failing      []string // inputs in the failed state
	ConfigError  string
	EventsSent   int64 // since the agent started
	UpgradeState string
}

// ReportOf reads a check-in's report.
func ReportOf(req agent.CheckinRequest) Report {
	rep := Report{Version: req.Facts.Version, ConfigError: req.Status.ConfigError, EventsSent: req.Status.EventsSent, UpgradeState: req.Status.UpgradeState}
	for _, in := range req.Status.Inputs {
		if in.State == "failed" {
			rep.Failing = append(rep.Failing, in.ID)
		}
	}
	return rep
}

// ErrRolloutRunning is a start while another rollout runs.
var ErrRolloutRunning = errors.New("a group upgrade is running; stop it or let it finish first")

func (r *Registry) rollouts() ([]Rollout, error) {
	var all []Rollout
	err := state.Get(r.st, rolloutsDoc, &all)
	return all, err
}

// Rollouts lists the rollouts, the newest first, after moving the
// running one on to now.
func (r *Registry) Rollouts() ([]Rollout, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.rollouts()
	if err != nil {
		return nil, err
	}
	before := mustJSON(all)
	for i := range all {
		all[i].advance(r.Now())
	}
	if mustJSON(all) != before {
		if err := r.put(rolloutsDoc, all); err != nil {
			return nil, err
		}
	}
	out := append([]Rollout(nil), all...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return nonNil(out), nil
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v) // cannot fail: plain data
	return string(b)
}

// StartRollout starts a group's upgrade to version. agents are the
// group's agents as the caller found them: the ones it left out already
// StepSkipped with why, the rest pending; they are taken in name order.
func (r *Registry) StartRollout(group, version string, agents []RolloutAgent, opt RolloutOptions, by string) (Rollout, error) {
	opt, err := opt.WithDefaults()
	if err != nil {
		return Rollout{}, err
	}
	if !agent.VersionRe.MatchString(version) {
		return Rollout{}, invalid("%q is not a version", version)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	groups, err := r.groups()
	if err != nil {
		return Rollout{}, err
	}
	if !slices.ContainsFunc(groups, func(g Group) bool { return g.Name == group }) {
		return Rollout{}, ErrNotFound
	}
	all, err := r.rollouts()
	if err != nil {
		return Rollout{}, err
	}
	now := r.Now().UTC().Truncate(time.Second)
	for i := range all {
		all[i].advance(now)
		if all[i].State == RolloutRunning {
			return Rollout{}, ErrRolloutRunning
		}
	}
	list := append([]RolloutAgent(nil), agents...)
	sort.SliceStable(list, func(i, j int) bool { return list[i].Name+list[i].ID < list[j].Name+list[j].ID })
	pending := 0
	for i := range list {
		if list[i].State != StepSkipped {
			list[i].State, list[i].Why = StepPending, ""
			pending++
		}
	}
	if pending == 0 {
		return Rollout{}, invalid("no agent of %s needs the upgrade to %s", group, version)
	}
	ro := Rollout{ID: randomHex(6), Group: group, Version: version, Options: opt, State: RolloutRunning, Started: now, By: by, Agents: nonNil(list)}
	ro.advance(now)
	all = append(all, ro)
	if len(all) > keepRollouts {
		all = all[len(all)-keepRollouts:]
	}
	return ro, r.put(rolloutsDoc, all)
}

// StopRollout stops a running rollout: an agent offered the build and
// not upgraded yet is not offered it any more; the ones upgraded stay.
func (r *Registry) StopRollout(id, by string) (Rollout, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.rollouts()
	if err != nil {
		return Rollout{}, err
	}
	now := r.Now().UTC().Truncate(time.Second)
	for i := range all {
		ro := &all[i]
		if ro.ID != id {
			continue
		}
		if ro.State != RolloutRunning {
			return Rollout{}, invalid("the group upgrade is %s already", ro.State)
		}
		ro.end(now, RolloutStopped, "stopped by "+by)
		return *ro, r.put(rolloutsDoc, all)
	}
	return Rollout{}, ErrNotFound
}

// RolloutAction is what a check-in answers an agent in a rollout.
type RolloutAction struct {
	Offer    string // the version to offer, or ""
	Rollback bool   // ask the agent to go back to its previous build
}

// RolloutCheckin feeds an agent's check-in to the rollouts and answers
// what to tell it. It writes only when something changed.
func (r *Registry) RolloutCheckin(id string, rep Report) (RolloutAction, error) {
	// Most check-ins meet no running upgrade, nor an agent rolling back:
	// the cache says so without a fresh read.
	if seen, err := cached[[]Rollout](r, rolloutsDoc); err != nil || !slices.ContainsFunc(seen, func(ro Rollout) bool {
		return ro.State == RolloutRunning || slices.ContainsFunc(ro.Agents, func(a RolloutAgent) bool { return a.ID == id && a.State == StepRollingBack })
	}) {
		return RolloutAction{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.rollouts()
	if err != nil || len(all) == 0 {
		return RolloutAction{}, err
	}
	before := mustJSON(all)
	now := r.Now().UTC()
	var act RolloutAction
	for i := range all {
		ro := &all[i]
		for j := range ro.Agents {
			if ro.Agents[j].ID == id {
				ro.observe(j, rep, now)
			}
		}
		ro.advance(now)
		for j := range ro.Agents {
			ra := &ro.Agents[j]
			if ra.ID != id {
				continue
			}
			switch {
			case ra.State == StepOffered && ro.State == RolloutRunning && rep.Version != ro.Version:
				act.Offer = ro.Version
			case ra.State == StepRollingBack && rep.Version == ro.Version:
				act.Rollback = true
			}
		}
	}
	if mustJSON(all) != before {
		if err := r.put(rolloutsDoc, all); err != nil {
			return act, err
		}
	}
	return act, nil
}

// observe takes agent j's check-in.
func (ro *Rollout) observe(j int, rep Report, now time.Time) {
	ra := &ro.Agents[j]
	switch ra.State {
	case StepOffered:
		if ro.State != RolloutRunning {
			return
		}
		if rep.Version == ro.Version {
			ra.State, ra.Upgraded = StepUpgraded, now
			return
		}
		// What fails before the upgrade is not the new build's doing.
		ra.Failing = rep.Failing
		// The agent's upgrade state from before the offer (an earlier
		// upgrade undone, say) is not this one's verdict: a change after
		// the offer that says the build failed is, and so is the agent
		// saying it will not take a version that failed on it lately.
		us := rep.UpgradeState
		if !ra.Seen {
			ra.Seen, ra.Before = true, us
		}
		mentions := strings.Contains(us, ro.Version)
		refused := mentions && strings.Contains(us, "not taken")
		failed := mentions && us != ra.Before && (strings.Contains(us, "failed") || strings.Contains(us, "undone"))
		if refused || failed {
			ro.fail(j, now, "the agent did not take the build: "+us, false)
		}
	case StepUpgraded:
		if rep.Version != ro.Version {
			why := "it went back to " + rep.Version + " on its own"
			if rep.UpgradeState != "" {
				why += ": " + rep.UpgradeState
			}
			ro.fail(j, now, why, false)
			return
		}
		if rep.ConfigError != "" {
			ro.fail(j, now, "the new build refused its configuration: "+rep.ConfigError, true)
			return
		}
		var fresh []string
		for _, in := range rep.Failing {
			if !slices.Contains(ra.Failing, in) {
				fresh = append(fresh, in)
			}
		}
		if len(fresh) > 0 {
			ro.fail(j, now, "failing inputs after the upgrade: "+strings.Join(fresh, ", "), true)
			return
		}
		if now.Sub(ra.Upgraded) >= time.Duration(ro.Options.HealthS)*time.Second {
			if ro.Options.RequireEvents && rep.EventsSent == 0 {
				ro.fail(j, now, fmt.Sprintf("it sent no events in the %d seconds after the upgrade", ro.Options.HealthS), true)
				return
			}
			ra.State, ra.Done = StepHealthy, now
			if now.After(ro.LastHealthy) {
				ro.LastHealthy = now
			}
		}
	case StepRollingBack:
		if rep.Version != ro.Version {
			ra.State, ra.Done = StepRolledBack, now
		}
	}
}

// fail ends the rollout over agent j: it rolls back when it runs the new
// build and rollback says so, and the agents offered the build and not
// upgraded are not offered it any more.
func (ro *Rollout) fail(j int, now time.Time, why string, rollback bool) {
	ra := &ro.Agents[j]
	ra.Why, ra.Done = why, now
	ra.State = StepFailed
	if rollback {
		ra.State = StepRollingBack
	}
	ro.end(now, RolloutFailed, ra.Name+": "+why)
}

// end closes a running rollout.
func (ro *Rollout) end(now time.Time, st, why string) {
	if ro.State != RolloutRunning {
		return
	}
	ro.State, ro.Why, ro.Ended = st, why, now.UTC().Truncate(time.Second)
	for k := range ro.Agents {
		if ro.Agents[k].State == StepOffered {
			ro.Agents[k].State, ro.Agents[k].Why = StepCancelled, "the group upgrade "+st+" before this agent took the build"
		}
	}
}

// advance moves a running rollout on to now: an agent with no verdict
// within the timeout fails, and the next batch is offered once the last
// one passed and the wait is over.
func (ro *Rollout) advance(now time.Time) {
	if ro.State != RolloutRunning {
		return
	}
	timeout := time.Duration(ro.Options.TimeoutS) * time.Second
	inFlight := 0
	for j := range ro.Agents {
		ra := &ro.Agents[j]
		if ra.State != StepOffered && ra.State != StepUpgraded {
			continue
		}
		if now.Sub(ra.Offered) > timeout {
			mins := ro.Options.TimeoutS / 60
			if ra.State == StepOffered {
				ro.fail(j, now, fmt.Sprintf("it did not take the build within %d minutes (silent, or its download failed)", mins), false)
			} else {
				ro.fail(j, now, fmt.Sprintf("it did not pass the health check within %d minutes of the offer", mins), true)
			}
			return
		}
		inFlight++
	}
	if inFlight > 0 {
		return
	}
	if !slices.ContainsFunc(ro.Agents, func(a RolloutAgent) bool { return a.State == StepPending }) {
		ro.end(now, RolloutDone, "")
		return
	}
	if ro.Batch > 0 && now.Before(ro.LastHealthy.Add(time.Duration(ro.Options.WaitS)*time.Second)) {
		return
	}
	offered := 0
	for j := range ro.Agents {
		ra := &ro.Agents[j]
		if ra.State != StepPending {
			continue
		}
		if offered == 0 {
			ro.Batch++
		}
		ra.State, ra.Offered, ra.Batch = StepOffered, now, ro.Batch
		offered++
		if offered == ro.Options.Batch {
			break
		}
	}
	if offered == 0 {
		ro.end(now, RolloutDone, "")
	}
}
