// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// Staged rollouts of a configuration version to a group (docs/AGENT.md,
// "Deploying a configuration"; D310-4). A rollout moves a group's agents
// from the version the group runs to another: first a canary set (named
// agents, or a percentage of the group's), then the rest in batches. An
// agent passes when it reports the configuration with the new version
// taken, then keeps checking in for the health window with no input of
// the configuration failing that was not failing before and no
// configuration error. An agent that refuses the configuration, goes
// back from it on its own (its trial), or fails the health window, fails;
// failures past the rollout's allowance halt it, and every agent goes
// back to the version the group runs, which is the rollback. A rollout
// that ends well deploys the version to the group.
//
// Like the group upgrades (rollout.go) it lives in the state store and
// moves on at the agents' check-ins and at a look at the page.

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

const configRolloutsDoc = "agent-config-rollouts.json"

// The configuration rollouts kept, the running ones and the last ones
// that ended.
const keepConfigRollouts = 30

// A configuration rollout's states.
const (
	CRRunning    = "running"
	CRPaused     = "paused"      // the canaries passed; waiting for an operator's continue
	CRDone       = "done"        // deployed to the group
	CRHalted     = "halted"      // too many failures: rolled back
	CRRolledBack = "rolled back" // an operator rolled it back
)

// An agent's states in a configuration rollout.
const (
	CSPending     = "pending"
	CSOffered     = "offered" // its check-ins carry the new version
	CSApplied     = "applied" // it reports the configuration taken; the health window runs
	CSHealthy     = "healthy" // passed
	CSFailed      = "failed"  // refused it, went back from it, or failed the health window
	CSRollingBack = "rolling back"
	CSRolledBack  = "rolled back"
	CSSkipped     = "skipped" // left out at the start, with why; it takes the version once deployed
)

// ConfigRolloutOptions are a configuration rollout's stages and its
// health check.
type ConfigRolloutOptions struct {
	Canary        []string `json:"canary,omitempty"` // agent ids for the first stage, in place of the percent
	CanaryPercent int      `json:"canary_percent"`   // of the group's agents in the first stage, at least one; 10 by default
	BatchPercent  int      `json:"batch_percent"`    // of the group's agents in each later stage; 100 (the rest at once) by default
	Pause         bool     `json:"pause"`            // wait for an operator's continue after the canaries
	WaitS         int      `json:"wait_s"`           // between a stage passing and the next; 30 by default
	HealthS       int      `json:"health_s"`         // how long an agent must stay healthy; 60 by default
	MaxFailures   int      `json:"max_failures"`     // failures absorbed before the rollout halts; 0 halts at the first
	TimeoutS      int      `json:"timeout_s"`        // from an offer to a verdict; 600 by default
}

// WithDefaults fills the zero options and checks them.
func (o ConfigRolloutOptions) WithDefaults() (ConfigRolloutOptions, error) {
	if o.CanaryPercent == 0 && len(o.Canary) == 0 {
		o.CanaryPercent = 10
	}
	if o.BatchPercent == 0 {
		o.BatchPercent = 100
	}
	if o.WaitS == 0 {
		o.WaitS = 30
	}
	if o.HealthS == 0 {
		o.HealthS = 60
	}
	if o.TimeoutS == 0 {
		o.TimeoutS = max(600, o.HealthS+300)
	}
	switch {
	case o.CanaryPercent < 0 || o.CanaryPercent > 100:
		return o, invalid("canary_percent is 1 to 100")
	case o.BatchPercent < 1 || o.BatchPercent > 100:
		return o, invalid("batch_percent is 1 to 100")
	case o.WaitS < 0 || o.WaitS > 86400:
		return o, invalid("wait_s is 0 to 86400")
	case o.HealthS < 10 || o.HealthS > 3600:
		return o, invalid("health_s is 10 to 3600")
	case o.MaxFailures < 0 || o.MaxFailures > 10000:
		return o, invalid("max_failures is 0 or more")
	case o.TimeoutS < o.HealthS+60 || o.TimeoutS > 86400:
		return o, invalid("timeout_s is at least health_s plus a minute, and at most 86400")
	case len(o.Canary) > 1000:
		return o, invalid("at most 1000 canaries")
	}
	return o, nil
}

// ConfigRolloutAgent is one agent's place in a configuration rollout.
type ConfigRolloutAgent struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Stage   int       `json:"stage,omitempty"` // 1 the canaries, then 2, 3, ...
	State   string    `json:"state"`
	Why     string    `json:"why,omitempty"`
	Hash    string    `json:"hash,omitempty"` // the configuration offered, as the agent should report it
	Offered time.Time `json:"offered,omitzero"`
	Applied time.Time `json:"applied,omitzero"`
	Done    time.Time `json:"done,omitzero"`
	// Failing are the configuration's inputs that were failing before the
	// offer, which the health check does not hold against the version.
	Failing []string `json:"failing,omitempty"`
}

// ConfigRollout is one staged rollout of a configuration version to a
// group.
type ConfigRollout struct {
	ID       string               `json:"id"`
	Group    string               `json:"group"`
	Config   string               `json:"config"`
	From     int                  `json:"from"` // the version the group ran; 0 for a configuration new to it
	To       int                  `json:"to"`
	Options  ConfigRolloutOptions `json:"options"`
	State    string               `json:"state"`
	Why      string               `json:"why,omitempty"`
	Stage    int                  `json:"stage"` // the stage offered last
	Failures int                  `json:"failures"`
	Started  time.Time            `json:"started"`
	Ended    time.Time            `json:"ended,omitzero"`
	By       string               `json:"by,omitempty"`
	// StageDone is when the last agent of the stage offered last passed;
	// Continued, that an operator continued after the canaries.
	StageDone time.Time            `json:"stage_done,omitzero"`
	Continued bool                 `json:"continued,omitempty"`
	Agents    []ConfigRolloutAgent `json:"agents"`
}

func (ro *ConfigRollout) active() bool { return ro.State == CRRunning || ro.State == CRPaused }

// live says whether check-ins still matter to the rollout: it is active,
// or agents are still going back from it.
func (ro *ConfigRollout) live() bool {
	return ro.active() || slices.ContainsFunc(ro.Agents, func(a ConfigRolloutAgent) bool { return a.State == CSRollingBack })
}

// versionFor is the version an agent takes while the rollout runs: the
// new one once offered, until it fails; the group's otherwise.
func (ro *ConfigRollout) versionFor(id string) int {
	for _, a := range ro.Agents {
		if a.ID == id {
			switch a.State {
			case CSOffered, CSApplied, CSHealthy:
				return ro.To
			}
			return ro.From
		}
	}
	return ro.From
}

func runningConfigRollout(all []ConfigRollout, group, config string) *ConfigRollout {
	for i := range all {
		if all[i].Group == group && all[i].Config == config && all[i].active() {
			return &all[i]
		}
	}
	return nil
}

func (r *Registry) configRollouts() ([]ConfigRollout, error) {
	var all []ConfigRollout
	err := getJSON(r, configRolloutsDoc, &all)
	return all, err
}

// ConfigReport is what a check-in says about an agent, for a
// configuration rollout's health check.
type ConfigReport struct {
	Hash       string   // the configuration the agent reports it runs
	Expected   string   // the one the engine gives it now
	RolledBack string   // the configuration it went back from, if any
	ConfigErr  string   // why it refused or went back
	Failing    []string // inputs in the failed state
}

// ConfigRollouts lists the configuration rollouts, the newest first,
// after moving the running ones on to now (which may deploy one to its
// group); ended are the ones that ended in the move.
func (r *Registry) ConfigRollouts() (all, ended []ConfigRollout, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err = r.configRollouts()
	if err != nil {
		return nil, nil, err
	}
	if ended, err = r.moveConfigRollouts(all, "", ConfigReport{}, r.Now().UTC()); err != nil {
		return nil, nil, err
	}
	// Newest first: the document holds them oldest first, so a tie in
	// the start's second keeps the later one ahead.
	out := append([]ConfigRollout(nil), all...)
	slices.Reverse(out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return nonNil(out), ended, nil
}

// ConfigRolloutCheckin feeds an agent's check-in to the configuration
// rollouts. It reads through the cache and writes only when a rollout
// moved; it answers whether one did, after which the agent's
// configuration is worked out again.
func (r *Registry) ConfigRolloutCheckin(id string, rep ConfigReport) (moved bool, ended []ConfigRollout, err error) {
	all, err := cached[[]ConfigRollout](r, configRolloutsDoc)
	if err != nil || !slices.ContainsFunc(all, func(ro ConfigRollout) bool { return ro.live() }) {
		return false, nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	fresh, err := r.configRollouts()
	if err != nil {
		return false, nil, err
	}
	before := mustJSON(fresh)
	if ended, err = r.moveConfigRollouts(fresh, id, rep, r.Now().UTC()); err != nil {
		return false, nil, err
	}
	return mustJSON(fresh) != before, ended, nil
}

// moveConfigRollouts takes a check-in (id "" for none) and moves every
// running rollout on; it writes the rollouts, and the groups of the ones
// that ended, when something changed. Caller holds r.mu.
func (r *Registry) moveConfigRollouts(all []ConfigRollout, id string, rep ConfigReport, now time.Time) ([]ConfigRollout, error) {
	before := mustJSON(all)
	var ended []*ConfigRollout
	for i := range all {
		ro := &all[i]
		was := ro.State
		for j := range ro.Agents {
			if id != "" && ro.Agents[j].ID == id {
				ro.observe(j, rep, now)
			}
		}
		ro.advance(now)
		if was != ro.State && (ro.State == CRDone || ro.State == CRHalted || ro.State == CRRolledBack) {
			ended = append(ended, ro)
		}
	}
	if mustJSON(all) == before {
		return nil, nil
	}
	if len(ended) > 0 {
		if err := r.settleGroups(ended, now); err != nil {
			return nil, err
		}
	}
	var out []ConfigRollout
	for _, ro := range ended {
		out = append(out, *ro)
	}
	return out, r.put(configRolloutsDoc, all)
}

// settleGroups writes what ended rollouts mean for their groups: a done
// one's version is deployed; a halted or rolled-back one of a
// configuration new to the group takes it off again. Caller holds r.mu.
func (r *Registry) settleGroups(ended []*ConfigRollout, now time.Time) error {
	groups, err := r.groups()
	if err != nil {
		return err
	}
	changed := false
	for _, ro := range ended {
		for gi := range groups {
			g := &groups[gi]
			if g.Name != ro.Group {
				continue
			}
			for k := 0; k < len(g.Configs); k++ {
				if g.Configs[k].Name != ro.Config {
					continue
				}
				switch {
				case ro.State == CRDone:
					g.Configs[k].Version = ro.To
					changed = true
				case g.Configs[k].Version == 0:
					g.Configs = slices.Delete(g.Configs, k, k+1)
					k--
					changed = true
				}
			}
			if changed {
				g.Updated, g.UpdatedBy = now.Truncate(time.Second), "rollout "+ro.ID
			}
		}
	}
	if !changed {
		return nil
	}
	return r.put(groupsDoc, groups)
}

// StartConfigRollout starts a staged rollout of a configuration's
// version to a group. agents are the group's agents as the caller found
// them, the ones it left out already CSSkipped with why; the rest are
// taken in name order. A group with no agent to stage takes the version
// at once (the rollout is recorded as done).
func (r *Registry) StartConfigRollout(group, config string, version int, agents []ConfigRolloutAgent, opt ConfigRolloutOptions, by string) (ConfigRollout, error) {
	opt, err := opt.WithDefaults()
	if err != nil {
		return ConfigRollout{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	configs, err := r.configs()
	if err != nil {
		return ConfigRollout{}, err
	}
	if findVersion(configs, config, version) == nil {
		return ConfigRollout{}, invalid("the configuration %s has no version %d", config, version)
	}
	groups, err := r.groups()
	if err != nil {
		return ConfigRollout{}, err
	}
	gi := slices.IndexFunc(groups, func(g Group) bool { return g.Name == group })
	if gi < 0 {
		return ConfigRollout{}, ErrNotFound
	}
	all, err := r.configRollouts()
	if err != nil {
		return ConfigRollout{}, err
	}
	now := r.Now().UTC()
	if _, err := r.moveConfigRollouts(all, "", ConfigReport{}, now); err != nil {
		return ConfigRollout{}, err
	}
	for _, ro := range all {
		if ro.Group == group && ro.active() {
			return ConfigRollout{}, invalid("a rollout of %s to %s runs; let it finish or roll it back first", ro.Config, group)
		}
	}
	g := &groups[gi]
	from := 0
	k := slices.IndexFunc(g.Configs, func(c ConfigRef) bool { return c.Name == config })
	if k >= 0 {
		from = g.Configs[k].Version
	}
	if from == version {
		return ConfigRollout{}, invalid("the group %s runs version %d of %s already", group, version, config)
	}
	list := append([]ConfigRolloutAgent(nil), agents...)
	sort.SliceStable(list, func(i, j int) bool { return list[i].Name+list[i].ID < list[j].Name+list[j].ID })
	pending := 0
	for i := range list {
		if list[i].State != CSSkipped {
			list[i].State, list[i].Why = CSPending, ""
			pending++
		}
	}
	for _, id := range opt.Canary {
		if !slices.ContainsFunc(list, func(a ConfigRolloutAgent) bool { return a.ID == id && a.State == CSPending }) {
			return ConfigRollout{}, invalid("the canary %s is not one of the group's agents that check in", id)
		}
	}
	ro := ConfigRollout{ID: randomHex(6), Group: group, Config: config, From: from, To: version, Options: opt, State: CRRunning,
		Started: now.Truncate(time.Second), By: by, Agents: nonNil(list)}
	if k < 0 {
		g.Configs = append(g.Configs, ConfigRef{Name: config, Version: 0})
	}
	if pending == 0 {
		// Nobody to stage: the version is deployed now, and the agents
		// left out take it when they check in.
		ro.State, ro.Why, ro.Ended = CRDone, "no agent of the group checks in now; deployed at once", ro.Started
		k = slices.IndexFunc(g.Configs, func(c ConfigRef) bool { return c.Name == config })
		g.Configs[k].Version = version
	} else {
		ro.assignStages()
		ro.advance(now)
	}
	g.Updated, g.UpdatedBy = now.Truncate(time.Second), by
	if err := r.put(groupsDoc, groups); err != nil {
		return ConfigRollout{}, err
	}
	all = append(all, ro)
	if len(all) > keepConfigRollouts {
		// The oldest that ended go first; a running one is kept.
		for i := 0; i < len(all) && len(all) > keepConfigRollouts; {
			if !all[i].active() {
				all = slices.Delete(all, i, i+1)
				continue
			}
			i++
		}
	}
	return ro, r.put(configRolloutsDoc, all)
}

// assignStages puts the canaries in stage 1 and the rest in batches.
func (ro *ConfigRollout) assignStages() {
	var pending []int
	for i := range ro.Agents {
		if ro.Agents[i].State == CSPending {
			pending = append(pending, i)
		}
	}
	n := len(pending)
	stage1 := map[int]bool{}
	if len(ro.Options.Canary) > 0 {
		for _, i := range pending {
			if slices.Contains(ro.Options.Canary, ro.Agents[i].ID) {
				stage1[i] = true
			}
		}
	} else {
		k := max(1, int(math.Ceil(float64(n)*float64(ro.Options.CanaryPercent)/100)))
		for _, i := range pending[:min(k, n)] {
			stage1[i] = true
		}
	}
	batch := max(1, int(math.Ceil(float64(n)*float64(ro.Options.BatchPercent)/100)))
	stage, inStage := 2, 0
	for _, i := range pending {
		if stage1[i] {
			ro.Agents[i].Stage = 1
			continue
		}
		if inStage == batch {
			stage, inStage = stage+1, 0
		}
		ro.Agents[i].Stage = stage
		inStage++
	}
}

// Stages is the number of stages.
func (ro *ConfigRollout) Stages() int {
	n := 0
	for _, a := range ro.Agents {
		n = max(n, a.Stage)
	}
	return n
}

// StopConfigRollout rolls a running rollout back (every agent goes back
// to the group's version), or continues a paused one.
func (r *Registry) StopConfigRollout(id, action, by string) (ConfigRollout, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.configRollouts()
	if err != nil {
		return ConfigRollout{}, err
	}
	now := r.Now().UTC()
	for i := range all {
		ro := &all[i]
		if ro.ID != id {
			continue
		}
		switch action {
		case "rollback":
			if !ro.active() {
				return ConfigRollout{}, invalid("the rollout is %s already", ro.State)
			}
			ro.end(now, CRRolledBack, "rolled back by "+by)
			if err := r.settleGroups([]*ConfigRollout{ro}, now); err != nil {
				return ConfigRollout{}, err
			}
		case "continue":
			if ro.State != CRPaused {
				return ConfigRollout{}, invalid("the rollout is %s, not paused", ro.State)
			}
			ro.State, ro.Why, ro.Continued = CRRunning, "", true
			ro.StageDone = now.Add(-time.Duration(ro.Options.WaitS) * time.Second) // no wait after a continue
			ro.advance(now)
		default:
			return ConfigRollout{}, invalid("the actions are rollback and continue")
		}
		out := *ro
		return out, r.put(configRolloutsDoc, all)
	}
	return ConfigRollout{}, ErrNotFound
}

// observe takes agent j's check-in.
func (ro *ConfigRollout) observe(j int, rep ConfigReport, now time.Time) {
	ra := &ro.Agents[j]
	mine := func(ids []string) []string {
		var out []string
		for _, id := range ids {
			if strings.HasPrefix(id, ro.Config+"/") {
				out = append(out, id)
			}
		}
		return out
	}
	switch ra.State {
	case CSOffered:
		if !ro.active() {
			return
		}
		if ra.Hash == "" {
			ra.Hash = rep.Expected
			ra.Failing = mine(rep.Failing)
		}
		switch {
		case rep.Hash == ra.Hash && rep.Hash != "":
			ra.State, ra.Applied = CSApplied, now
		case rep.RolledBack == ra.Hash && ra.Hash != "":
			ro.fail(j, now, "the agent went back from the configuration: "+rep.ConfigErr)
		case rep.ConfigErr != "" && rep.RolledBack == "":
			ro.fail(j, now, "the agent refused the configuration: "+rep.ConfigErr)
		}
	case CSApplied:
		if !ro.active() {
			return
		}
		if rep.RolledBack == ra.Hash {
			ro.fail(j, now, "the agent went back from the configuration: "+rep.ConfigErr)
			return
		}
		var fresh []string
		for _, in := range mine(rep.Failing) {
			if !slices.Contains(ra.Failing, in) {
				fresh = append(fresh, in)
			}
		}
		if len(fresh) > 0 {
			ro.fail(j, now, "failing inputs after the change: "+strings.Join(fresh, ", "))
			return
		}
		if now.Sub(ra.Applied) >= time.Duration(ro.Options.HealthS)*time.Second {
			ra.State, ra.Done = CSHealthy, now
		}
	case CSRollingBack:
		if rep.Hash != "" && rep.Hash == rep.Expected && rep.Hash != ra.Hash {
			ra.State, ra.Done = CSRolledBack, now
		}
	}
}

// fail records agent j's failure; past the allowance, the rollout halts.
func (ro *ConfigRollout) fail(j int, now time.Time, why string) {
	ra := &ro.Agents[j]
	ra.State, ra.Why, ra.Done = CSFailed, why, now
	ro.Failures++
	if ro.Failures > ro.Options.MaxFailures {
		ro.end(now, CRHalted, fmt.Sprintf("%s: %s", ra.Name, why))
	}
}

// end closes an active rollout. A halt or a rollback sends every agent
// that took the new version back to the group's.
func (ro *ConfigRollout) end(now time.Time, st, why string) {
	if !ro.active() {
		return
	}
	ro.State, ro.Why, ro.Ended = st, why, now.UTC().Truncate(time.Second)
	if st == CRDone {
		return
	}
	for k := range ro.Agents {
		a := &ro.Agents[k]
		switch a.State {
		case CSOffered, CSApplied, CSHealthy:
			a.State, a.Why = CSRollingBack, "the rollout "+st
		case CSPending:
			a.State, a.Why = CSSkipped, "the rollout "+st+" before this agent's stage"
		}
	}
}

// advance moves an active rollout on to now: a timeout fails an agent,
// and the next stage is offered once the last passed and the wait is
// over (or an operator continued after the canaries).
func (ro *ConfigRollout) advance(now time.Time) {
	if ro.State != CRRunning {
		return
	}
	timeout := time.Duration(ro.Options.TimeoutS) * time.Second
	inFlight := 0
	for j := range ro.Agents {
		ra := &ro.Agents[j]
		if ra.State != CSOffered && ra.State != CSApplied {
			continue
		}
		if now.Sub(ra.Offered) > timeout {
			mins := ro.Options.TimeoutS / 60
			if ra.State == CSOffered {
				ro.fail(j, now, fmt.Sprintf("it did not report the configuration within %d minutes (silent, or still on the old one)", mins))
			} else {
				ro.fail(j, now, fmt.Sprintf("it did not pass the health window within %d minutes", mins))
			}
			if ro.State != CRRunning {
				return
			}
			continue
		}
		inFlight++
	}
	if inFlight > 0 {
		return
	}
	next := ro.Stage + 1
	if !slices.ContainsFunc(ro.Agents, func(a ConfigRolloutAgent) bool { return a.State == CSPending }) {
		ro.end(now, CRDone, "")
		return
	}
	if ro.Stage > 0 {
		if ro.StageDone.IsZero() {
			ro.StageDone = now
		}
		if ro.Stage == 1 && ro.Options.Pause && !ro.Continued {
			ro.State, ro.Why = CRPaused, "the canaries passed; continue to roll out to the rest, or roll back"
			return
		}
		if now.Before(ro.StageDone.Add(time.Duration(ro.Options.WaitS) * time.Second)) {
			return
		}
	}
	// The next stage that has pending agents.
	for !slices.ContainsFunc(ro.Agents, func(a ConfigRolloutAgent) bool { return a.State == CSPending && a.Stage == next }) {
		next++
		if next > ro.Stages() {
			ro.end(now, CRDone, "")
			return
		}
	}
	for j := range ro.Agents {
		ra := &ro.Agents[j]
		if ra.State == CSPending && ra.Stage == next {
			ra.State, ra.Offered = CSOffered, now
		}
	}
	ro.Stage, ro.StageDone = next, time.Time{}
}

// UnassignConfig takes a configuration off a group at once: its agents
// stop reading its inputs at their next check-in.
func (r *Registry) UnassignConfig(group, config, by string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rolls, err := r.configRollouts()
	if err != nil {
		return err
	}
	if runningConfigRollout(rolls, group, config) != nil {
		return invalid("a rollout of %s to %s runs; roll it back first", config, group)
	}
	groups, err := r.groups()
	if err != nil {
		return err
	}
	for i := range groups {
		g := &groups[i]
		if g.Name != group {
			continue
		}
		k := slices.IndexFunc(g.Configs, func(c ConfigRef) bool { return c.Name == config })
		if k < 0 {
			return ErrNotFound
		}
		g.Configs = slices.Delete(g.Configs, k, k+1)
		g.Updated, g.UpdatedBy = r.Now().UTC().Truncate(time.Second), by
		return r.put(groupsDoc, groups)
	}
	return ErrNotFound
}
