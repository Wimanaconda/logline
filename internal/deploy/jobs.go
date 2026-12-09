// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// Lifecycle actions on agents, one agent or a fleet at a time, each a job
// (docs/AGENT.md, "Managing collectors"; D310-2). A job records what was asked
// of which agents and how each one came out. Some actions are the
// engine's alone and done at once (move to a group, tag, pin, revoke,
// forget); some ask the agent at its next check-in and wait for its
// result (restart, stop and start reading, a new key, a rollback,
// decommission), which an agent of an older version cannot give: those
// are marked unsupported for it, never sent. An upgrade waits for the
// agent to report the version. Each job is its own document in the state
// store (agent-jobs/<id>.json, the last 100), so a check-in that settles
// an action writes one small document.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

const (
	jobsPrefix   = "agent-jobs/"
	keepJobs     = 100
	MaxJobAgents = MaxAgents
)

// The kinds of job, as the API names them.
const (
	JobRestart       = "restart"
	JobStop          = "stop"
	JobStart         = "start"
	JobUpgrade       = "upgrade"
	JobCancelUpgrade = "cancel-upgrade"
	JobPin           = "pin"
	JobUnpin         = "unpin"
	JobRollback      = "rollback"
	JobRotate        = "rotate-certificate"
	JobMove          = "move"
	JobTag           = "tag"
	JobUntag         = "untag"
	JobRevoke        = "revoke"
	JobReinstate     = "reinstate"
	JobDecommission  = "decommission"
	JobForget        = "forget"
)

// JobKinds are the kinds of job, in the order the page offers them.
var JobKinds = []string{JobRestart, JobStop, JobStart, JobUpgrade, JobCancelUpgrade, JobPin, JobUnpin, JobRollback, JobRotate, JobMove, JobTag, JobUntag,
	JobRevoke, JobReinstate, JobDecommission, JobForget}

// jobAgentAction is the agent's own action a kind of job sends.
var jobAgentAction = map[string]string{
	JobRestart: agent.ActionRestart, JobStop: agent.ActionStopCollection, JobStart: agent.ActionStartCollection,
	JobRollback: agent.ActionRollback, JobDecommission: agent.ActionDecommission,
}

// The states of one agent in a job.
const (
	JAQueued      = "queued"  // waits for the agent's next check-in
	JASent        = "sent"    // its check-in carried the action
	JARunning     = "running" // the agent started it (a restart, a rollback)
	JAWaiting     = "waiting" // the engine waits to see it done (an upgrade, a certificate)
	JADone        = "done"
	JAFailed      = "failed"
	JASkipped     = "skipped"     // nothing to do, or nothing that could be done, with why
	JAUnsupported = "unsupported" // the agent's version cannot do it
	JACancelled   = "cancelled"
	JAExpired     = "expired" // the agent did not check in in time
)

func finalJA(s string) bool {
	switch s {
	case JADone, JAFailed, JASkipped, JAUnsupported, JACancelled, JAExpired:
		return true
	}
	return false
}

// How long a job's agents may take.
const (
	jobQueuedFor  = 24 * time.Hour   // queued or waiting, before it expires
	jobAnswerFor  = 15 * time.Minute // sent or running, before it fails
	jobResendFor  = 2 * time.Minute  // an action sent without a result goes again
	jobKeepEnded  = 30 * 24 * time.Hour
	jobStateRun   = "running"
	jobStateDone  = "done"
	jobStateCance = "cancelled"
)

// Job is one action on a set of agents.
type Job struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Args      map[string]string `json:"args,omitempty"`
	By        string            `json:"by,omitempty"`
	Selection string            `json:"selection,omitempty"` // how the agents were picked, in words
	Created   time.Time         `json:"created"`
	Ended     time.Time         `json:"ended,omitzero"`
	State     string            `json:"state"` // running, done, cancelled
	Counts    map[string]int    `json:"counts"`
	Agents    []JobAgent        `json:"agents"`
}

// JobAgent is one agent's place in a job.
type JobAgent struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	State   string    `json:"state"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

// PendingAction is a job's action waiting on an agent, in its record.
type PendingAction struct {
	Job  string `json:"job"`
	Kind string `json:"kind"`
	// Agent is the agent's own action to send it ("" for one the engine
	// follows itself: an upgrade, a certificate); Target the version an
	// upgrade waits for or the one a rollback leaves.
	Agent   string    `json:"agent,omitempty"`
	Target  string    `json:"target,omitempty"`
	Created time.Time `json:"created"`
	Sent    time.Time `json:"sent,omitzero"`
}

// LastAction is the last action asked of an agent.
type LastAction struct {
	Job  string    `json:"job"`
	Kind string    `json:"kind"`
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at"`
}

// JobEnv is what the engine knows that the registry does not.
type JobEnv struct {
	// Build is the version of this engine's agent build for a platform.
	Build func(goos, arch string) (string, bool)
	// CertsOff: client certificates are off (Settings, Agents).
	CertsOff bool
}

// jobSeq orders the jobs one engine makes within the same millisecond.
var jobSeq atomic.Uint32

// newJobID is the time in hex, a sequence and a random part: the ids
// sort as the jobs were made.
func newJobID(now time.Time) string {
	return fmt.Sprintf("%011x%04x%s", now.UnixMilli(), jobSeq.Add(1)&0xffff, randomHex(2))
}

func (r *Registry) job(id string) (Job, error) {
	var j Job
	if !jobIDOK(id) {
		return j, ErrNotFound
	}
	v, err := getJSONVersion(r, jobsPrefix+id+".json", &j)
	if err == nil && v == "" {
		return j, ErrNotFound
	}
	return j, err
}

func jobIDOK(id string) bool {
	if len(id) < 8 || len(id) > 40 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (j *Job) recount() {
	j.Counts = map[string]int{}
	open := 0
	for _, a := range j.Agents {
		j.Counts[a.State]++
		if !finalJA(a.State) {
			open++
		}
	}
	if j.State == jobStateRun && open == 0 {
		j.State = jobStateDone
		if j.Ended.IsZero() {
			j.Ended = time.Now().UTC().Truncate(time.Second)
		}
	}
}

// checkJob checks a kind of job and its arguments.
func (r *Registry) checkJob(kind string, args map[string]string) error {
	if !slices.Contains(JobKinds, kind) {
		return invalid("the actions are %s", strings.Join(JobKinds, ", "))
	}
	switch kind {
	case JobMove:
		g := args["group"]
		if g == "" {
			return nil // back to the groups' rules
		}
		groups, err := r.groups()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(groups, func(x Group) bool { return x.Name == g }) {
			return invalid("there is no group %s", g)
		}
	case JobTag, JobUntag:
		tags := splitTags(args["tags"])
		if len(tags) == 0 {
			return invalid("name the tags")
		}
		for _, t := range tags {
			if !tagRe.MatchString(t) {
				return invalid("%q is not a tag", t)
			}
		}
	case JobPin:
		if v := args["version"]; v != "" && !agent.VersionRe.MatchString(v) {
			return invalid("%q is not a version", v)
		}
	}
	return nil
}

func splitTags(s string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// PreviewJob says what a job would do to each agent without doing it,
// for the page's confirmation: the counts by state, and the first agents
// of each state that is not the plain outcome.
func (r *Registry) PreviewJob(kind string, args map[string]string, ids []string, env JobEnv) (map[string]int, []JobAgent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.checkJob(kind, args); err != nil {
		return nil, nil, err
	}
	all, err := cached[[]Agent](r, agentsDoc)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]int, len(all))
	for i := range all {
		byID[all[i].ID] = i
	}
	now := r.Now().UTC()
	counts := map[string]int{}
	var notable []JobAgent
	for _, id := range ids {
		i, ok := byID[id]
		if !ok {
			counts[JASkipped]++
			continue
		}
		a := all[i] // a copy: plan changes it, the cache keeps its own
		a.Tags = slices.Clone(a.Tags)
		a.Actions = slices.Clone(a.Actions)
		ja, _ := planJob(kind, args, &a, env, "preview", "", now)
		counts[ja.State]++
		if (ja.State == JASkipped || ja.State == JAUnsupported) && len(notable) < 20 {
			notable = append(notable, ja)
		}
	}
	return counts, notable, nil
}

// StartJob asks an action of agents. selection says in words how they
// were picked (shown with the job).
func (r *Registry) StartJob(kind string, args map[string]string, ids []string, selection string, env JobEnv, by string) (Job, error) {
	if len(ids) == 0 {
		return Job{}, invalid("no agents selected")
	}
	if len(ids) > MaxJobAgents {
		return Job{}, invalid("at most %d agents in one job", MaxJobAgents)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.checkJob(kind, args); err != nil {
		return Job{}, err
	}
	all, err := r.agents()
	if err != nil {
		return Job{}, err
	}
	byID := make(map[string]int, len(all))
	for i := range all {
		byID[all[i].ID] = i
	}
	now := r.Now().UTC()
	j := Job{ID: newJobID(now), Kind: kind, Args: args, By: by, Selection: selection, Created: now.Truncate(time.Second), State: jobStateRun}
	changed := false
	forget := map[string]bool{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		i, ok := byID[id]
		if !ok {
			j.Agents = append(j.Agents, JobAgent{ID: id, Name: id, State: JASkipped, Message: "no such agent", At: now})
			continue
		}
		ja, ch := planJob(kind, args, &all[i], env, j.ID, by, now)
		j.Agents = append(j.Agents, ja)
		changed = changed || ch
		if kind == JobForget && ja.State == JADone {
			forget[id] = true
		}
	}
	if len(forget) > 0 {
		kept := all[:0]
		for _, a := range all {
			if !forget[a.ID] {
				kept = append(kept, a)
			}
		}
		all = kept
	}
	if changed {
		if err := r.put(agentsDoc, all); err != nil {
			return Job{}, err
		}
	}
	for id := range forget {
		r.st.Remove(historyPrefix + id + ".json") // best effort: a forgotten agent's events go with it
	}
	j.recount()
	if err := r.put(jobsPrefix+j.ID+".json", j); err != nil {
		return Job{}, err
	}
	r.pruneJobs(now)
	return j, nil
}

// Plan says what a kind of job would do to an agent, without doing it:
// the agent's page uses it to show which actions an agent can take.
func Plan(kind string, args map[string]string, a Agent, env JobEnv) JobAgent {
	a.Tags = slices.Clone(a.Tags)
	a.Actions = slices.Clone(a.Actions)
	ja, _ := planJob(kind, args, &a, env, "preview", "", time.Now())
	return ja
}

// planJob does a kind of job to one agent, or says why it does not, and
// answers the agent's place in the job and whether the record changed.
func planJob(kind string, args map[string]string, a *Agent, env JobEnv, jobID, by string, now time.Time) (JobAgent, bool) {
	ja := JobAgent{ID: a.ID, Name: a.Name, At: now}
	set := func(state, format string, v ...any) (JobAgent, bool) {
		ja.State, ja.Message = state, fmt.Sprintf(format, v...)
		return ja, false
	}
	did := func(state, format string, v ...any) (JobAgent, bool) {
		ja.State, ja.Message = state, fmt.Sprintf(format, v...)
		a.LastAction = &LastAction{Job: jobID, Kind: kind, By: by, At: now.Truncate(time.Second)}
		return ja, true
	}
	if !a.Decommissioned.IsZero() && kind != JobForget && kind != JobTag && kind != JobUntag {
		return set(JASkipped, "decommissioned; forget it, or tag it")
	}
	queue := func(target string) {
		a.Actions = append(a.Actions, PendingAction{Job: jobID, Kind: kind, Agent: jobAgentAction[kind], Target: target, Created: now})
	}
	needs := func(action string) (string, bool) {
		if a.Revoked {
			return "revoked: it is refused at its check-ins; reinstate it first", false
		}
		c := agent.ActionCaps[action]
		if a.Facts.Has(c) {
			return "", true
		}
		if a.Facts.Has(agent.CapActions) {
			if c == agent.CapRestart || c == agent.CapRollback {
				return "this agent is not run as an installed service, which a service manager starts again", false
			}
			return "this agent's version (" + a.Facts.Version + ") cannot do it", false
		}
		v := a.Facts.Version
		if v == "" {
			v = "not seen yet"
		}
		return "needs agent 1.3 or later; this one runs " + v, false
	}
	switch kind {
	case JobRestart, JobStop, JobStart, JobDecommission:
		if why, ok := needs(jobAgentAction[kind]); !ok {
			st := JAUnsupported
			if a.Revoked {
				st = JASkipped
			}
			return set(st, "%s", why)
		}
		switch kind {
		case JobStop:
			a.Collection = "stopped"
		case JobStart:
			a.Collection = ""
		}
		queue("")
		return did(JAQueued, "asked at its next check-in")
	case JobRollback:
		if why, ok := needs(agent.ActionRollback); !ok {
			return set(JAUnsupported, "%s", why)
		}
		queue(a.Facts.Version)
		return did(JAQueued, "asked to go back to the build before %s at its next check-in", a.Facts.Version)
	case JobUpgrade:
		v, ok := "", false
		if env.Build != nil {
			v, ok = env.Build(a.Facts.OS, a.Facts.Arch)
		}
		switch {
		case a.Revoked:
			return set(JASkipped, "revoked")
		case a.Pin != "":
			return set(JASkipped, "pinned to %s; unpin it first", a.Pin)
		case !ok:
			return set(JASkipped, "this engine has no agent build for %s/%s", a.Facts.OS, a.Facts.Arch)
		case a.Facts.Version == v:
			return set(JASkipped, "already on %s", v)
		case a.Facts.Version != "" && !agent.Older(a.Facts.Version, v):
			return set(JASkipped, "%s is newer than this engine's build, %s", a.Facts.Version, v)
		}
		a.Upgrade = v
		a.Actions = append(a.Actions, PendingAction{Job: jobID, Kind: kind, Target: v, Created: now})
		return did(JAWaiting, "upgrades to %s at its next check-ins (the engine offers a build to at most 20 agents in ten minutes)", v)
	case JobCancelUpgrade:
		if a.Upgrade == "" {
			return set(JASkipped, "no upgrade asked")
		}
		a.Upgrade = ""
		a.Actions = slices.DeleteFunc(a.Actions, func(p PendingAction) bool { return p.Kind == JobUpgrade })
		return did(JADone, "the upgrade is not offered any more")
	case JobPin:
		v := args["version"]
		if v == "" {
			v = a.Facts.Version
		}
		if v == "" {
			return set(JASkipped, "its version is not known yet")
		}
		a.Pin, a.Upgrade = v, ""
		return did(JADone, "held at %s: no upgrade until it is unpinned", v)
	case JobUnpin:
		if a.Pin == "" {
			return set(JASkipped, "not pinned")
		}
		a.Pin = ""
		return did(JADone, "unpinned")
	case JobRotate:
		switch {
		case env.CertsOff:
			return set(JASkipped, "client certificates are off (Settings, Agents)")
		case a.Revoked:
			return set(JASkipped, "revoked")
		case a.CertRevoked:
			return set(JASkipped, "its certificate is revoked; allow a new one instead")
		case a.Cert == nil:
			return set(JASkipped, "it holds no certificate yet; it gets its first at a check-in")
		}
		if a.Facts.Has(agent.CapRotateKey) {
			a.Actions = append(a.Actions, PendingAction{Job: jobID, Kind: kind, Agent: agent.ActionRotateKey, Created: now})
			return did(JAQueued, "asked for a new key pair at its next check-in, then given a certificate for it")
		}
		a.RotateCert = true
		a.Actions = append(a.Actions, PendingAction{Job: jobID, Kind: kind, Created: now})
		return did(JAWaiting, "a new certificate for its key at its next check-in (this version cannot make a new key pair)")
	case JobMove:
		g := args["group"]
		if a.Group == g {
			if g == "" {
				return set(JASkipped, "it follows the groups' rules already")
			}
			return set(JASkipped, "in %s already", g)
		}
		a.Group = g
		if g == "" {
			return did(JADone, "back to the groups' rules")
		}
		return did(JADone, "moved to %s; it takes that group and the groups that match every agent at its next check-in", g)
	case JobTag, JobUntag:
		tags := splitTags(args["tags"])
		before := len(a.Tags)
		if kind == JobTag {
			for _, t := range tags {
				if !slices.Contains(a.Tags, t) {
					a.Tags = append(a.Tags, t)
				}
			}
		} else {
			a.Tags = slices.DeleteFunc(slices.Clone(a.Tags), func(t string) bool { return slices.Contains(tags, t) })
		}
		if len(a.Tags) == before {
			return set(JASkipped, "nothing to change")
		}
		return did(JADone, "tags %s", strings.Join(a.Tags, ", "))
	case JobRevoke:
		if a.Revoked {
			return set(JASkipped, "revoked already")
		}
		a.Revoked = true
		return did(JADone, "its credential is refused from its next request; it stops reading and asks again every ten minutes")
	case JobReinstate:
		if !a.Revoked {
			return set(JASkipped, "not revoked")
		}
		a.Revoked = false
		return did(JADone, "taken again at its next check-in (within ten minutes)")
	case JobForget:
		return did(JADone, "forgotten: its record is gone and its credential refused; it stays installed on the host until uninstalled there")
	}
	return set(JASkipped, "unknown action")
}

// Jobs lists the jobs, newest first, after moving the running ones on
// (timeouts).
func (r *Registry) Jobs() ([]Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	names, err := r.st.List(jobsPrefix)
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	out := []Job{}
	for _, n := range names {
		var j Job
		if err := getJSON(r, n, &j); err != nil {
			return nil, err
		}
		if j.State == jobStateRun {
			if err := r.sweepJob(&j, r.Now().UTC()); err != nil {
				return nil, err
			}
		}
		out = append(out, j)
	}
	return out, nil
}

// Job is one job, moved on to now.
func (r *Registry) Job(id string) (Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, err := r.job(id)
	if err != nil {
		return j, err
	}
	if j.State == jobStateRun {
		err = r.sweepJob(&j, r.Now().UTC())
	}
	return j, err
}

// sweepJob ends the agents of a job that took too long, and drops their
// pending actions. Caller holds r.mu; it writes what changed.
func (r *Registry) sweepJob(j *Job, now time.Time) error {
	timedOut := map[string]bool{}
	for k := range j.Agents {
		ja := &j.Agents[k]
		switch {
		case (ja.State == JAQueued || ja.State == JAWaiting) && now.Sub(ja.At) > jobQueuedFor:
			ja.State, ja.Message, ja.At = JAExpired, "the agent did not check in, or did not get there, within a day", now
		case (ja.State == JASent || ja.State == JARunning) && now.Sub(ja.At) > jobAnswerFor:
			ja.State, ja.Message, ja.At = JAFailed, "no answer from the agent within fifteen minutes", now
		default:
			continue
		}
		timedOut[ja.ID] = true
	}
	if len(timedOut) == 0 {
		return nil
	}
	j.recount()
	all, err := r.agents()
	if err != nil {
		return err
	}
	for i := range all {
		if timedOut[all[i].ID] {
			all[i].Actions = slices.DeleteFunc(all[i].Actions, func(p PendingAction) bool { return p.Job == j.ID })
			if j.Kind == JobUpgrade {
				all[i].Upgrade = ""
			}
		}
	}
	if err := r.put(agentsDoc, all); err != nil {
		return err
	}
	return r.put(jobsPrefix+j.ID+".json", j)
}

// CancelJob cancels what a job has not done: the agents still queued or
// waiting are not asked any more. An action already sent may still be
// done by the agent.
func (r *Registry) CancelJob(id, by string) (Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, err := r.job(id)
	if err != nil {
		return j, err
	}
	if j.State != jobStateRun {
		return j, invalid("the job is %s already", j.State)
	}
	now := r.Now().UTC()
	stop := map[string]bool{}
	for k := range j.Agents {
		ja := &j.Agents[k]
		if finalJA(ja.State) {
			continue
		}
		msg := "cancelled by " + by
		if ja.State == JASent || ja.State == JARunning {
			msg += "; the agent had it already and may still do it"
		}
		ja.State, ja.Message, ja.At = JACancelled, msg, now
		stop[ja.ID] = true
	}
	j.State, j.Ended = jobStateCance, now.Truncate(time.Second)
	j.recount()
	all, err := r.agents()
	if err != nil {
		return j, err
	}
	for i := range all {
		if !stop[all[i].ID] {
			continue
		}
		all[i].Actions = slices.DeleteFunc(all[i].Actions, func(p PendingAction) bool { return p.Job == j.ID })
		if j.Kind == JobUpgrade {
			all[i].Upgrade = ""
		}
		if j.Kind == JobRotate {
			all[i].RotateCert = false
		}
	}
	if err := r.put(agentsDoc, all); err != nil {
		return j, err
	}
	return j, r.put(jobsPrefix+j.ID+".json", j)
}

// pruneJobs keeps the last keepJobs jobs, and none ended long ago.
// Caller holds r.mu.
func (r *Registry) pruneJobs(now time.Time) {
	names, err := r.st.List(jobsPrefix)
	if err != nil {
		return
	}
	sort.Strings(names)
	for i, n := range names {
		old := i < len(names)-keepJobs
		if !old {
			// The ids start with the time they were made, in hex.
			id := strings.TrimSuffix(strings.TrimPrefix(n, jobsPrefix), ".json")
			var ms int64
			if _, err := fmt.Sscanf(id[:min(11, len(id))], "%x", &ms); err == nil && now.Sub(time.UnixMilli(ms)) > jobKeepEnded {
				var j Job
				if getJSON(r, n, &j) == nil && j.State != jobStateRun {
					old = true
				}
			}
		}
		if old {
			r.st.Remove(n) // best effort: an old job's record
		}
	}
}

// jobUpdate is one agent's new state in a job, from a check-in.
type jobUpdate struct {
	agent, state, msg string
}

// CheckinActions takes a check-in's results and facts: it settles the
// actions they answer, follows the upgrades and rollbacks the engine
// watches itself, and answers the actions to send the agent now. It
// reads through the cache and writes only for an agent with something
// pending.
func (r *Registry) CheckinActions(id string, results []agent.ActionResult, facts agent.Facts) ([]agent.Action, error) {
	cur, err := r.Agent(id)
	if err != nil || (len(cur.Actions) == 0 && len(results) == 0) {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.agents()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(a Agent) bool { return a.ID == id })
	if i < 0 {
		return nil, ErrNotFound
	}
	a := &all[i]
	now := r.Now().UTC()
	updates := map[string][]jobUpdate{}
	var events []HistoryEntry
	keep := a.Actions[:0:0]
	for _, p := range a.Actions {
		settled := false
		for _, res := range results {
			if res.ID != p.Job || p.Agent == "" {
				continue
			}
			msg := clip(res.Message, 500)
			switch res.State {
			case agent.ResultRunning:
				updates[p.Job] = append(updates[p.Job], jobUpdate{id, JARunning, msg})
				if p.Agent == agent.ActionRotateKey {
					a.RotateCert = true // the next check-in carries the new key
				}
			case agent.ResultDone:
				if p.Kind == JobRollback {
					// Done when the version it left is gone, below.
					updates[p.Job] = append(updates[p.Job], jobUpdate{id, JARunning, msg})
					continue
				}
				updates[p.Job] = append(updates[p.Job], jobUpdate{id, JADone, msg})
				settled = true
				if p.Kind == JobDecommission {
					a.Decommissioned = now.Truncate(time.Second)
					events = append(events, HistoryEntry{At: now, What: "decommissioned", Job: p.Job, Message: "the agent confirmed: it forgets its identity and its credential is refused from now on"})
				}
			default:
				updates[p.Job] = append(updates[p.Job], jobUpdate{id, JAFailed, msg})
				settled = true
				if p.Kind == JobRotate {
					a.RotateCert = false
				}
			}
		}
		switch {
		case settled:
		case p.Kind == JobUpgrade && facts.Version == p.Target:
			updates[p.Job] = append(updates[p.Job], jobUpdate{id, JADone, "upgraded to " + p.Target})
			settled = true
		case p.Kind == JobRollback && facts.Version != "" && facts.Version != p.Target && agent.Older(facts.Version, p.Target):
			updates[p.Job] = append(updates[p.Job], jobUpdate{id, JADone, "back to " + facts.Version + " from " + p.Target})
			settled = true
		}
		if !settled {
			keep = append(keep, p)
		}
	}
	a.Actions = keep
	if !a.Decommissioned.IsZero() {
		a.Actions = nil
	}
	var out []agent.Action
	for k := range a.Actions {
		p := &a.Actions[k]
		if p.Agent == "" || (!p.Sent.IsZero() && now.Sub(p.Sent) < jobResendFor) {
			continue
		}
		if p.Sent.IsZero() {
			updates[p.Job] = append(updates[p.Job], jobUpdate{id, JASent, "sent at its check-in"})
		}
		p.Sent = now
		out = append(out, agent.Action{ID: p.Job, Kind: p.Agent})
	}
	if err := r.put(agentsDoc, all); err != nil {
		return nil, err
	}
	if err := r.applyJobUpdates(updates, now); err != nil {
		return out, err
	}
	if len(events) > 0 {
		r.record(id, events...)
	}
	return out, nil
}

// applyJobUpdates writes agents' new states into their jobs; a state
// already final is not changed. Caller holds r.mu.
func (r *Registry) applyJobUpdates(updates map[string][]jobUpdate, now time.Time) error {
	for jobID, ups := range updates {
		j, err := r.job(jobID)
		if err != nil {
			continue // the job was pruned
		}
		changed := false
		for _, u := range ups {
			for k := range j.Agents {
				ja := &j.Agents[k]
				if ja.ID != u.agent || finalJA(ja.State) || (ja.State == u.state && ja.Message == u.msg) {
					continue
				}
				ja.State, ja.At = u.state, now
				if u.msg != "" {
					ja.Message = u.msg
				}
				changed = true
			}
		}
		if !changed {
			continue
		}
		j.recount()
		if err := r.put(jobsPrefix+jobID+".json", j); err != nil {
			return err
		}
	}
	return nil
}

// certIssued settles a certificate rotation the engine followed itself,
// when it issued the agent a certificate. Caller holds r.mu and writes
// the agent's record.
func (r *Registry) certIssued(a *Agent, serial string, now time.Time) {
	a.RotateCert = false
	updates := map[string][]jobUpdate{}
	keep := a.Actions[:0:0]
	for _, p := range a.Actions {
		if p.Kind == JobRotate && p.Agent == "" {
			updates[p.Job] = append(updates[p.Job], jobUpdate{a.ID, JADone, "a new certificate, " + serial})
			continue
		}
		keep = append(keep, p)
	}
	a.Actions = keep
	if len(updates) > 0 {
		r.applyJobUpdates(updates, now) // best effort: the certificate is issued either way, and the job's sweep ends the entry
	}
}

// AgentJobs are the entries of the kept jobs about one agent, newest
// first, with their job.
func (r *Registry) AgentJobs(id string) ([]HistoryEntry, error) {
	names, err := r.st.List(jobsPrefix)
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	for _, n := range names {
		j, err := cached[Job](r, n)
		if err != nil {
			return nil, err
		}
		for _, ja := range j.Agents {
			if ja.ID == id {
				what := j.Kind
				if j.Kind == JobMove {
					what = "move to " + j.Args["group"]
					if j.Args["group"] == "" {
						what = "move back to the groups' rules"
					}
				}
				if j.Kind == JobTag || j.Kind == JobUntag {
					what += " " + j.Args["tags"]
				}
				out = append(out, HistoryEntry{At: j.Created, What: what, Job: j.ID, By: j.By, State: ja.State, Message: ja.Message, Updated: ja.At})
			}
		}
	}
	return out, nil
}
