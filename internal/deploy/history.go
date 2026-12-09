// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// An agent's history (docs/AGENT.md, "A collector's page"): the jobs that
// asked it something (jobs.go) and what the engine saw happen to it at
// its check-ins, which it keeps per agent in agent-history/<id>.json (the
// last 100), so one agent's events write one small document. Every
// operator's action is also in the audit log.

import (
	"slices"
	"sort"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

const (
	historyPrefix = "agent-history/"
	keepHistory   = 100
)

// HistoryEntry is one thing that happened to an agent: an action a job
// asked (with its outcome) or an event the engine saw.
type HistoryEntry struct {
	At      time.Time `json:"at"`
	What    string    `json:"what"`
	Job     string    `json:"job,omitempty"`
	By      string    `json:"by,omitempty"`
	State   string    `json:"state,omitempty"`
	Message string    `json:"message,omitempty"`
	Updated time.Time `json:"updated,omitzero"` // when a job's entry last changed
}

// Record adds events to an agent's history.
func (r *Registry) Record(id string, entries ...HistoryEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.record(id, entries...)
}

// record is Record for a caller that holds r.mu. It is best effort: an
// event that cannot be kept is not a reason to fail what it records.
func (r *Registry) record(id string, entries ...HistoryEntry) {
	if !hexID(id) {
		return
	}
	name := historyPrefix + id + ".json"
	var all []HistoryEntry
	if err := getJSON(r, name, &all); err != nil {
		all = nil
	}
	for _, e := range entries {
		e.At = e.At.UTC().Truncate(time.Second)
		e.Message = clip(e.Message, 500)
		all = append(all, e)
	}
	if len(all) > keepHistory {
		all = all[len(all)-keepHistory:]
	}
	state.Put(r.st, name, all) // best effort: see above
}

// History is an agent's history, newest first: its events and the kept
// jobs' entries about it.
func (r *Registry) History(id string) ([]HistoryEntry, error) {
	if !hexID(id) {
		return nil, ErrNotFound
	}
	var events []HistoryEntry
	if err := getJSON(r, historyPrefix+id+".json", &events); err != nil {
		return nil, err
	}
	jobs, err := r.AgentJobs(id)
	if err != nil {
		return nil, err
	}
	out := append(slices.Clone(events), jobs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return nonNil(out), nil
}

func hexID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
