// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// The live tail of an agent (docs/AGENT.md, "A live tail"; D278-5): the
// last events it sent, as this engine accepted them (after the rewrite
// that stamps the host and the index), and the lines of its own log it
// sends with each check-in. The engine keeps them in memory, only for
// the agents someone is watching, and while one is watched the agent is
// told to check in every few seconds so its log keeps coming.

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/deploy"
)

const (
	tailKeep      = 200             // lines of each kind kept per agent
	tailIdle      = 2 * time.Minute // a tail nobody asked for this long is dropped
	tailCheckinS  = 5               // the agent's check-in interval while watched
	tailMaxAgents = 50              // agents watched at once on one engine
	tailLineBytes = 2048            // an event's text as the tail keeps it
)

// tailLine is one line of a tail.
type tailLine struct {
	Seq        int64     `json:"seq"`
	Time       time.Time `json:"time"`
	Text       string    `json:"text"`
	Input      string    `json:"input,omitempty"`
	Source     string    `json:"source,omitempty"`
	Sourcetype string    `json:"sourcetype,omitempty"`
	Index      string    `json:"index,omitempty"`
}

// agentTail is one watched agent's lines.
type agentTail struct {
	watched time.Time
	since   time.Time
	events  []tailLine
	log     []tailLine
}

func (t *agentTail) add(list *[]tailLine, l tailLine) {
	*list = append(*list, l)
	if n := len(*list); n > tailKeep {
		*list = append((*list)[:0:0], (*list)[n-tailKeep:]...)
	}
}

// watchedTail is the agent's tail when someone watches it; the caller
// holds st.mu.
func (st *agentState) watchedTail(id string, now time.Time) *agentTail {
	t := st.tails[id]
	if t == nil || now.Sub(t.watched) > tailIdle {
		return nil
	}
	return t
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && cut > n-4 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// tailEvents keeps the events an agent sent when it is watched.
func (s *Server) tailEvents(id string, evs []deploy.HECEvent) {
	st := s.agents()
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	t := st.watchedTail(id, now)
	if t == nil {
		return
	}
	for _, ev := range evs {
		st.tailSeq++
		input, _ := ev.Fields["agent_input"].(string)
		t.add(&t.events, tailLine{Seq: st.tailSeq, Time: time.UnixMilli(int64(ev.Time * 1000)).UTC(), Text: clipText(ev.Event, tailLineBytes),
			Input: input, Source: ev.Source, Sourcetype: ev.Sourcetype, Index: ev.Index})
	}
}

// tailLog keeps the lines of its own log an agent sent with a check-in,
// and says whether it is watched (so the answer tells it to check in
// often).
func (s *Server) tailLog(id string, lines []string) bool {
	st := s.agents()
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	t := st.watchedTail(id, now)
	if t == nil {
		return false
	}
	for i, l := range lines {
		if i >= 200 {
			break
		}
		st.tailSeq++
		t.add(&t.log, tailLine{Seq: st.tailSeq, Time: now.UTC(), Text: clipText(strings.TrimRight(l, "\r\n"), tailLineBytes)})
	}
	return true
}

// handleAgentTail answers the lines after a sequence number and keeps
// the agent watched (GET /api/agents/{id}/tail?after=N). The page asks
// every two seconds while the tail is open.
func (s *Server) handleAgentTail(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id := r.PathValue("id")
	all, err := s.cfg.Deploy.Agents()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	found := false
	for _, a := range all {
		found = found || a.ID == id
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such agent", "kind": "not_found"})
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64) // best effort: 0 answers everything kept
	st := s.agents()
	now := time.Now()
	st.mu.Lock()
	for k, t := range st.tails {
		if now.Sub(t.watched) > tailIdle {
			delete(st.tails, k)
		}
	}
	t := st.tails[id]
	if t == nil {
		if len(st.tails) >= tailMaxAgents {
			st.mu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "this engine shows the live tail of " + strconv.Itoa(tailMaxAgents) + " agents at once; close another first", "kind": "busy"})
			return
		}
		t = &agentTail{since: now}
		st.tails[id] = t
	}
	t.watched = now
	pick := func(list []tailLine) []tailLine {
		out := []tailLine{}
		for _, l := range list {
			if l.Seq > after {
				out = append(out, l)
			}
		}
		return out
	}
	events, logs, next, since := pick(t.events), pick(t.log), st.tailSeq, t.since
	st.mu.Unlock()
	// The events are the reader's only from the indexes they may search
	// (#412): the rest are left out and counted.
	p, _ := principalFrom(r.Context())
	shown, hidden := []tailLine{}, 0
	for _, l := range events {
		if auth.IndexAllowed(p.Access.Indexes, l.Index) {
			shown = append(shown, l)
		} else {
			hidden++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": shown, "hidden": hidden, "log": logs, "next": next, "since": since, "checkin_s": tailCheckinS, "node": s.cfg.Node})
}
