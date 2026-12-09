// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// Each node guards itself, so what an administrator asks of another
// node's guard (from that node's page on any engine, or from the
// command line on the host) is a request in the store that the node's
// guard takes at its next sample: one per node, the latest wins.

// The requests.
const (
	RequestResume  = "resume"
	RequestRollOff = "rolloff"
)

// requestTTL is how long a request waits for its node: one older than
// this is stale (the node is down) and dropped, not run late.
const requestTTL = 10 * time.Minute

// Request is an administrator's ask of a node's guard.
type Request struct {
	Action    string    `json:"action"`
	FS        string    `json:"fs,omitempty"`
	TargetPct float64   `json:"target_pct,omitempty"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
}

func requestDoc(node string) string {
	if node == "" {
		node = "local"
	}
	return "guard/requests/" + node + ".json"
}

// Ask leaves a request for a node's guard ("" is the single host's).
func Ask(st state.Store, node string, r Request) error {
	if r.Action != RequestResume && r.Action != RequestRollOff {
		return fmt.Errorf("%q is not a request (resume, rolloff)", r.Action)
	}
	if r.At.IsZero() {
		r.At = time.Now().UTC()
	}
	return state.Put(st, requestDoc(node), r)
}

// takeRequest runs the request left for this node, if any.
func (g *Guard) takeRequest(ctx context.Context) {
	if g.o.State == nil {
		return
	}
	doc := requestDoc(g.o.Node)
	if ver, err := g.o.State.Stat(doc); err != nil || ver == "" {
		return
	}
	var r Request
	if err := state.Get(g.o.State, doc, &r); err != nil {
		return
	}
	if err := g.o.State.Remove(doc); err != nil {
		g.o.Logger.Warn("resource guard: a request could not be removed; it is not run twice", "err", err.Error())
		return
	}
	if g.o.Now().Sub(r.At) > requestTTL {
		g.o.Logger.Warn("resource guard: a request waited too long and was dropped", "action", r.Action, "by", r.By, "at", r.At)
		return
	}
	var err error
	switch r.Action {
	case RequestResume:
		err = g.Resume(r.By)
	case RequestRollOff:
		var pl Plan
		pl, err = g.RollOffNow(ctx, r.FS, r.TargetPct, r.By)
		if err == nil && len(pl.Steps) == 0 {
			err = errors.New(pl.Summary())
		}
	}
	if err != nil {
		g.o.Logger.Warn("resource guard: a request was not carried out", "action", r.Action, "by", r.By, "err", err.Error())
		g.record(Entry{Event: "request-refused", By: r.By, Detail: r.Action + ": " + err.Error()})
		return
	}
	g.o.Logger.Info("resource guard: carried out a request", "action", r.Action, "by", r.By)
}

// PreviewWith is Preview under settings that are not saved yet (the
// page's draft: other minimums, other protected indexes).
func (g *Guard) PreviewWith(ctx context.Context, fs string, targetPct float64, s Settings) (Plan, error) {
	r, _, err := g.pick(fs)
	if err != nil {
		return Plan{FS: fs}, err
	}
	if targetPct <= 0 {
		targetPct = s.Disk.Resume
	}
	return g.planner(s).Plan(ctx, toFS(r), s, targetPct)
}
