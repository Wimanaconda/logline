// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// ReconcileEvery is how often an engine checks the membership's version.
const ReconcileEvery = 10 * time.Second

// Reconciler keeps a node's files in step with the membership document:
// each time the document's version changes, the membership goes to
// Apply, which on an installed node is the root helper's cluster-apply
// (cluster.xml, users.xml and the local copy rewritten where they
// differ). A failed apply is tried again at the next tick.
type Reconciler struct {
	Store  state.Store
	Apply  func(ctx context.Context, m Membership) error
	Logger *slog.Logger
	Every  time.Duration // 0 is ReconcileEvery
	// Self is this node's name: a membership without it says the node
	// was removed (cluster remove on another node), which is logged once
	// per version of the document and not applied, since the node's
	// files are no longer the cluster's to write.
	Self string
	last string // the version applied last
}

// ErrNotMember is the reconciler's word for a membership that no longer
// names this node.
var ErrNotMember = errors.New("this node is no longer in the cluster's membership")

// Run applies the membership now and whenever it changes, until ctx ends.
func (r *Reconciler) Run(ctx context.Context) {
	every := r.Every
	if every <= 0 {
		every = ReconcileEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if applied, err := r.Once(ctx); errors.Is(err, ErrNotMember) {
			r.Logger.Error("this node was removed from the cluster: `sudo logline uninstall` retires the host (docs/CLUSTER.md, \"Removing a node\")", "node", r.Self, "err", err.Error())
		} else if err != nil {
			r.Logger.Warn("cluster membership not applied", "err", err.Error())
		} else if applied {
			r.Logger.Info("cluster membership applied", "version", r.last)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once applies the membership when its version is not the one applied
// last; applied says whether it did.
func (r *Reconciler) Once(ctx context.Context) (applied bool, err error) {
	v, err := r.Store.Stat(Document)
	if err != nil {
		return false, err
	}
	if v == "" || v == r.last {
		return false, nil
	}
	data, v, err := r.Store.Read(Document)
	if err != nil {
		return false, err
	}
	m, err := Parse(data)
	if err != nil {
		return false, err
	}
	if r.Self != "" && m.Node(r.Self) == nil {
		r.last = v
		return false, fmt.Errorf("%w (%s, version %s)", ErrNotMember, r.Self, v)
	}
	if err := r.Apply(ctx, m); err != nil {
		return false, err
	}
	r.last = v
	return true, nil
}
