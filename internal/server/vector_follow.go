// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/textdiff"
	"github.com/Wimanaconda/logline/internal/vector"
)

// FollowVector keeps this node's Vector in step with the cluster's
// inputs (docs/CLUSTER.md, "Ingest on every node"). The inputs,
// sourcetypes and firewall rules are documents in the shared store, but
// what Vector runs is a file on each node. An apply on any engine
// records which versions of the documents it rendered (and which rules
// it gave Vector's inputs); this engine, every `every`, applies the
// same documents to its own Vector when its files differ from them,
// validated by Vector as the apply was. Documents saved and not yet
// applied anywhere stay pending here too, as on one host. With no record
// yet (a cluster whose last apply predates the record) the documents are
// taken as they are.
func (s *Server) FollowVector(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var seen followSeen
	lastErr := ""
	for {
		applied, err := s.followVector(ctx, &seen)
		switch {
		case err != nil:
			if err.Error() != lastErr {
				s.cfg.Logger.Warn("Vector not brought in step with the cluster's inputs; tried again every tick", "err", err.Error())
			}
			lastErr = err.Error()
		case applied:
			lastErr = ""
			s.cfg.Logger.Info("Vector follows the inputs applied on the cluster")
		default:
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// followSeen is the versions of the record, the inputs, the
// sourcetypes and the firewall rules at the last look, so a tick with
// nothing new reads no document; looked tells the first tick from one
// where all four are absent.
type followSeen struct {
	versions [4]string
	looked   bool
}

// followVector is one tick: nothing until a document's version moves,
// then an apply when the record names the current documents and this
// node's files differ from them.
func (s *Server) followVector(ctx context.Context, seen *followSeen) (bool, error) {
	if s.cfg.Store == nil || s.cfg.Vector == nil {
		return false, nil
	}
	rec, err := s.cfg.Store.AppliedVersion()
	if err != nil {
		return false, err
	}
	in, st, err := s.cfg.Store.Versions()
	if err != nil {
		return false, err
	}
	fw, err := s.cfg.Store.FirewallVersion()
	if err != nil {
		return false, err
	}
	cur := [4]string{rec, in, st, fw}
	if seen.looked && cur == seen.versions {
		return false, nil
	}
	a, _, ok, err := s.cfg.Store.Applied()
	if err != nil {
		return false, err
	}
	if ok && (a.Inputs != in || a.Sourcetypes != st) {
		// Saved and not yet applied anywhere: nothing to follow.
		seen.versions, seen.looked = cur, true
		return false, nil
	}
	// This node's own apply is followed too: its files normally match
	// what it would render, so nothing is written, but when they were
	// rewritten under it (the installer's render on an upgrade, a file
	// edited by hand) the first tick after the engine starts brings them
	// back to the engine's own render (#270).
	rendered, diff, secrets, err := s.vectorPlan()
	if err != nil {
		return false, err
	}
	// The firewall rules for Vector's inputs go with an apply (D-FW-16):
	// rules saved since the record would render differently from what
	// the applying node gave its Vector, so they wait for the next apply
	// here too. The record names the rules it rendered rather than the
	// document's version, so a change to the UI's own rules, which
	// renders nothing for Vector, does not hold the followers back.
	if ok && a.FirewallRules != "" && ingest.FirewallDigest(rendered.Firewall) != a.FirewallRules {
		seen.versions, seen.looked = cur, true
		return false, nil
	}
	if !textdiff.Changed(diff) && !secrets {
		seen.versions, seen.looked = cur, true
		return false, nil
	}
	runner, err := s.cfg.Vector.runner()
	if err != nil {
		return false, err
	}
	actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// Following, not leading: the record stays the applying node's.
	res, _, err := s.applyVector(actx, runner, "")
	if err != nil {
		return false, err
	}
	seen.versions, seen.looked = cur, true
	switch res.Outcome {
	case "refused":
		s.cfg.Logger.Error("Vector refused the configuration written for it and kept the old one", "err", res.Error)
	case "down":
		s.cfg.Logger.Error("Vector stopped after taking the configuration written for it", "err", res.Error)
	}
	return true, nil
}

// applyVector writes the configuration Vector runs: ingest.Apply with
// the engine's settings, validated by runner, then the HEC front told,
// the reload awaited and the outcome recorded for the Inputs page. node,
// when set, records the apply in the store for the other nodes to follow.
func (s *Server) applyVector(ctx context.Context, runner *vector.Runner, node string) (vector.ReloadResult, string, error) {
	v := s.cfg.Vector
	before := vector.ReadReloads(ctx, v.metricsAddress())
	wrote := time.Now()
	// Rendered as resource protection's hold has it now (guard.go): a
	// halted node's Vector keeps its inputs held whoever applies.
	_, _, err := ingest.Apply(ctx, s.cfg.Store, ingest.ApplyOptions{RenderOptions: s.vectorRender(), Password: v.Password, OutDir: v.OutDir, SecretsMode: 0o640, TLSCert: v.TLSCert, TLSKey: v.TLSKey, Node: node,
		Validate: func(ctx context.Context, staged string) error {
			return runner.Validate(ctx, staged, v.Render.ConfigDir)
		}})
	if err != nil {
		return vector.ReloadResult{}, "", err
	}
	// The HEC front follows the inputs that were just applied: a new HEC
	// input's port opens now rather than on its next tick.
	if v.Front != nil {
		v.Front.Refresh()
	}
	// Vector watches its config and reloads within a second or two. Its
	// own counters say whether it took the new configuration or refused
	// it (a port in use passes validation and fails at start) and kept
	// the old one; the journal says why. Without an exporter to ask
	// (development) the health check is all there is.
	res := vector.AwaitReload(ctx, v.metricsAddress(), before, v.Unit, wrote, 10*time.Second)
	health := "unknown"
	for i := 0; i < 5; i++ {
		if health = s.vectorHealth(ctx); health == "ok" || health == "unknown" {
			break
		}
		time.Sleep(time.Second)
	}
	s.setLastApply(applyRecord{At: wrote, Outcome: res.Outcome, Error: res.Error, Health: health}, res.After)
	s.memo.drop("inputs-state")
	return res, health, nil
}
