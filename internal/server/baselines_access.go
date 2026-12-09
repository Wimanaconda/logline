// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Who reads an Unusual activity alert (#412, F-AZ-3). A rule's builds,
// entities and expected values come from its owner's indexes, so a
// reader sees the rule, its entities and its model in a search (the
// baseline command) only when their own indexes reach the rule's data,
// as an inbox item's rows (rowsVisible); anyone else is told there is
// no such rule.

// baselineIndexes are the indexes a rule's data comes from: the ones
// its search names at its top level, or, when it names none (or a
// wildcard), every index its owner may read now. ok is false for the
// owner list, which callers compare as patterns.
func (s *Server) baselineIndexes(rule baseline.Rule) (names []string, ok bool) {
	if text, err := spl.Expand(rule.Query); err == nil {
		if pl, err := spl.ParseExpanded(text); err == nil && len(pl.Commands) > 0 {
			if first, isSearch := pl.Commands[0].(*spl.SearchCmd); isSearch {
				if names := plan.SummaryIndexes(first); len(names) > 0 {
					return names, true
				}
			}
		}
	}
	if rule.Owner == saved.SystemOwner {
		return auth.EveryIndex(), false
	}
	a, err := s.cfg.Auth.Access(rule.Owner)
	if err != nil {
		return []string{}, false
	}
	return a.Indexes, false
}

// baselineReadableBy reports whether an account with these indexes
// reads the rule: its owner always; anyone else when the indexes reach
// every index the rule's data comes from.
func (s *Server) baselineReadableBy(user string, indexes []string, rule baseline.Rule) bool {
	if rule.Owner == user || auth.AllIndexes(indexes) {
		return true
	}
	names, explicit := s.baselineIndexes(rule)
	if !explicit {
		return auth.IndexesCover(indexes, names)
	}
	for _, n := range names {
		if !auth.IndexAllowed(indexes, n) {
			return false
		}
	}
	return true
}

// readableBaseline is the rule for a request, or ErrNotFound when the
// caller may not read it.
func (s *Server) readableBaseline(p principal, id string) (baseline.Rule, error) {
	rule, err := s.cfg.Baselines.Get(id)
	if err != nil {
		return rule, err
	}
	if !s.baselineReadableBy(p.User.Name, p.Access.Indexes, rule) {
		return baseline.Rule{}, baseline.ErrNotFound
	}
	return rule, nil
}
