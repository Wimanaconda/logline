// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/install"
)

// statusReport is the doctor's report with the engine's own checks after
// it: the agents' (agentsCheck), which the doctor run from a shell cannot
// make because the agents' check-ins are in this engine's memory and
// index=_internal.
func (s *Server) statusReport(ctx context.Context) *install.StatusReport {
	rep := install.Status(ctx, s.statusOptions())
	if s.cfg.Vulns != nil {
		for _, c := range install.VulnChecks(s.cfg.Vulns.State, time.Now().UTC()) {
			rep.Checks = append(rep.Checks, c)
			if c.Status == health.Warn && rep.Status == health.OK {
				rep.Status = health.Warn
			}
		}
	}
	if s.cfg.Firewall != nil && s.cfg.State != nil {
		for _, c := range install.FirewallChecks(s.firewallInput()) {
			rep.Checks = append(rep.Checks, c)
			switch {
			case c.Status == health.Fail:
				rep.Status = health.Fail
			case c.Status == health.Warn && rep.Status == health.OK:
				rep.Status = health.Warn
			}
		}
	}
	if s.cfg.Deploy != nil {
		c := s.agentsCheck(ctx)
		rep.Checks = append(rep.Checks, c)
		if c.Status == health.Warn && rep.Status == health.OK {
			rep.Status = health.Warn
		}
	}
	if c, ok := s.policyCheck(ctx); ok {
		rep.Checks = append(rep.Checks, c)
		if rep.Status == health.OK {
			rep.Status = health.Warn
		}
	}
	if c, ok := s.runAsCheck(); ok {
		rep.Checks = append(rep.Checks, c)
		if c.Status == health.Warn && rep.Status == health.OK {
			rep.Status = health.Warn
		}
	}
	if c, ok := s.guardCheck(); ok {
		rep.Checks = append(rep.Checks, c)
		switch {
		case c.Status == health.Fail:
			rep.Status = health.Fail
		case c.Status == health.Warn && rep.Status == health.OK:
			rep.Status = health.Warn
		}
	}
	if s.cfg.Summaries != nil {
		if all, err := s.cfg.Summaries.List(); err == nil {
			if c, ok := summariesCheck(all); ok {
				rep.Checks = append(rep.Checks, c)
				if c.Status == health.Warn && rep.Status == health.OK {
					rep.Status = health.Warn
				}
			}
		}
	}
	return rep
}

// agentsCheck is the "agents" health check, which the built-in
// agent-silent alert rides on: an enrolled agent that checked in before
// and has not for three of its intervals (at least five minutes) is
// silent, the rule of the Agents page. An agent never seen is named, not
// warned about; a removed one is not counted.
func (s *Server) agentsCheck(ctx context.Context) health.Check {
	agents, err := s.cfg.Deploy.Agents()
	if err != nil {
		return health.Check{Name: "agents", Status: health.Warn, Message: "the agents cannot be read: " + err.Error()}
	}
	if len(agents) == 0 {
		return health.Check{Name: "agents", Status: health.Skip, Message: "no agents enrolled"}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	seen := s.lastCheckins(cctx)
	now := time.Now()
	var silent, never []string
	ok := 0
	for i := range agents {
		a := &agents[i]
		if a.Refused() {
			continue // revoked or decommissioned: not expected to check in
		}
		cfg, _, err := s.cfg.Deploy.ConfigFor(a)
		if err != nil {
			return health.Check{Name: "agents", Status: health.Warn, Message: "the groups cannot be read: " + err.Error()}
		}
		last := seen[a.ID].At
		switch {
		case last.IsZero():
			never = append(never, a.Name)
		case now.Sub(last) > silentAfter(cfg.Settings.CheckinSeconds):
			silent = append(silent, fmt.Sprintf("%s (last check-in %s)", a.Name, last.UTC().Format(time.RFC3339)))
		default:
			ok++
		}
	}
	sort.Strings(silent)
	sort.Strings(never)
	if len(silent) > 0 {
		return health.Check{Name: "agents", Status: health.Warn,
			Message: fmt.Sprintf("silent: %s; %d checking in", strings.Join(silent, ", "), ok),
			Fix:     "check the host and its agent: logline-agent status, agent.log in its state directory; index=_internal sourcetype=logline:agent | stats latest(_time) by name"}
	}
	msg := fmt.Sprintf("%d checking in", ok)
	if len(never) > 0 {
		msg += "; not seen yet: " + strings.Join(never, ", ")
	}
	return health.Check{Name: "agents", Status: health.OK, Message: msg}
}
