// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vuln"
)

// VulnChecks is the vulnerabilities' checks for the engine's Health
// page, read from its state store.
func VulnChecks(st state.Store, now time.Time) health.Report {
	c := &checker{}
	c.vulns(st, now)
	return c.r
}

// vulns says how the platform's own vulnerabilities stand
// (docs/VULNERABILITIES.md): open critical and high findings, and every
// accepted risk, as warnings, so an accepted risk is never out of
// sight; a platform never checked says so rather than "none".
func (c *checker) vulns(st state.Store, now time.Time) {
	const name = "platform vulnerabilities"
	if st == nil {
		return
	}
	m := &vuln.Manager{State: st}
	rep, err := m.Report()
	if err != nil {
		c.r.Add(name, health.Warn, "cannot read the findings: "+err.Error(), "")
		return
	}
	dec, err := m.Decisions()
	if err != nil {
		c.r.Add(name, health.Warn, "cannot read the decisions: "+err.Error(), "")
		return
	}
	hist, _ := m.History() // best effort: no history reads as never checked
	set, _ := m.Settings() // best effort: the defaults
	chk := vuln.CheckState(rep, hist, set, now)
	views := vuln.Views(rep, dec, nil, now)
	sum := vuln.Summarize(views)
	var accepted []string
	for _, v := range views {
		if v.Status == vuln.StatusAccepted {
			accepted = append(accepted, fmt.Sprintf("%s in %s until %s (%s)", v.Advisory, v.Component.Display(), v.Decision.Expires.Format("2006-01-02"), v.Decision.Owner))
		}
	}
	fix := "open Settings, Vulnerabilities, or logline vulns list"
	switch {
	case chk.State == "never":
		c.r.Add(name, health.Skip, "not checked yet: nothing is known until a check runs or an advisory file is uploaded", "logline vulns check, or the Vulnerabilities page")
		return
	case sum.Open["critical"]+sum.Open["high"] > 0:
		c.r.Add(name, health.Warn, fmt.Sprintf("%d critical and %d high findings need attention", sum.Open["critical"], sum.Open["high"]), fix)
	case chk.State == "failed" || chk.State == "stale":
		c.r.Add(name, health.Warn, chk.Text, fix)
	default:
		c.r.Add(name, health.OK, fmt.Sprintf("%d findings need attention, none critical or high; %s", sum.Unaddr, strings.ToLower(chk.Text[:1])+chk.Text[1:]), "")
	}
	if len(accepted) > 0 {
		c.r.Add("accepted risks", health.Warn, fmt.Sprintf("%d accepted: %s", len(accepted), strings.Join(accepted, "; ")), "each comes back when it expires; withdraw one on the Vulnerabilities page")
	}
}
