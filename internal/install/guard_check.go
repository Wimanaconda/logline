// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/health"
)

// guardUpgradeCheck is the upgrade's "resource protection" line on a
// host whose engine is older than resource protection (D448-21): the
// disks and the memory measured as the engine's guard will, against the
// settings it will act on, said before the upgrade so the operator
// hears what the first start will do. It never refuses the upgrade.
func guardUpgradeCheck(ctx context.Context, p Paths, client *ch.Client) (string, health.Status, string, string) {
	s := guard.Defaults()
	if st, err := doctorState(ctx, p, client); err == nil {
		// A cluster node whose other nodes already run the guard may have
		// settings saved; a single host before the upgrade has none.
		if got, _, err := guard.ReadSettings(st); err == nil {
			s = got
		}
		st.Close() // best effort: read only
	}
	prober := &guard.HostProber{Client: client, DB: ClickHouseDatabase, Uses: []guard.Use{
		{Path: p.EngineData(), What: guard.UseEngine},
		{Path: p.VectorData(), What: guard.UseVector},
		{Path: p.Logs(), What: guard.UseLogs},
		{Path: p.Backups(), What: guard.UseBackups},
		{Path: p.ClickHouseBackups(), What: guard.UseClickHouseBackups},
	}}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, msg, fix := guardUpgradeVerdict(guard.Judge(prober.Sample(sctx), s, time.Now().UTC()), s)
	return "resource protection", st, msg, fix
}

// guardUpgradeVerdict judges what the first start of an engine with
// resource protection would find: a warning for each resource at or
// past critical, which the first start watches only (the grace,
// D448-21), else what the thresholds are.
func guardUpgradeVerdict(res []guard.Resource, s guard.Settings) (health.Status, string, string) {
	var crit, now []string
	for _, r := range res {
		if r.Level == guard.LevelCritical && r.Pct >= r.Thresholds.Critical {
			crit = append(crit, r.Sentence())
		}
		now = append(now, fmt.Sprintf("%s %.0f%%", r.Name, r.Pct))
	}
	intro := fmt.Sprintf("this release holds new events back when a disk reaches %g%% or the memory %g%% (docs/RESOURCE-PROTECTION.md)", s.Disk.Critical, s.Memory.Critical)
	switch {
	case s.Off:
		return health.OK, "resource protection is off in the saved settings: it will measure and act on nothing", ""
	case len(crit) > 0:
		return health.Warn, strings.Join(crit, "; ") + ". " + intro + ". Its first start watches a resource already past critical without acting, so ingestion goes on as now, and says so on every page, in doctor and in the resource-guard alert, until the resource is back at its resume point, fills to full within the forecast's minutes, or an administrator saves the settings",
			"free space or shorten retention (logline retention set) before the upgrade; or after it, in Settings, Resource protection, choose to roll off old logs or thresholds that fit this host"
	case len(now) == 0:
		return health.OK, intro + "; nothing was measured here", ""
	}
	return health.OK, intro + "; now " + strings.Join(now, ", "), ""
}

// guardFix is what to do while resource protection halts ingestion.
const guardFix = "free space, or in Settings, Resource protection switch the disks to roll off old logs (the page previews what would go), or `sudo logline storage guard preview`; ingestion resumes by itself once there is room"

// resourceGuard is doctor's "resource guard" check: what the engine's
// resource protection last wrote for this node (docs/RESOURCE-PROTECTION.md).
// The Health page has the engine's live view of the same check.
func (c *checker) resourceGuard(ctx context.Context, now time.Time) {
	st, err := doctorState(ctx, c.p, c.client)
	if err != nil {
		return // the state store check says why
	}
	defer st.Close() // best effort: read only
	node := ""
	if loc, ok, err := LoadCluster(c.p); err == nil && ok {
		node = loc.This
	}
	gs, ok, err := guard.ReadNodeStatus(st, node)
	if err != nil {
		c.r.Add("resource guard", health.Warn, "the engine's status cannot be read: "+err.Error(), "")
		return
	}
	if !ok {
		c.r.Add("resource guard", health.Skip, "the engine has not reported yet (it writes its status within seconds of starting)", "")
		return
	}
	c.r.Add(GuardCheck(gs, now))
}

// GuardCheck judges a node's written status: a failure while it halts
// ingestion, sheds load or has a resource at critical, a warning at a
// warning level, with the guard off, or when the status is stale (the
// engine is not running).
func GuardCheck(gs guard.Status, now time.Time) (string, health.Status, string, string) {
	const name = "resource guard"
	if age := now.Sub(gs.Checked); age > guard.StaleAfter {
		return name, health.Warn, fmt.Sprintf("the engine has not reported since %s (%s ago); its last status: %s", gs.Checked.Format("2006-01-02 15:04 UTC"), age.Round(time.Second), guardSummary(gs)), "is the engine running? systemctl status " + EngineUnit
	}
	switch {
	case gs.Halted:
		return name, health.Fail, fmt.Sprintf("ingestion halted since %s: %s", gs.Since.Format("2006-01-02 15:04 UTC"), gs.Reason), guardFix
	case gs.Shedding:
		return name, health.Fail, "memory is critical; load is being shed: the heaviest searches are stopped, scheduled searches and backfills wait", "find what holds the memory (the Health page's running searches and services)"
	}
	var crit, warn []string
	for _, r := range gs.Resources {
		switch r.Level {
		case guard.LevelCritical:
			if r.Grace {
				crit = append(crit, r.GraceSentence()) // D448-21
				continue
			}
			crit = append(crit, r.Sentence())
		case guard.LevelWarning:
			warn = append(warn, r.Sentence())
		}
	}
	if len(crit) > 0 {
		return name, health.Fail, strings.Join(crit, "; "), guardFix
	}
	if gs.Off {
		warn = append(warn, "resource protection is off: nothing is done when a disk or the memory fills")
	}
	if len(warn) > 0 {
		return name, health.Warn, strings.Join(warn, "; "), "add space or shorten retention before it reaches critical"
	}
	return name, health.OK, guardSummary(gs), ""
}

func guardSummary(gs guard.Status) string {
	var parts []string
	for _, r := range gs.Resources {
		parts = append(parts, fmt.Sprintf("%s %.0f%% (%s)", r.Name, r.Pct, r.Level))
	}
	if len(parts) == 0 {
		return "nothing measured"
	}
	return strings.Join(parts, ", ")
}
