// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/retention"
)

// retention says whether the events table carries the retention policy
// (docs/RETENTION.md): applied and current, not applied yet, failing,
// or changed on the table by hand.
func (c *checker) retention(ctx context.Context, dataDir string, now time.Time) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st := retention.ReadStatus(cctx, dataDir, c.client, c.db, ColdVolume(c.p))
	policy := st.Policy.Describe()
	if hot := st.Policy.DescribeHot(); hot != "" {
		policy += "; " + hot
	}
	if IngestNode(c.p) {
		c.r.Add("retention", health.OK, "this node holds no events: the leader puts the policy on the shards (logline retention list there)", "")
		return
	}
	switch {
	case st.Error != "":
		c.r.Add("retention", health.Warn, "cannot tell whether the policy ("+policy+") is applied: "+st.Error, "logline retention list")
	case st.Applying && now.Sub(st.State.StartedAt) > time.Hour:
		c.r.Add("retention", health.Warn, fmt.Sprintf("the policy (%s) has been applying for %s", policy, age(now.Sub(st.State.StartedAt))), "journalctl -u "+EngineUnit+" | grep retention; SELECT * FROM system.mutations WHERE NOT is_done")
	case st.Applying:
		c.r.Add("retention", health.OK, fmt.Sprintf("the policy (%s) is being put on the events table, since %s ago; a changed TTL on a large table takes minutes", policy, age(now.Sub(st.State.StartedAt))), "")
	case st.State.Error != "":
		c.r.Add("retention", health.Warn, "the policy ("+policy+") is not applied: "+st.State.Error, "logline retention apply; the engine retries every fifteen minutes")
	case c.client == nil:
		c.r.Add("retention", health.Skip, policy+"; no ClickHouse to compare the table against", "")
	case !st.InSync:
		c.r.Add("retention", health.Warn, "the events table does not carry the policy ("+policy+") yet", "logline retention apply, or wait: the engine applies it within fifteen minutes of a change")
	default:
		msg := policy
		if !st.State.AppliedAt.IsZero() {
			msg += fmt.Sprintf("; applied %s ago", age(now.Sub(st.State.AppliedAt)))
		}
		if st.Mutations > 0 {
			msg += fmt.Sprintf("; %d TTL mutation%s still removing expired events", st.Mutations, plural(st.Mutations))
		}
		c.r.Add("retention", health.OK, msg, "")
	}
	if len(st.OverMax) > 0 {
		c.r.Add("retention maximum", health.Warn, overMaxMessage(st.OverMax),
			"logline retention set <index|default> <days|forever> saves a number within the maximum; any other change to the policy saves forever")
	}
	c.retentionExport(st.Policy, now)
}

// overMaxMessage says which retentions the stored policy sets past the
// maximum and how they are read (retention.Policy.Bounded).
func overMaxMessage(over []string) string {
	return fmt.Sprintf("%s: the stored policy keeps more than %d days, which releases before 1.2.0 allowed; read as forever, so nothing is deleted",
		strings.Join(over, ", "), retention.MaxDays)
}

// retentionExport checks the export of expiring events (D133-4), when the
// policy exports anything: the nightly run on the node that backs up the
// shard records its outcome; a node that does not back up has none.
func (c *checker) retentionExport(p retention.Policy, now time.Time) {
	if len(p.Export) == 0 || IngestNode(c.p) {
		return
	}
	names := strings.Join(p.Normalized().Export, ", ")
	st, err := ReadExportStatus(c.p)
	switch {
	case err != nil:
		c.r.Add("retention export", health.OK, names+" exported by the nightly backup; no run on this host yet (the node that backs up its shard runs it)", "")
	case st.Error != "":
		c.r.Add("retention export", health.Warn, fmt.Sprintf("the last export (%s ago) failed: %s", age(now.Sub(st.Time)), st.Error), "sudo logline retention export; the next nightly backup tries again while the days are in the table")
	case len(st.Missed) > 0:
		c.r.Add("retention export", health.Warn, "began to leave the table before it was exported, so the export is partial: "+strings.Join(st.Missed, ", "), "check that the nightly backup runs and reaches its target (logline doctor | grep backup)")
	case now.Sub(st.Time) > 48*time.Hour:
		c.r.Add("retention export", health.Warn, fmt.Sprintf("the last export ran %s ago; exported days leave the table %d days after their retention", age(now.Sub(st.Time)), retention.ExportMarginDays), "systemctl status "+BackupTimer+"; sudo logline retention export")
	default:
		msg := fmt.Sprintf("%s exported to %s; last run %s ago", names, st.Location, age(now.Sub(st.Time)))
		if n := len(st.Exported); n > 0 {
			msg += fmt.Sprintf(", %d day%s written", n, plural(n))
		}
		c.r.Add("retention export", health.OK, msg, "")
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
