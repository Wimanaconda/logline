// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/health"
)

func disk(pct float64) guard.FS {
	total := int64(100 << 30)
	used := int64(float64(total) * pct / 100)
	return guard.FS{Key: "dev:8:1", Mount: "/var/lib/logline", Uses: []guard.Use{{Path: "/var/lib/logline/clickhouse", What: guard.UseClickHouse}}, Total: total, Used: used, Avail: total - used}
}

// TestGuardUpgradeVerdict: before an upgrade from a release without
// resource protection, a disk past critical is a warning that says the
// first start watches it only; the upgrade is never refused (D448-21).
func TestGuardUpgradeVerdict(t *testing.T) {
	s := guard.Defaults()
	now := time.Now()
	st, msg, fix := guardUpgradeVerdict(guard.Judge(guard.Sample{FS: []guard.FS{disk(92)}}, s, now), s)
	if st != health.Warn || !strings.Contains(msg, "92.0% full") || !strings.Contains(msg, "watches a resource already past critical without acting") || fix == "" {
		t.Errorf("at 92%%: %s %q %q", st, msg, fix)
	}
	st, msg, _ = guardUpgradeVerdict(guard.Judge(guard.Sample{FS: []guard.FS{disk(82)}}, s, now), s)
	if st != health.OK || !strings.Contains(msg, "reaches 90%") || !strings.Contains(msg, "/var/lib/logline 82%") {
		t.Errorf("at 82%%: %s %q", st, msg)
	}
	s.Off = true
	if st, _, _ := guardUpgradeVerdict(guard.Judge(guard.Sample{FS: []guard.FS{disk(95)}}, s, now), s); st != health.OK {
		t.Errorf("off: %s", st)
	}
}

// TestGuardCheckGrace: doctor's line for a disk in its grace says it is
// watched only, and still fails, so it is seen.
func TestGuardCheckGrace(t *testing.T) {
	now := time.Now().UTC()
	r := guard.Judge(guard.Sample{FS: []guard.FS{disk(93)}}, guard.Defaults(), now)[0]
	r.Grace = true
	_, st, msg, _ := GuardCheck(guard.Status{Node: "local", Checked: now, Resources: []guard.Resource{r}}, now)
	if st != health.Fail || !strings.Contains(msg, "watched only") {
		t.Errorf("doctor in the grace: %s %q", st, msg)
	}
}
