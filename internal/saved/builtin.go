// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

// The built-in alerts of DESIGN.md section 7, seeded enabled into every
// data directory once and then the tenant's to change or delete; a
// deleted one comes back with "restore the built-in alerts". Each
// writes to index=_alerts and nothing else until someone adds an
// action; the health ones ride on the doctor's checks, the sign-in one
// is a search over index=_audit.

// seedVersion moves when the list below gains an entry, so an upgraded
// engine seeds the new ones once; seedSince says which version brought
// an entry (1 when it is not listed), so an upgrade seeds only those and
// a built-in the tenant deleted stays deleted.
const seedVersion = 5

var seedSince = map[string]int{"disk-forecast": 2, "search-latency": 2, "agent-silent": 3, "backup-target-access": 4, "resource-guard": 5}

// LatencyQuery is the search-latency built-in's search over the
// engine's own metrics (D130-5): the last hour's average ClickHouse
// select time against the week's, firing when the hour is more than
// twice the week and above 500 ms.
const LatencyQuery = `index=_metrics source=clickhouse select_avg_ms=* | eval recent=if(_time >= now() - 3600, select_avg_ms, null()) | stats avg(recent) as hour_ms avg(select_avg_ms) as week_ms | where hour_ms > 2 * week_ms AND hour_ms > 500 | eval hour_ms=round(hour_ms), week_ms=round(week_ms)`

func healthAlert(id, title, description, check, cron, severity string, throttle int) Search {
	return Search{ID: id, Title: title, Description: description, Owner: SystemOwner, Shared: true, Builtin: true, Health: check,
		Schedule: &Schedule{Cron: cron, Enabled: true},
		Alert:    &Alert{Condition: CondHealth, Status: "warn", Severity: severity, ThrottleS: throttle, Actions: []Action{{Type: ActionIndex}}}}
}

// resourceAlert is the resource-guard built-in: the check of the same
// name, at its failures, every minute, so a halt reaches the inbox and
// the actions an administrator gives it within a minute.
func resourceAlert() Search {
	a := healthAlert("resource-guard", "Ingestion halted or resources critical", "A disk or the memory reached its critical threshold on a node: new events are held back (or old days roll off, or load is shed, as Settings, Resource protection says) until there is room again.", "resource guard", "* * * * *", "critical", 3600)
	a.Alert.Status = "fail"
	return a
}

// Builtins returns the seeds as shipped.
func Builtins() []Search {
	return []Search{
		healthAlert("disk-space", "Disk space", "The filesystem under the data directory is below 15% free (warning) or 5% or 2 GiB (failure); ClickHouse stops inserting when it is full.", "disk", "*/5 * * * *", "high", 3600),
		healthAlert("input-silent", "An input has gone silent", "An input that normally receives data (an event a minute or more over the day) has received nothing for 15 minutes.", "inputs", "*/5 * * * *", "medium", 3600),
		healthAlert("clickhouse-down", "ClickHouse is not answering", "The engine cannot reach ClickHouse; searches and ingestion stop until it is back.", "clickhouse", "*/5 * * * *", "critical", 3600),
		healthAlert("clickhouse-errors", "ClickHouse is failing inserts or merges", "ClickHouse reported insert, merge or write failures in the last hour; a read-only table shows here.", "clickhouse errors", "*/5 * * * *", "high", 3600),
		healthAlert("certificate-expiry", "The certificate expires soon", "The engine's TLS certificate expires within 30 days, or has expired.", "certificate", "0 * * * *", "medium", 86400),
		healthAlert("backup-stale", "Backups are stale or failing", "The last backup is older than the schedule allows, or the last one failed.", "backup", "0 * * * *", "medium", 86400),
		healthAlert("backup-target-access", "The nightly backup cannot reach its target", "The backup target failed its check inside the nightly backup's sandbox (twice a day, and after each test), so the night's copy would fail.", "backup target access", "20 * * * *", "medium", 86400),
		healthAlert("retention-not-applied", "Retention is not applied", "The events table does not carry the retention policy, or the last apply failed.", "retention", "0 * * * *", "low", 86400),
		healthAlert("config-history-failing", "The configuration history is failing", "The last configuration commit failed, so changes are not being recorded.", "config history", "0 * * * *", "low", 86400),
		healthAlert("disk-forecast", "The disks fill within a month", "At the last day's ingest the disks for events fill within 30 days (warning) or 7 (failure), or, with a cold tier, the hot window does not fit on them.", "forecast", "15 * * * *", "medium", 86400),
		// Resource protection (docs/RESOURCE-PROTECTION.md): every minute,
		// at a failure only (a halt, load shed, a resource at critical);
		// the warnings are the disk-space and disk-forecast alerts'.
		resourceAlert(),
		healthAlert("agent-silent", "A collector has gone silent", "An enrolled collector that checked in before has not for three of its check-in intervals (at least five minutes).", "agents", "*/5 * * * *", "medium", 3600),
		{ID: "search-latency", Title: "Searches are slower than usual", Description: "ClickHouse's average select time over the last hour is more than twice the last week's and above 500 ms.", Owner: SystemOwner, Shared: true, Builtin: true,
			Query: LatencyQuery, Earliest: "-7d", Latest: "now",
			Schedule: &Schedule{Cron: "*/15 * * * *", Enabled: true},
			Alert:    &Alert{Condition: CondResults, Severity: "low", ThrottleS: 21600, Actions: []Action{{Type: ActionIndex}}}},
		{ID: "auth-brute-force", Title: "Failed sign-ins from one address", Description: "Ten or more failed sign-ins from one client address in the last 15 minutes.", Owner: SystemOwner, Shared: true, Builtin: true,
			Query: "index=_audit event=login action=failure | stats count by src | where count >= 10", Earliest: "-15m", Latest: "now",
			Schedule: &Schedule{Cron: "*/5 * * * *", Enabled: true},
			Alert:    &Alert{Condition: CondResults, Severity: "high", ThrottleS: 3600, Actions: []Action{{Type: ActionIndex}}}},
	}
}

// isSeed says an id is one of the built-ins'.
func isSeed(id string) bool {
	for _, b := range Builtins() {
		if b.ID == id {
			return true
		}
	}
	return false
}
