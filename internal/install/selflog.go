// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/selfmetrics"
)

// SelfInputs are the inputs that make the platform observe itself: the
// engine's, the helper's and Vector's journal lines and ClickHouse's log
// files into index=_internal, the audit log into index=_audit. They are
// ordinary inputs (listed, disabled or removed like any other) with
// builtin sourcetypes.
func SelfInputs(p Paths) []ingest.Input {
	return []ingest.Input{
		{ID: "self-engine", Type: ingest.InputJournald, Enabled: true, Units: []string{EngineUnit, HelperUnit}, Index: "_internal", Sourcetype: "logline:engine"},
		{ID: "self-vector", Type: ingest.InputJournald, Enabled: true, Units: []string{VectorUnit}, Index: "_internal", Sourcetype: "vector"},
		{ID: "self-clickhouse", Type: ingest.InputFile, Enabled: true, Path: p.Host(p.ClickHouseLogs()) + "/clickhouse-server*.log",
			Multiline: `^\d{4}\.\d{2}\.\d{2} \d{2}:\d{2}:\d{2}`, Index: "_internal", Sourcetype: "clickhouse:server"},
		{ID: "self-audit", Type: ingest.InputFile, Enabled: true, Path: p.Host(p.AuditFile()), Index: "_audit", Sourcetype: "logline:audit"},
	}
}

// selfInputs adds the self-monitoring inputs that are missing, once per
// install. After that an operator's removal sticks; disabling an input is
// the way to turn one off and keep it listed.
func (i *Installer) selfInputs(store *ingest.Store) error {
	if i.state.SelfInputs {
		return nil
	}
	existing, err := store.Inputs()
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, in := range existing {
		have[in.ID] = true
	}
	for _, in := range SelfInputs(i.p) {
		if have[in.ID] {
			continue
		}
		if err := store.AddInput(in); err != nil {
			return fmt.Errorf("self input %s: %w", in.ID, err)
		}
		i.log.Infof("added input %s (%s -> index %s, sourcetype %s)", in.ID, in.Listener(), in.Index, in.Sourcetype)
	}
	i.state.SelfInputs = true
	return i.saveState()
}

// selflog checks that the platform's own logs are arriving in index=_internal.
func (c *checker) selflog(ctx context.Context) {
	if c.client == nil || c.sys.Rehearsal {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := c.client.Query(cctx, fmt.Sprintf("SELECT count(), max(_indextime) FROM %s.events WHERE index = '_internal' AND _time >= now() - INTERVAL 1 DAY", c.db))
	if err != nil {
		c.r.Add("self-logging", health.Warn, "cannot query index=_internal: "+err.Error(), "")
		return
	}
	fix := "journalctl -u " + VectorUnit + " -n 50; logline inputs list (the self-* inputs); logline install (re-run) repairs the journal group and log permissions"
	if len(res.Rows) == 0 || len(res.Rows[0]) < 2 || toInt(res.Rows[0][0]) == 0 {
		if since := UnitStatus(ctx, c.sys, VectorUnit).Since; !since.IsZero() && time.Since(since) < 5*time.Minute {
			c.r.Add("self-logging", health.OK, "waiting for the first events; Vector started "+time.Since(since).Round(time.Second).String()+" ago", "")
			return
		}
		c.r.Add("self-logging", health.Warn, "nothing in index=_internal in the last 24 hours", fix)
		return
	}
	last := toTime(res.Rows[0][1])
	age := time.Since(last).Round(time.Second)
	if age > 15*time.Minute {
		c.r.Add("self-logging", health.Warn, fmt.Sprintf("last event in index=_internal %s ago", age), fix)
		return
	}
	c.r.Add("self-logging", health.OK, fmt.Sprintf("%v events in index=_internal in the last 24 hours, last %s ago", res.Rows[0][0], age), "")
}

// MetricsServices are the services the self-metrics collector samples into
// index=_metrics: by their unit's cgroup on an installed host, else by
// process name (the engine is the collector's own process).
func MetricsServices() []selfmetrics.Service {
	return []selfmetrics.Service{
		{Name: "engine", Unit: EngineUnit, Self: true},
		{Name: "vector", Unit: VectorUnit, Command: "vector"},
		{Name: "clickhouse", Unit: ClickHouseUnit, Command: "clickhouse"},
	}
}
