// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package selfmetrics

import (
	"context"
	"maps"
	"slices"

	"github.com/Wimanaconda/logline/internal/vector"
)

// vectorComponent is what Vector's exporter says about one of its
// components, summed over the label sets a counter is split by (error
// type and stage, whether a discard was intentional).
type vectorComponent struct {
	kind, typ                      string
	in, out, discarded, errors     float64 // counters
	bytesIn, bytesOut              float64 // counters
	bufferEvents, bufferBytes      float64 // gauges
	utilization                    float64
	hasBuffer, hasUtil, hasBytesIn bool
	hasBytesOut                    bool
}

// vector samples Vector's own exporter (internal_metrics behind a
// prometheus_exporter on loopback, rendered into every configuration):
// one event per component with its events in and out, drops and errors
// per second, buffer depth and utilization, and one summary event with
// the totals and Vector's starts and reloads. Nothing when the exporter
// does not answer; the gap is Vector being down, which the service
// event shows.
func (c *Collector) vector(ctx context.Context, dt float64) (summary map[string]any, components []map[string]any) {
	if c.o.VectorMetrics == "" {
		return nil, nil
	}
	ms, err := vector.Scrape(ctx, c.o.VectorMetrics)
	if err != nil {
		if !c.vectorFailed {
			c.o.Logger.Warn("Vector's metrics are not readable; index=_metrics has no vector events until they are", "address", c.o.VectorMetrics, "err", err.Error())
			c.vectorFailed = true
		}
		return nil, nil
	}
	if c.vectorFailed {
		c.o.Logger.Info("Vector's metrics are readable again", "address", c.o.VectorMetrics)
		c.vectorFailed = false
	}
	comps := map[string]*vectorComponent{}
	comp := func(m vector.Metric) *vectorComponent {
		id := m.Labels["component_id"]
		if id == "" {
			return nil
		}
		x := comps[id]
		if x == nil {
			x = &vectorComponent{kind: m.Labels["component_kind"], typ: m.Labels["component_type"]}
			comps[id] = x
		}
		return x
	}
	summary = map[string]any{}
	for _, m := range ms {
		switch m.Name {
		case "vector_started_total":
			summary["starts"] = m.Value
		case "vector_reloaded_total":
			summary["reloads"] = m.Value
		case "vector_reload_errors_total":
			summary["reloads_refused"] = m.Value
		case "vector_component_received_events_total":
			if x := comp(m); x != nil {
				x.in += m.Value
			}
		case "vector_component_sent_events_total":
			if x := comp(m); x != nil {
				x.out += m.Value
			}
		case "vector_component_discarded_events_total", "vector_buffer_discarded_events_total":
			if x := comp(m); x != nil {
				x.discarded += m.Value
			}
		case "vector_component_errors_total":
			if x := comp(m); x != nil {
				x.errors += m.Value
			}
		case "vector_component_received_bytes_total":
			if x := comp(m); x != nil {
				x.bytesIn, x.hasBytesIn = x.bytesIn+m.Value, true
			}
		case "vector_component_sent_bytes_total", "vector_component_sent_event_bytes_total":
			if x := comp(m); x != nil && !(m.Name == "vector_component_sent_event_bytes_total" && x.hasBytesOut) {
				x.bytesOut, x.hasBytesOut = x.bytesOut+m.Value, true
			}
		case "vector_buffer_events":
			if x := comp(m); x != nil {
				x.bufferEvents, x.hasBuffer = x.bufferEvents+m.Value, true
			}
		case "vector_buffer_byte_size":
			if x := comp(m); x != nil {
				x.bufferBytes, x.hasBuffer = x.bufferBytes+m.Value, true
			}
		case "vector_utilization":
			if x := comp(m); x != nil {
				x.utilization, x.hasUtil = m.Value, true
			}
		}
	}
	if len(summary) == 0 && len(comps) == 0 {
		return nil, nil
	}
	var inPS, outPS, dropPS, errPS, bufEvents, bufBytes float64
	ratesKnown := false
	for _, id := range slices.Sorted(maps.Keys(comps)) {
		x := comps[id]
		f := map[string]any{"component": id, "kind": x.kind, "type": x.typ}
		key := "vector." + id + "."
		if r, ok := c.rate(key+"in", x.in, dt); ok {
			f["events_in_ps"] = round(r)
			if x.kind == "source" {
				inPS += r
			}
			ratesKnown = true
		}
		if r, ok := c.rate(key+"out", x.out, dt); ok {
			f["events_out_ps"] = round(r)
			if x.kind == "sink" {
				outPS += r
			}
		}
		if r, ok := c.rate(key+"discarded", x.discarded, dt); ok {
			f["discarded_ps"] = round(r)
			dropPS += r
		}
		if r, ok := c.rate(key+"errors", x.errors, dt); ok {
			f["errors_ps"] = round(r)
			errPS += r
		}
		if x.hasBytesIn {
			if r, ok := c.rate(key+"bytes_in", x.bytesIn, dt); ok {
				f["bytes_in_bps"] = round(r)
			}
		}
		if x.hasBytesOut {
			if r, ok := c.rate(key+"bytes_out", x.bytesOut, dt); ok {
				f["bytes_out_bps"] = round(r)
			}
		}
		if x.hasBuffer {
			f["buffer_events"], f["buffer_bytes"] = x.bufferEvents, x.bufferBytes
			bufEvents += x.bufferEvents
			bufBytes += x.bufferBytes
		}
		if x.hasUtil {
			f["utilization_pct"] = round(x.utilization * 100)
		}
		components = append(components, f)
	}
	summary["components"] = float64(len(comps))
	summary["buffer_events"], summary["buffer_bytes"] = bufEvents, bufBytes
	if ratesKnown {
		summary["events_in_ps"], summary["events_out_ps"] = round(inPS), round(outPS)
		summary["discarded_ps"], summary["errors_ps"] = round(dropPS), round(errPS)
	}
	return summary, components
}
