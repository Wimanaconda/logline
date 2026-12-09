// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// Per-input ingest rates come from Vector: the engine samples every
// source component of the generated configuration into index=_metrics
// (source=vector_component, kind=source; the component in_<input> is
// the input), so an input's rate now, its rate over the last hour and
// day, and when it last received anything are a query over the samples.
// Events do not carry the input they came through, so the events table
// cannot say; it can say per sourcetype, and does (SourcetypeVolume).

// InputRate is one enabled input's ingest, from Vector's samples.
type InputRate struct {
	Input     string  `json:"input"`
	Type      string  `json:"type"`
	Component string  `json:"component"`
	EventsPS  float64 `json:"events_ps"`  // over the last five minutes
	BytesBPS  float64 `json:"bytes_bps"`  // over the last five minutes; 0 for sources that do not count bytes
	Events1h  int64   `json:"events_1h"`  // estimated from the samples of the last hour
	Events24h int64   `json:"events_24h"` // estimated from the samples of the last 24 hours
	// LastActive is the last sample that saw events; zero when none did
	// in the last 24 hours.
	LastActive time.Time `json:"last_active,omitempty"`
	// Status is receiving (events in the last 15 minutes); silent (an
	// input that normally receives data, at least an event a minute over
	// the day and events in most hours of at least six hours of samples,
	// and none in the last 15 minutes: the warning); idle (some
	// events today, none in the last 15 minutes, too few to call it
	// stopped); quiet (none in 24 hours); or unknown (no samples:
	// Vector's metrics are not readable, or the input is new).
	Status string `json:"status"`
}

// SourcetypeVolume is events per sourcetype over the last 24 hours.
type SourcetypeVolume struct {
	Sourcetype string    `json:"sourcetype"`
	Count      int64     `json:"count"`
	LastHour   int64     `json:"last_hour"`
	Last       time.Time `json:"last"`
}

const (
	InputReceiving = "receiving"
	InputSilent    = "silent"
	InputIdle      = "idle"
	InputQuiet     = "quiet"
	InputUnknown   = "unknown"

	silentAfter = 15 * time.Minute
	// normalRate is the day's average, in events a second, from which
	// an input counts as one that normally receives data: one a minute.
	normalRate = 1.0 / 60
	// An input is only called one that normally receives data once its
	// samples cover habitHistory, and it received something in most of
	// the hours they cover (habitShare): a new engine's first half hour,
	// or a source that talks in bursts (the engine's own logs), is not a
	// habit, and its pause is not an outage (#456).
	habitHistory = 6 * time.Hour
	habitShare   = 0.75
)

// componentSample is what the samples say about one source component.
type componentSample struct {
	nowPS, nowBPS, max15m, max24h, avg1h, avg24h float64
	lastActive, lastSample                       time.Time
	// firstSample is the oldest sample of the day; activeHours the
	// hours with events, of the sampledHours that have samples.
	firstSample               time.Time
	activeHours, sampledHours int64
}

// habitual says the samples show an input that normally receives data:
// a day's average of at least one event a minute, over samples old
// enough, with events in most of the hours they cover.
func (s componentSample) habitual(now time.Time) bool {
	return s.avg24h >= normalRate && !s.firstSample.IsZero() && now.Sub(s.firstSample) >= habitHistory &&
		s.sampledHours > 0 && float64(s.activeHours) >= habitShare*float64(s.sampledHours)
}

// inputSamples reads the last 24 hours of source-component samples.
func inputSamples(ctx context.Context, client *ch.Client, db string) (map[string]componentSample, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ps := "toFloat64OrZero(toString(`fields`.`events_in_ps`))"
	bps := "toFloat64OrZero(toString(`fields`.`bytes_in_bps`))"
	sql := "SELECT toString(`fields`.`component`) AS component, avgIf(" + ps + ", `_time` >= now() - INTERVAL 5 MINUTE), avgIf(" + bps + ", `_time` >= now() - INTERVAL 5 MINUTE), " +
		"maxIf(" + ps + ", `_time` >= now() - INTERVAL 15 MINUTE), max(" + ps + "), " +
		"avgIf(" + ps + ", `_time` >= now() - INTERVAL 1 HOUR), avg(" + ps + "), " +
		"maxIf(`_time`, " + ps + " > 0), max(`_time`), min(`_time`), " +
		"uniqExactIf(toStartOfHour(`_time`), " + ps + " > 0), uniqExact(toStartOfHour(`_time`)) " +
		fmt.Sprintf("FROM `%s`.`events` WHERE `index` = '_metrics' AND `source` = 'vector_component' AND toString(`fields`.`kind`) = 'source' AND `_time` >= now() - INTERVAL 24 HOUR GROUP BY component", db)
	res, err := client.Query(cctx, sql)
	if err != nil {
		return nil, err
	}
	out := map[string]componentSample{}
	for _, row := range res.Rows {
		if len(row) < 9 {
			continue
		}
		s := componentSample{nowPS: toFloat(row[1]), nowBPS: toFloat(row[2]), max15m: toFloat(row[3]), max24h: toFloat(row[4]), avg1h: toFloat(row[5]), avg24h: toFloat(row[6]), lastSample: toTime(row[8])}
		if len(row) >= 12 {
			s.firstSample, s.activeHours, s.sampledHours = toTime(row[9]), toInt(row[10]), toInt(row[11])
		}
		if s.max24h > 0 {
			s.lastActive = toTime(row[7])
		}
		out[fmt.Sprint(row[0])] = s
	}
	return out, nil
}

// inputRates joins the enabled inputs with their samples.
func inputRates(inputs []ingest.Input, samples map[string]componentSample, now time.Time) []InputRate {
	var out []InputRate
	for _, in := range inputs {
		if !in.Enabled {
			continue
		}
		r := InputRate{Input: in.ID, Type: string(in.Type), Component: ingest.InputComponent(in.ID), Status: InputUnknown}
		if s, ok := samples[r.Component]; ok {
			r.EventsPS, r.BytesBPS = round2(s.nowPS), round2(s.nowBPS)
			r.Events1h, r.Events24h = int64(s.avg1h*3600+0.5), int64(s.avg24h*86400+0.5)
			r.LastActive = s.lastActive
			switch {
			case s.max15m > 0:
				r.Status = InputReceiving
			case now.Sub(s.lastSample) >= silentAfter:
				// The samples stopped, not the input: the collector is down.
			case s.max24h > 0 && s.habitual(now):
				r.Status = InputSilent
			case s.max24h > 0:
				r.Status = InputIdle
			default:
				r.Status = InputQuiet
			}
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EventsPS != out[j].EventsPS {
			return out[i].EventsPS > out[j].EventsPS
		}
		return out[i].Input < out[j].Input
	})
	return out
}

// sourcetypeVolumes is events per sourcetype over the last 24 hours,
// from the events table.
func sourcetypeVolumes(ctx context.Context, client *ch.Client, db string) ([]SourcetypeVolume, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := client.Query(cctx, fmt.Sprintf("SELECT `sourcetype`, count() AS c, countIf(`_indextime` >= now() - INTERVAL 1 HOUR), max(`_indextime`) FROM `%s`.`events` WHERE `_indextime` >= now() - INTERVAL 24 HOUR GROUP BY `sourcetype` ORDER BY c DESC LIMIT 50", db))
	if err != nil {
		return nil, err
	}
	var out []SourcetypeVolume
	for _, row := range res.Rows {
		if len(row) < 4 {
			continue
		}
		out = append(out, SourcetypeVolume{Sourcetype: fmt.Sprint(row[0]), Count: toInt(row[1]), LastHour: toInt(row[2]), Last: toTime(row[3])})
	}
	return out, nil
}

// loadInputs reads the engine's inputs with the master key the host
// holds, since a HEC input's token secrets are sealed with it; nil when
// the store or the key is not readable from here (the engine and doctor
// as root or the logline user can; another user gets no inputs check).
func loadInputs(p Paths, dataDir string) []ingest.Input {
	if dataDir == "" {
		return nil
	}
	// Read only, inside an os.Root of the directory: root runs doctor and
	// the support bundle's report (F-417-8).
	store := ingest.NewStoreOn(state.OpenFilesReadOnly(dataDir))
	if p.Installed() {
		store.Key, _, _ = secrets.Find(p.MasterKey()) // best effort: without the key a store with sealed tokens refuses below, and the check is skipped
	}
	inputs, err := store.Inputs()
	if err != nil {
		return nil
	}
	return inputs
}

// inputs is the check: every enabled input that received events in the
// last 24 hours is still receiving them. An input that normally receives
// data and stopped is what an operator wants told; one that never
// received anything today is named, not warned about.
func (c *checker) inputs(ctx context.Context, inputs []ingest.Input) {
	if c.client == nil || c.sys.Rehearsal || len(inputs) == 0 {
		return
	}
	samples, err := inputSamples(ctx, c.client, c.db)
	if err != nil {
		c.r.Add("inputs", health.Warn, "cannot query index=_metrics for the inputs' rates: "+err.Error(), "")
		return
	}
	rates := inputRates(inputs, samples, time.Now())
	var receiving, silent, idle, quiet, unknown []string
	var total float64
	for _, r := range rates {
		switch r.Status {
		case InputReceiving:
			receiving = append(receiving, r.Input)
			total += r.EventsPS
		case InputSilent:
			silent = append(silent, r.Input)
		case InputIdle:
			idle = append(idle, r.Input)
		case InputQuiet:
			quiet = append(quiet, r.Input)
		default:
			unknown = append(unknown, r.Input)
		}
	}
	searchFix := "check the sender; logline service logs vector; index=_metrics source=vector_component kind=source | timechart avg(events_in_ps) by component"
	switch {
	case len(silent) > 0:
		c.r.Add("inputs", health.Warn, fmt.Sprintf("silent: %s (normally receiving: at least an event a minute over the day, in most hours; none in the last 15 minutes)", strings.Join(silent, ", ")), searchFix)
	case len(receiving) == 0 && len(unknown) == len(rates):
		c.r.Add("inputs", health.Warn, "no Vector component samples in index=_metrics; per-input rates are unknown", "the engine reads Vector's metrics at LOGLINE_VECTOR_METRICS (default "+ingest.DefaultMetricsAddress+"); journalctl -u "+EngineUnit+" | grep metrics")
	default:
		msg := fmt.Sprintf("%d receiving, %s events/s in all", len(receiving), trimFloat(total))
		if len(idle) > 0 {
			msg += "; idle (a few events today, none lately): " + strings.Join(idle, ", ")
		}
		if len(quiet) > 0 {
			msg += "; nothing today from " + strings.Join(quiet, ", ")
		}
		if len(unknown) > 0 {
			msg += "; no samples yet for " + strings.Join(unknown, ", ")
		}
		c.r.Add("inputs", health.OK, msg, "")
	}
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func trimFloat(f float64) string {
	s := fmt.Sprintf("%.1f", f)
	return strings.TrimSuffix(s, ".0")
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case uint64:
		return float64(x)
	case string:
		var f float64
		fmt.Sscan(x, &f) // best effort: a value that does not parse is 0
		return f
	}
	return 0
}
