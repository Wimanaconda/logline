// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// BaselineCmd compares each entity with its own past (docs/BASELINES.md).
// Logline's own command, with no counterpart of the same name elsewhere.
// Three modes:
//
//   - band (the default): a metric per entity and time bucket, against
//     the median and the median absolute deviation of the same entity's
//     earlier buckets of the same season (hour of the week, or hour of
//     the day while the history is thin); a bucket far enough outside
//     the band is unusual, a spike or a drop.
//   - new: a value of Field an entity has not had before in the range,
//     once the entity has been seen for the warm-up.
//   - rare: a value of Field seen by fewer than Entities entities.
//
// By default every bucket (band) or pair (new, rare) is a row with its
// expected value and state; only=true keeps the unusual ones; summary
// =true gives what a baseline keeps per entity and season (what the
// engine stores for an alert). With Model the command compares with the
// baseline an Unusual activity alert keeps instead of learning from the
// search's own range, and takes its shape from that alert.
type BaselineCmd struct {
	Mode string
	// Agg is band mode's metric: count, dc, sum or avg, with its field.
	Agg Agg
	// Field is new and rare mode's value field.
	Field string
	// By are the fields that name an entity, up to MaxBaselineBy.
	By []string
	// Span is the bucket of band mode ("1h" when empty); Season how
	// buckets are compared: auto, week, day or none.
	Span   string
	Season string
	// Weeks is how much history a band bucket is compared with, in
	// weeks of the season (4 when 0).
	Weeks int
	// Sensitivity names a preset (BaselinePresets); the options after it
	// override the preset's values, zero meaning the preset's.
	Sensitivity string
	Threshold   float64
	Factor      float64
	Direction   string
	MinVolume   float64
	HasVolume   bool
	Warmup      string
	MaxEntities int
	Entities    int
	// Recent keeps the unusual rows to the last Recent of the range (a
	// span): what an alert that runs every hour asks of a longer range.
	Recent  string
	Only    bool
	Summary bool
	Model   string
}

func (*BaselineCmd) Name() string { return "baseline" }

// The modes.
const (
	BaselineBand = "band"
	BaselineNew  = "new"
	BaselineRare = "rare"
)

// The seasons.
const (
	SeasonAuto = "auto"
	SeasonWeek = "week"
	SeasonDay  = "day"
	SeasonNone = "none"
)

// Limits.
const (
	MaxBaselineBy       = 3
	MaxBaselineWeeks    = 12
	MaxBaselineEntities = 20000
)

// BaselinePreset is what a sensitivity means (D336-3).
type BaselinePreset struct {
	Name string `json:"name"`
	// Threshold is how many spreads from the expected value a bucket
	// must be; MinVolume the least value (a spike) or expected value (a
	// drop) that counts; Warmup how long an entity is seen before it
	// can fire; MaxEntities how many entities are tracked, the busiest;
	// Entities how few entities make a value rare.
	Threshold   float64 `json:"threshold"`
	MinVolume   float64 `json:"min_volume"`
	Warmup      string  `json:"warmup"`
	MaxEntities int     `json:"max_entities"`
	Entities    int     `json:"entities"`
}

// BaselinePresets are the sensitivities, least sensitive first.
var BaselinePresets = []BaselinePreset{
	{Name: "low", Threshold: 4.5, MinVolume: 20, Warmup: "14d", MaxEntities: 500, Entities: 2},
	{Name: "medium", Threshold: 3.5, MinVolume: 10, Warmup: "7d", MaxEntities: 2000, Entities: 3},
	{Name: "high", Threshold: 2.5, MinVolume: 5, Warmup: "3d", MaxEntities: 5000, Entities: 5},
}

// PresetOf is the named sensitivity, medium for "".
func PresetOf(name string) (BaselinePreset, bool) {
	if name == "" {
		name = "medium"
	}
	for _, p := range BaselinePresets {
		if p.Name == name {
			return p, true
		}
	}
	return BaselinePreset{}, false
}

// BaselineSettings are a command's thresholds with the preset filled in.
type BaselineSettings struct {
	Threshold   float64
	Factor      float64
	Direction   string
	MinVolume   float64
	Warmup      time.Duration
	MaxEntities int
	Entities    int
	Recent      time.Duration
	// Only keeps the unusual rows.
	Only bool
}

// Settings resolves the command's thresholds against its sensitivity.
func (c *BaselineCmd) Settings() BaselineSettings {
	p, _ := PresetOf(c.Sensitivity) // cannot fail: the parser checked the name
	s := BaselineSettings{Threshold: p.Threshold, MinVolume: p.MinVolume, MaxEntities: p.MaxEntities, Entities: p.Entities, Direction: "both", Factor: c.Factor, Only: c.Only}
	s.Warmup, _ = ParseSpanDuration(p.Warmup) // cannot fail: the presets' spans parse
	if c.Threshold > 0 {
		s.Threshold = c.Threshold
	}
	if c.HasVolume {
		s.MinVolume = c.MinVolume
	}
	if c.Warmup != "" {
		s.Warmup, _ = ParseSpanDuration(c.Warmup) // cannot fail: the parser checked it
	}
	if c.MaxEntities > 0 {
		s.MaxEntities = c.MaxEntities
	}
	if c.Entities > 0 {
		s.Entities = c.Entities
	}
	if c.Direction != "" {
		s.Direction = c.Direction
	}
	if c.Recent != "" {
		s.Recent, _ = ParseSpanDuration(c.Recent) // cannot fail: the parser checked it
	}
	return s
}

var spanDurRe = regexp.MustCompile(`^(\d+)\s*([a-zA-Z]+)$`)

// ParseSpanDuration reads a span of seconds to weeks ("15m", "1h",
// "7d", "2w"; "0" is none).
func ParseSpanDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "0" {
		return 0, nil
	}
	m := spanDurRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a span such as 15m, 1h, 7d or 2w", s)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a span such as 15m, 1h, 7d or 2w", s)
	}
	var unit time.Duration
	switch strings.ToLower(m[2]) {
	case "s", "sec", "secs", "second", "seconds":
		unit = time.Second
	case "m", "min", "mins", "minute", "minutes":
		unit = time.Minute
	case "h", "hr", "hrs", "hour", "hours":
		unit = time.Hour
	case "d", "day", "days":
		unit = 24 * time.Hour
	case "w", "week", "weeks":
		unit = 7 * 24 * time.Hour
	default:
		return 0, fmt.Errorf("%q is not a span such as 15m, 1h, 7d or 2w", s)
	}
	return time.Duration(n) * unit, nil
}

// BucketSpan checks a band bucket: a minute to a day that divides an
// hour (under an hour), a day (under a day) or is a day.
func BucketSpan(s string) (time.Duration, error) {
	if s == "" {
		s = "1h"
	}
	d, err := ParseSpanDuration(s)
	if err != nil || d == 0 {
		return 0, fmt.Errorf("baseline span %q: a span such as 5m, 15m, 1h or 1d", s)
	}
	switch {
	case d < time.Minute || d > 24*time.Hour:
		return 0, fmt.Errorf("baseline span %s: from 1m to 1d", s)
	case d < time.Hour && time.Hour%d != 0:
		return 0, fmt.Errorf("baseline span %s: a span under an hour must divide an hour (1m, 5m, 10m, 15m, 30m)", s)
	case d >= time.Hour && d < 24*time.Hour && (d%time.Hour != 0 || (24*time.Hour)%d != 0):
		return 0, fmt.Errorf("baseline span %s: a span of hours must divide a day (1h, 2h, 3h, 4h, 6h, 12h)", s)
	}
	return d, nil
}

// BaselineMetrics are band mode's aggregations, with the names they
// also go by.
var BaselineMetrics = map[string]string{"count": "count", "c": "count", "dc": "dc", "distinct_count": "dc", "sum": "sum", "avg": "avg", "mean": "avg"}

var modelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// baselineCmd parses `baseline [new|rare] [<metric>|<field>] [by
// <field>, ...] [option=value ...]`.
func (p *parser) baselineCmd(sub bool, pos int) *BaselineCmd {
	cmd := &BaselineCmd{Mode: BaselineBand}
	first := true
	shape := false // an aggregation, a field or by was given
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if t.Kind == Comma {
			p.lx.next(ModeSearch)
			continue
		}
		if name, value, ok := p.option(); ok {
			first = false
			p.baselineOption(cmd, name, value, t.Pos)
			continue
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in baseline", t)
		}
		word := strings.ToLower(t.Text)
		switch {
		case t.Kind == Word && word == "by":
			p.lx.next(ModeSearch)
			cmd.By = append(cmd.By, p.baselineFields(sub)...)
			if len(cmd.By) == 0 {
				p.fail(t.Pos, "BY needs at least one field")
			}
			shape = true
		case first && t.Kind == Word && (word == BaselineNew || word == BaselineRare) && !p.callFollows():
			p.lx.next(ModeSearch)
			cmd.Mode = word
		case cmd.Mode == BaselineBand:
			if cmd.Agg.Func != "" {
				p.fail(t.Pos, "baseline takes one metric; %s is a second", t.Text)
			}
			cmd.Agg = p.aggTerm()
			shape = true
		default:
			if cmd.Field != "" {
				p.fail(t.Pos, "baseline %s takes one field; %s is a second", cmd.Mode, t.Text)
			}
			p.lx.next(ModeSearch)
			cmd.Field = t.Text
			shape = true
		}
		first = false
	}
	if cmd.Model != "" {
		if shape || cmd.Mode != BaselineBand || cmd.Span != "" || cmd.Season != "" || cmd.Weeks != 0 || cmd.MaxEntities != 0 || cmd.Summary {
			p.fail(pos, "baseline model=%s takes its metric, fields, span, season, history and cap from the alert; give only only=, recent= and the thresholds", cmd.Model)
		}
		return cmd
	}
	switch cmd.Mode {
	case BaselineBand:
		if cmd.Agg.Func == "" {
			cmd.Agg = Agg{Func: "count"}
		}
		fn, ok := BaselineMetrics[cmd.Agg.Func]
		if !ok || cmd.Agg.Expr != nil {
			p.fail(pos, "baseline measures count, dc(field), sum(field) or avg(field), not %s", cmd.Agg.DefaultName())
		}
		if fn != "count" && cmd.Agg.Field == "" {
			p.fail(pos, "baseline %s needs a field: %s(field)", cmd.Agg.Func, cmd.Agg.Func)
		}
		if _, err := BucketSpan(cmd.Span); err != nil {
			p.fail(pos, "%v", err)
		}
		if cmd.Entities != 0 {
			p.fail(pos, "baseline entities= is for rare mode")
		}
	default:
		if cmd.Field == "" {
			p.fail(pos, "baseline %s needs the field whose values it watches: baseline %s country by user", cmd.Mode, cmd.Mode)
		}
		if cmd.Span != "" || cmd.Season != "" || cmd.Weeks != 0 || cmd.Threshold != 0 || cmd.Factor != 0 || cmd.Direction != "" || cmd.HasVolume {
			p.fail(pos, "baseline %s has no buckets or band: span, season, weeks, threshold, factor, direction and min_volume are for the default mode", cmd.Mode)
		}
		if cmd.Mode == BaselineNew && cmd.Entities != 0 {
			p.fail(pos, "baseline entities= is for rare mode")
		}
	}
	if len(cmd.By) == 0 {
		p.fail(pos, "baseline needs the fields that name an entity: by user, by host, by src_ip")
	}
	if len(cmd.By) > MaxBaselineBy {
		p.fail(pos, "baseline takes at most %d BY fields", MaxBaselineBy)
	}
	seen := map[string]bool{cmd.Field: cmd.Field != ""}
	for _, f := range cmd.By {
		if seen[f] {
			p.fail(pos, "baseline names %s twice", f)
		}
		seen[f] = true
	}
	if cmd.Summary && cmd.Only {
		p.fail(pos, "baseline summary=true gives the baseline itself, which only=true cannot narrow")
	}
	return cmd
}

// callFollows says the word under the cursor opens a call: `new(`.
func (p *parser) callFollows() bool {
	st := p.lx.save()
	defer p.lx.restore(st)
	p.lx.next(ModeSearch)
	return p.lx.peek(ModeSearch).Kind == LParen
}

// baselineFields reads the BY list up to the end or the first option.
func (p *parser) baselineFields(sub bool) []string {
	var out []string
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return out
		}
		if t.Kind == Comma {
			p.lx.next(ModeSearch)
			continue
		}
		st := p.lx.save()
		if _, _, ok := p.option(); ok {
			p.lx.restore(st)
			return out
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in field list", t)
		}
		p.lx.next(ModeSearch)
		if strings.Contains(t.Text, "*") {
			p.fail(t.Pos, "baseline takes field names without wildcards: %s", t.Text)
		}
		out = append(out, t.Text)
	}
}

func (p *parser) baselineOption(cmd *BaselineCmd, name, value string, pos int) {
	num := func(lo, hi float64) float64 {
		f, err := strconv.ParseFloat(value, 64)
		if err != nil || f < lo || f > hi {
			p.fail(pos, "baseline %s is a number from %g to %g, got %q", name, lo, hi, value)
		}
		return f
	}
	whole := func(lo, hi int) int {
		n, err := strconv.Atoi(value)
		if err != nil || n < lo || n > hi {
			p.fail(pos, "baseline %s is a whole number from %d to %d, got %q", name, lo, hi, value)
		}
		return n
	}
	span := func() string {
		if _, err := ParseSpanDuration(value); err != nil {
			p.fail(pos, "baseline %s: %v", name, err)
		}
		return value
	}
	switch name {
	case "span":
		cmd.Span = value
	case "season":
		v := strings.ToLower(value)
		if v != SeasonAuto && v != SeasonWeek && v != SeasonDay && v != SeasonNone {
			p.fail(pos, "baseline season is auto, week, day or none, got %q", value)
		}
		cmd.Season = v
	case "weeks":
		cmd.Weeks = whole(1, MaxBaselineWeeks)
	case "sensitivity":
		v := strings.ToLower(value)
		if _, ok := PresetOf(v); !ok {
			p.fail(pos, "baseline sensitivity is low, medium or high, got %q", value)
		}
		cmd.Sensitivity = v
	case "threshold":
		cmd.Threshold = num(0.5, 50)
	case "factor":
		cmd.Factor = num(1, 1000)
	case "direction":
		v := strings.ToLower(value)
		switch v {
		case "both", "up", "down":
		case "spike", "spikes":
			v = "up"
		case "drop", "drops":
			v = "down"
		default:
			p.fail(pos, "baseline direction is both, up or down, got %q", value)
		}
		cmd.Direction = v
	case "min_volume":
		cmd.MinVolume, cmd.HasVolume = num(0, 1e15), true
	case "warmup":
		cmd.Warmup = span()
	case "max_entities":
		cmd.MaxEntities = whole(1, MaxBaselineEntities)
	case "entities":
		cmd.Entities = whole(1, 100000)
	case "recent":
		cmd.Recent = span()
	case "only":
		cmd.Only = parseBool(value)
	case "summary":
		cmd.Summary = parseBool(value)
	case "model":
		if !modelRe.MatchString(value) {
			p.fail(pos, "baseline model is an Unusual activity alert's id, got %q", value)
		}
		cmd.Model = value
	default:
		p.fail(pos, "unknown baseline option %s", name)
	}
}

func formatBaseline(c *BaselineCmd) string {
	parts := []string{"baseline"}
	if c.Model == "" {
		if c.Mode != BaselineBand {
			parts = append(parts, c.Mode, c.Field)
		} else {
			parts = append(parts, formatAggs([]Agg{c.Agg}))
		}
		parts = append(parts, "by", strings.Join(c.By, ", "))
	} else {
		parts = append(parts, "model="+c.Model)
	}
	add := func(name, v string) {
		if v != "" {
			parts = append(parts, name+"="+v)
		}
	}
	add("span", c.Span)
	add("season", c.Season)
	if c.Weeks > 0 {
		add("weeks", strconv.Itoa(c.Weeks))
	}
	add("sensitivity", c.Sensitivity)
	if c.Threshold > 0 {
		add("threshold", strconv.FormatFloat(c.Threshold, 'g', -1, 64))
	}
	if c.Factor > 0 {
		add("factor", strconv.FormatFloat(c.Factor, 'g', -1, 64))
	}
	add("direction", c.Direction)
	if c.HasVolume {
		add("min_volume", strconv.FormatFloat(c.MinVolume, 'g', -1, 64))
	}
	add("warmup", c.Warmup)
	if c.MaxEntities > 0 {
		add("max_entities", strconv.Itoa(c.MaxEntities))
	}
	if c.Entities > 0 {
		add("entities", strconv.Itoa(c.Entities))
	}
	add("recent", c.Recent)
	if c.Only {
		add("only", "true")
	}
	if c.Summary {
		add("summary", "true")
	}
	return strings.Join(parts, " ")
}
