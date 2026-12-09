// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// The baseline command (docs/BASELINES.md, D336-1 to D336-4).
//
// Band mode is a metric per entity and bucket, compared with the same
// entity's earlier buckets of the same season. The layers:
//
//  1. the metric grouped by the entity fields and the bucket, the
//     buckets with no events filled with nothing from the entity's first
//     bucket to the end of the range (WITH FILL by the sorting prefix,
//     so each entity is filled on its own and none before it was seen);
//  2. the value (0 for a filled count, dc or sum; none for an avg), the
//     season keys, whether the bucket is cut by the range, and per
//     entity its first bucket, its volume and the number of entities;
//  3. the entities ranked by volume, the busiest first;
//  4. the history of each bucket: the values of the same entity's
//     earlier buckets of the same season, at most the weeks asked for,
//     past the cap of entities left out;
//  5. the median and the median absolute deviation of the history;
//  6. the spread (1.4826 times the deviation, at least a floor), the
//     score (how many spreads from the median) and the state;
//  7. the output, and with only=true the unusual rows alone.
//
// Every layer after the first runs on the node that runs the search:
// the first is an aggregation, which on a cluster runs in two stages
// (shards.go). summary=true stops after the ranking and groups the
// values per entity and season instead (what an alert's baseline keeps),
// and model= reads that kept baseline in place of the history.

// BaselineDef is an Unusual activity alert's kept baseline, as the
// compiler reads it (internal/baseline): the tables in the search's
// database, the build to read, the alert's shape and thresholds.
type BaselineDef struct {
	Rule  string
	Build int
	// Model and Values are the tables: per entity and season key (band),
	// and the entity and value pairs (new, rare).
	Model, Values string
	// The shape: what the summary that made the build was.
	Mode   string
	Agg    spl.Agg
	Field  string
	By     []string
	Span   string
	Season string
	// Thresholds are the alert's: its sensitivity and the options over
	// it, which the command's own options override.
	Thresholds spl.BaselineCmd
	// BuildEnd is where the build's history ends, HistoryStart where it
	// starts.
	BuildEnd, HistoryStart time.Time
	// Suppressed are entities that never fire; Reset entities whose
	// history was forgotten after the build, which warm up again. Both
	// as entity keys (BaselineEntityKey's values).
	Suppressed, Reset []string
}

// ErrNoBaselines is what model= says when nothing keeps baselines.
var ErrNoBaselines = errors.New("baseline model= reads an Unusual activity alert's baseline, which this engine does not keep")

// BaselineEntitySep separates the fields of an entity key.
const BaselineEntitySep = "\x1f"

// BaselineEntityKey is the SQL of an entity's key from its fields'
// columns: their values joined by BaselineEntitySep.
func BaselineEntityKey(cols []string) string {
	parts := make([]string, len(cols))
	for i, c := range cols {
		parts[i] = "toString(" + c + ")"
	}
	return "arrayStringConcat([" + strings.Join(parts, ", ") + "], char(31))"
}

// baselineMinSamples is how many earlier buckets a bucket needs to be
// compared at all.
const baselineMinSamples = 3

// baselineMaxHistory bounds the history of one bucket.
const baselineMaxHistory = 2000

// baselineDefaultWeeks is the history in weeks when weeks= is not given.
const baselineDefaultWeeks = 4

func (b *Builder) baseline(cmd *spl.BaselineCmd) error {
	if _, kind, ok := b.ref("_time"); !ok || kind != KTime {
		return errors.New("baseline needs the _time field: put it before stats, table and the like")
	}
	if cmd.Model != "" {
		return b.baselineModel(cmd)
	}
	if cmd.Mode == spl.BaselineBand {
		return b.baselineBand(cmd, cmd.Settings(), b.timeZone())
	}
	return b.baselinePairs(cmd, cmd.Settings(), nil)
}

// baselineKeys are the entity fields as grouping keys: `expr AS name`,
// the names quoted, and the conditions that keep the rows with every
// field.
func (b *Builder) baselineKeys(by []string) (keys, names, notNull []string) {
	for _, f := range by {
		expr, kind, ok := b.ref(f)
		names = append(names, q(f))
		if !ok {
			keys = append(keys, "CAST(NULL AS Nullable(String)) AS "+q(f))
			notNull = append(notNull, "0")
			continue
		}
		notNull = append(notNull, expr+" IS NOT NULL")
		keys = append(keys, strOf(expr, kind)+" AS "+q(f))
	}
	return keys, names, notNull
}

// cols renders names against the current layer.
func (b *Builder) cols(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = b.in + "." + n
	}
	return out
}

// colsAs renders names against the current layer, each kept under its
// own name.
func (b *Builder) colsAs(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = b.in + "." + n + " AS " + n
	}
	return out
}

// seasonKeys are the season keys of a bucket start t in the zone tz:
// for a span under a day the hour of the week (Monday 0:00 is 0) and
// the hour of the day; for a day the weekday and nothing.
func seasonKeys(t, tz string, span time.Duration) (week, day string) {
	z := lit(tz)
	if span >= 24*time.Hour {
		return "toUInt16(toDayOfWeek(" + t + ", 0, " + z + ") - 1)", "toUInt16(0)"
	}
	return "toUInt16((toDayOfWeek(" + t + ", 0, " + z + ") - 1) * 24 + toHour(" + t + ", " + z + "))", "toUInt16(toHour(" + t + ", " + z + "))"
}

// historyFrames are how many earlier buckets of the same key a bucket is
// compared with, per season.
func historyFrames(span time.Duration, weeks int) (week, day, none int) {
	per := 1
	if span < time.Hour {
		per = int(time.Hour / span)
	}
	if span >= 24*time.Hour {
		week, day = weeks, 7*weeks
	} else {
		week, day = weeks*per, 7*weeks*per
	}
	none = int(time.Duration(weeks) * 7 * 24 * time.Hour / span)
	return min(week, baselineMaxHistory), min(day, baselineMaxHistory), min(none, baselineMaxHistory)
}

// counting says the metric reads 0 for a bucket with no events.
func counting(fn string) bool { return fn != "avg" }

func baselineSpan(s string) (span, time.Duration, error) {
	d, err := spl.BucketSpan(s)
	if err != nil {
		return span{}, 0, err
	}
	sp := span{N: int(d / time.Minute), Unit: "MINUTE", Dur: d}
	switch {
	case d >= 24*time.Hour:
		sp = span{N: 1, Unit: "DAY", Dur: d}
	case d >= time.Hour:
		sp = span{N: int(d / time.Hour), Unit: "HOUR", Dur: d}
	}
	return sp, d, nil
}

func secs(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }

// baselineBand compiles band mode over the search's own range.
func (b *Builder) baselineBand(cmd *spl.BaselineCmd, set spl.BaselineSettings, tz string) error {
	sp, dur, err := baselineSpan(cmd.Span)
	if err != nil {
		return err
	}
	fn := spl.BaselineMetrics[cmd.Agg.Func]
	metric := cmd.Agg.DefaultName()
	weeks := cmd.Weeks
	if weeks == 0 {
		weeks = baselineDefaultWeeks
	}
	season := cmd.Season
	if season == "" {
		season = spl.SeasonAuto
	}
	timeExpr, _, _ := b.ref("_time")
	b.dropHidden()

	// 1. The metric per entity and bucket, the empty buckets filled.
	keys, names, notNull := b.baselineKeys(cmd.By)
	mexpr, _, _, err := b.agg(spl.Agg{Func: fn, Field: cmd.Agg.Field})
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	group := append(append([]string{}, names...), "`_time`")
	keys = append(keys, b.bucket(timeExpr, sp)+" AS `_time`")
	fill := "ORDER BY " + strings.Join(group, ", ") + " WITH FILL TO " + ts(b.latest) + " STEP " + sp.interval()
	b.commit(b.aggregate(keys, group, []string{mexpr + " AS `__v`"}, "WHERE "+strings.Join(notNull, " AND "), fill), b.schema)
	b.begin()

	// 2. Values, keys, cut buckets, and each entity's first bucket and
	// volume.
	t := b.column("_time")
	v := "toFloat64(" + b.column("__v") + ")"
	tot := "count(" + b.column("__v") + ")"
	if counting(fn) {
		v = "toFloat64(coalesce(" + b.column("__v") + ", 0))"
		tot = "sum(" + v + ")"
	}
	kw, kd := seasonKeys(t, tz, dur)
	part := strings.Join(b.cols(names), ", ")
	sel := append(b.colsAs(names), t+" AS `_time`", v+" AS `__v`", kw+" AS `__kw`", kd+" AS `__kd`",
		"("+t+" < "+ts(b.earliest)+" OR "+t+" + "+sp.interval()+" > "+ts(b.latest)+") AS `__partial`",
		"min("+t+") OVER (PARTITION BY "+part+") AS `__first`",
		tot+" OVER (PARTITION BY "+part+") AS `__tot`",
		"uniqExact("+part+") OVER () AS `__ents`")
	b.commit(b.wrap(strings.Join(sel, ", ")), b.schema)
	b.begin()

	// 3. The entities ranked by volume, and each entity's season.
	part = strings.Join(b.cols(names), ", ")
	seasonOf := lit(season)
	if season == spl.SeasonAuto {
		seasonOf = "if(dateDiff('second', " + b.column("__first") + ", " + ts(b.latest) + ") >= " + secs(3*7*24*time.Hour) + ", 'week', 'day')"
	}
	b.commit(b.wrap("*, dense_rank() OVER (ORDER BY "+b.column("__tot")+" DESC, "+part+") AS `__rank`, "+seasonOf+" AS `__season`"), b.schema)
	b.begin()

	if cmd.Summary {
		return b.baselineSummary(names, set)
	}

	// 4. Each bucket's history, past the cap left out.
	part = strings.Join(b.cols(names), ", ")
	hv := "if(" + b.column("__partial") + ", NULL, " + b.column("__v") + ")"
	nw, nd, nn := historyFrames(dur, weeks)
	frame := func(key string, n int) string {
		p := part
		if key != "" {
			p += ", " + b.column(key)
		}
		return fmt.Sprintf("groupArray(%s) OVER (PARTITION BY %s ORDER BY %s ROWS BETWEEN %d PRECEDING AND 1 PRECEDING)", hv, p, b.column("_time"), n)
	}
	var hists []string
	switch season {
	case spl.SeasonWeek:
		hists = []string{frame("__kw", nw) + " AS `__hw`"}
	case spl.SeasonDay:
		hists = []string{frame("__kd", nd) + " AS `__hd`"}
	case spl.SeasonNone:
		hists = []string{frame("", nn) + " AS `__hn`"}
	default:
		hists = []string{frame("__kw", nw) + " AS `__hw`", frame("__kd", nd) + " AS `__hd`"}
	}
	b.commit(b.wrap("*, "+strings.Join(hists, ", "), fmt.Sprintf("WHERE %s <= %d", b.column("__rank"), set.MaxEntities)), b.schema)
	b.begin()

	// 5. The history's median and deviation.
	var h, except string
	switch season {
	case spl.SeasonWeek:
		h, except = b.column("__hw"), "`__hw`"
	case spl.SeasonDay:
		h, except = b.column("__hd"), "`__hd`"
	case spl.SeasonNone:
		h, except = b.column("__hn"), "`__hn`"
	default:
		h = fmt.Sprintf("if(%s = 'week' AND length(%s) >= %d, %s, %s)", b.column("__season"), b.column("__hw"), baselineMinSamples*max(1, nw/weeks), b.column("__hw"), b.column("__hd"))
		except = "`__hw`, `__hd`"
	}
	b.commit(b.wrap("* EXCEPT ("+except+"), "+h+" AS `__h`, length(`__h`) AS `__n`, "+medMAD("`__h`")), b.schema)
	b.begin()
	return b.baselineScore(names, metric, fn, set, false)
}

// medMAD are the median and the median absolute deviation of an array
// column, as `__med` and `__mad`.
func medMAD(h string) string {
	return "arrayReduce('quantileExactInclusive(0.5)', " + h + ") AS `__med`, " +
		"arrayReduce('quantileExactInclusive(0.5)', arrayMap(x -> abs(x - `__med`), " + h + ")) AS `__mad`"
}

// baselineScore is layers 6 and 7: from a layer with the entity fields,
// `_time`, `__v`, `__n`, `__med`, `__mad`, `__first` and `__partial`
// (and with flags, `__supp` and `__reset`), the spread, the score, the
// state, and the output.
func (b *Builder) baselineScore(names []string, metric, fn string, set spl.BaselineSettings, flags bool) error {
	floor := "greatest(0.1 * abs(" + b.column("__med") + "), 0.000001)"
	if counting(fn) {
		floor = "sqrt(greatest(" + b.column("__med") + ", 1))"
	}
	sig := "greatest(1.4826 * " + b.column("__mad") + ", " + floor + ")"
	score := "if(" + b.column("__n") + " = 0 OR " + b.column("__v") + " IS NULL, NULL, (" + b.column("__v") + " - " + b.column("__med") + ") / " + sig + ")"
	states := []string{b.column("__partial"), "'partial'"}
	warm := b.column("__n") + fmt.Sprintf(" < %d OR ", baselineMinSamples) + b.column("_time") + " < " + b.column("__first") + " + toIntervalSecond(" + secs(set.Warmup) + ")"
	if flags {
		states = append(states, b.column("__supp"), "'suppressed'")
		warm = b.column("__reset") + " OR " + warm
	}
	states = append(states, warm, "'warming up'", "'ready'")
	b.commit(b.wrap("*, "+sig+" AS `__sig`, "+score+" AS `__score`, multiIf("+strings.Join(states, ", ")+") AS `__state`"), b.schema)
	b.begin()

	c := b.column
	k, err := num(set.Threshold)
	if err != nil {
		return fmt.Errorf("baseline threshold: %w", err)
	}
	conds := []string{c("__state") + " = 'ready'", c("__score") + " IS NOT NULL", "abs(" + c("__score") + ") >= " + k}
	switch set.Direction {
	case "up":
		conds = append(conds, c("__score")+" > 0")
	case "down":
		conds = append(conds, c("__score")+" < 0")
	}
	if set.MinVolume > 0 {
		v, err := num(set.MinVolume)
		if err != nil {
			return fmt.Errorf("baseline min_volume: %w", err)
		}
		conds = append(conds, "if("+c("__score")+" > 0, "+c("__v")+" >= "+v+", "+c("__med")+" >= "+v+")")
	}
	if set.Factor > 1 {
		f, err := num(set.Factor)
		if err != nil {
			return fmt.Errorf("baseline factor: %w", err)
		}
		conds = append(conds, "if("+c("__score")+" > 0, "+c("__v")+" >= "+f+" * "+c("__med")+", "+c("__v")+" * "+f+" <= "+c("__med")+")")
	}
	if set.Recent > 0 {
		conds = append(conds, c("_time")+" >= "+ts(b.latest.Add(-set.Recent)))
	}
	unusual := "toUInt8(coalesce(" + strings.Join(conds, " AND ") + ", 0))"
	lower := c("__med") + " - " + k + " * " + c("__sig")
	if counting(fn) {
		lower = "greatest(" + lower + ", 0)"
	}
	has := c("__n") + " > 0"
	r := func(x string, d int) string { return fmt.Sprintf("if(%s, round(%s, %d), NULL)", has, x, d) }
	label := b.entityLabel(names)
	reason := "if(" + unusual + ", format('{} {} {} against an expected {} (usual {} to {})', " + label + ", " + lit(metric) + ", toString(round(" + c("__v") + ", 2)), " +
		"toString(round(" + c("__med") + ", 2)), toString(round(" + lower + ", 2)), toString(round(" + c("__med") + " + " + k + " * " + c("__sig") + ", 2))), '')"
	sel := append(b.colsAs(names), c("_time")+" AS `_time`", c("__v")+" AS "+q(metric),
		r(c("__med"), 4)+" AS `expected`", r(c("__sig"), 4)+" AS `spread`", r(lower, 4)+" AS `lower`", r(c("__med")+" + "+k+" * "+c("__sig"), 4)+" AS `upper`",
		"round("+c("__score")+", 3) AS `score`", "multiIf("+c("__score")+" > 0, 'spike', "+c("__score")+" < 0, 'drop', '') AS `direction`",
		unusual+" AS `unusual`", c("__state")+" AS `state`", c("__n")+" AS `samples`", c("__first")+" AS `first_seen`", reason+" AS `reason`")
	out := &Schema{}
	for _, n := range names {
		out.Fields = append(out.Fields, Field{Name: unq(n), Kind: KString})
	}
	out.Fields = append(out.Fields, Field{"_time", KTime}, Field{metric, KNumber}, Field{"expected", KNumber}, Field{"spread", KNumber},
		Field{"lower", KNumber}, Field{"upper", KNumber}, Field{"score", KNumber}, Field{"direction", KString}, Field{"unusual", KBool},
		Field{"state", KString}, Field{"samples", KNumber}, Field{"first_seen", KTime}, Field{"reason", KString})
	clauses := []string{}
	if set.Only {
		clauses = append(clauses, "WHERE "+unusual)
	}
	clauses = append(clauses, "ORDER BY "+strings.Join(append(b.cols(names), c("_time")), ", "))
	b.commit(b.wrap(strings.Join(sel, ", "), clauses...), out)
	b.events = false
	b.order = nil
	for _, n := range names {
		b.order = append(b.order, orderKey{Name: unq(n), Raw: true})
	}
	b.order = append(b.order, orderKey{Name: "_time", Raw: true})
	return nil
}

// entityLabel is the SQL of an entity as text: the value of one field,
// or field=value pairs for several.
func (b *Builder) entityLabel(names []string) string {
	if len(names) == 1 {
		return "toString(" + b.in + "." + names[0] + ")"
	}
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, "concat("+lit(unq(n)+"=")+", toString("+b.in+"."+n+"))")
	}
	return "arrayStringConcat([" + strings.Join(parts, ", ") + "], ' ')"
}

func unq(n string) string {
	if strings.HasPrefix(n, "`") && strings.HasSuffix(n, "`") {
		return strings.NewReplacer("\\`", "`", "\\\\", "\\").Replace(n[1 : len(n)-1])
	}
	return n
}

// baselineSummary groups the ranked buckets per entity, season and key:
// what an alert's baseline keeps.
func (b *Builder) baselineSummary(names []string, set spl.BaselineSettings) error {
	key := "multiIf(" + b.column("__season") + " = 'week', " + b.column("__kw") + ", " + b.column("__season") + " = 'day', " + b.column("__kd") + ", toUInt16(0))"
	group := append(b.cols(names), b.column("__season"), key)
	sel := append(b.colsAs(names), b.column("__season")+" AS `season`", key+" AS `key`",
		"groupArray(if("+b.column("__partial")+", NULL, "+b.column("__v")+")) AS `__h`",
		"any("+b.column("__first")+") AS `first_seen`",
		"maxIf("+b.column("_time")+", "+b.column("__v")+" > 0) AS `last_seen`",
		"sum(coalesce("+b.column("__v")+", 0)) AS `total`",
		"any("+b.column("__ents")+") AS `entities`",
		"any("+b.column("__rank")+") AS `rank`")
	b.commit(b.wrap(strings.Join(sel, ", "), fmt.Sprintf("WHERE %s <= %d", b.column("__rank"), set.MaxEntities), "GROUP BY "+strings.Join(group, ", ")), b.schema)
	b.begin()
	out := &Schema{}
	var outSel []string
	for _, n := range names {
		out.Fields = append(out.Fields, Field{Name: unq(n), Kind: KString})
		outSel = append(outSel, b.column(unq(n))+" AS "+n)
	}
	outSel = append(outSel, b.column("season")+" AS `season`", b.column("key")+" AS `key`",
		"round(`__med`, 6) AS `expected`", "round(`__mad`, 6) AS `mad`", "length("+b.column("__h")+") AS `samples`",
		b.column("first_seen")+" AS `first_seen`", b.column("last_seen")+" AS `last_seen`", b.column("total")+" AS `total`",
		b.column("entities")+" AS `entities`", b.column("rank")+" AS `rank`", medMAD(b.column("__h")))
	out.Fields = append(out.Fields, Field{"season", KString}, Field{"key", KNumber}, Field{"expected", KNumber}, Field{"mad", KNumber},
		Field{"samples", KNumber}, Field{"first_seen", KTime}, Field{"last_seen", KTime}, Field{"total", KNumber}, Field{"entities", KNumber}, Field{"rank", KNumber})
	order := append(b.cols(names), b.column("season"), b.column("key"))
	b.commit(b.wrap(strings.Join(outSel, ", "), "ORDER BY "+strings.Join(order, ", ")), out)
	// The two helper columns medMAD names stay out of the schema; drop
	// them with a last layer.
	b.begin()
	var final []string
	for _, f := range out.Fields {
		final = append(final, b.column(f.Name)+" AS "+q(f.Name))
	}
	b.commit(b.wrap(strings.Join(final, ", ")), out)
	b.events = false
	b.order = nil
	return nil
}

// baselinePairs compiles new and rare mode over the search's own range;
// with def, against a kept baseline.
func (b *Builder) baselinePairs(cmd *spl.BaselineCmd, set spl.BaselineSettings, def *BaselineDef) error {
	field, by, mode := cmd.Field, cmd.By, cmd.Mode
	if def != nil {
		field, by, mode = def.Field, def.By, def.Mode
	}
	timeExpr, _, _ := b.ref("_time")
	b.dropHidden()

	// 1. The pairs of entity and value, with their first and last time
	// and their events.
	keys, names, notNull := b.baselineKeys(by)
	fexpr, fkind, ok := b.ref(field)
	if !ok {
		fexpr, fkind = "CAST(NULL AS Nullable(String))", KString
		notNull = append(notNull, "0")
	} else {
		notNull = append(notNull, fexpr+" IS NOT NULL")
	}
	fq := q(field)
	keys = append(keys, strOf(fexpr, fkind)+" AS "+fq)
	group := append(append([]string{}, names...), fq)
	aggs := []string{b.shardAgg("min("+timeExpr+")") + " AS `__first`", b.shardAgg("max("+timeExpr+")") + " AS `__last`", b.shardAgg("count()") + " AS `__n`"}
	b.commit(b.aggregate(keys, group, aggs, "WHERE "+strings.Join(notNull, " AND ")), b.schema)
	b.begin()

	recentStart := b.earliest
	if set.Recent > 0 && b.latest.Add(-set.Recent).After(recentStart) {
		recentStart = b.latest.Add(-set.Recent)
	}
	if def != nil {
		return b.baselinePairsModel(names, fq, field, mode, set, def, recentStart)
	}

	// 2. Per entity its first time and volume, per value its entities.
	part := strings.Join(b.cols(names), ", ")
	b.commit(b.wrap("*, min("+b.column("__first")+") OVER (PARTITION BY "+part+") AS `__efirst`, sum("+b.column("__n")+") OVER (PARTITION BY "+part+") AS `__etot`, "+
		"count() OVER (PARTITION BY "+b.column(field)+") AS `__vents`, uniqExact("+part+") OVER () AS `__ents`"), b.schema)
	b.begin()

	// 3. The entities ranked by volume.
	part = strings.Join(b.cols(names), ", ")
	b.commit(b.wrap("*, dense_rank() OVER (ORDER BY "+b.column("__etot")+" DESC, "+part+") AS `__rank`"), b.schema)
	b.begin()

	if cmd.Summary {
		out := &Schema{}
		var sel []string
		for _, n := range names {
			out.Fields = append(out.Fields, Field{Name: unq(n), Kind: KString})
			sel = append(sel, b.column(unq(n))+" AS "+n)
		}
		sel = append(sel, b.column(field)+" AS "+fq, b.column("__first")+" AS `first_seen`", b.column("__last")+" AS `last_seen`", b.column("__n")+" AS `count`",
			b.column("__ents")+" AS `entities`", b.column("__rank")+" AS `rank`")
		out.Fields = append(out.Fields, Field{field, KString}, Field{"first_seen", KTime}, Field{"last_seen", KTime}, Field{"count", KNumber}, Field{"entities", KNumber}, Field{"rank", KNumber})
		b.commit(b.wrap(strings.Join(sel, ", "), fmt.Sprintf("WHERE %s <= %d", b.column("__rank"), set.MaxEntities), "ORDER BY "+strings.Join(append(b.cols(names), b.column(field)), ", ")), out)
		b.events, b.order = false, nil
		return nil
	}

	c := b.column
	var state, unusual, reason, extra string
	var extraField Field
	label := b.entityLabel(names)
	if mode == spl.BaselineNew {
		state = "if(" + c("__first") + " < " + c("__efirst") + " + toIntervalSecond(" + secs(set.Warmup) + "), 'warming up', 'ready')"
		unusual = "toUInt8(" + c("__first") + " >= " + c("__efirst") + " + toIntervalSecond(" + secs(set.Warmup) + ") AND " + c("__first") + " >= " + ts(recentStart) + ")"
		reason = "if(" + unusual + ", format('first {} {} for {} since {}', " + lit(field) + ", toString(" + c(field) + "), " + label + ", formatDateTime(" + ts(b.earliest) + ", '%Y-%m-%d %H:%i', 'UTC')), '')"
		extra, extraField = c("__efirst")+" AS `entity_first_seen`", Field{"entity_first_seen", KTime}
	} else {
		warming := b.latest.Sub(b.earliest) < set.Warmup
		state = "'ready'"
		if warming {
			state = "'warming up'"
		}
		unusual = fmt.Sprintf("toUInt8(%s AND %s < %d AND %s >= %s)", map[bool]string{true: "0", false: "1"}[warming], c("__vents"), set.Entities, c("__last"), ts(recentStart))
		reason = "if(" + unusual + ", format('{} {} seen by {} of {} entities, {} among them', " + lit(field) + ", toString(" + c(field) + "), toString(" + c("__vents") + "), toString(" + c("__ents") + "), " + label + "), '')"
		extra, extraField = c("__vents")+" AS `entities`", Field{"entities", KNumber}
	}
	return b.pairsOutput(names, field, cmd.Only, state, unusual, reason, extra, extraField, fmt.Sprintf("%s <= %d", c("__rank"), set.MaxEntities))
}

// pairsOutput is new and rare mode's last layer.
func (b *Builder) pairsOutput(names []string, field string, only bool, state, unusual, reason, extra string, extraField Field, keep string) error {
	c := b.column
	out := &Schema{}
	var sel []string
	for _, n := range names {
		out.Fields = append(out.Fields, Field{Name: unq(n), Kind: KString})
		sel = append(sel, c(unq(n))+" AS "+n)
	}
	sel = append(sel, c(field)+" AS "+q(field), c("__first")+" AS `_time`", c("__last")+" AS `last_seen`", c("__n")+" AS `count`", extra,
		unusual+" AS `unusual`", state+" AS `state`", reason+" AS `reason`")
	out.Fields = append(out.Fields, Field{field, KString}, Field{"_time", KTime}, Field{"last_seen", KTime}, Field{"count", KNumber}, extraField,
		Field{"unusual", KBool}, Field{"state", KString}, Field{"reason", KString})
	where := []string{}
	if keep != "" {
		where = append(where, keep)
	}
	if only {
		where = append(where, unusual)
	}
	var clauses []string
	if len(where) > 0 {
		clauses = append(clauses, "WHERE "+strings.Join(where, " AND "))
	}
	clauses = append(clauses, "ORDER BY "+strings.Join(append(b.cols(names), c("__first"), c(field)), ", "))
	b.commit(b.wrap(strings.Join(sel, ", "), clauses...), out)
	b.events = false
	b.order = nil
	for _, n := range names {
		b.order = append(b.order, orderKey{Name: unq(n), Raw: true})
	}
	b.order = append(b.order, orderKey{Name: "_time", Raw: true})
	return nil
}

// ---- model= ---------------------------------------------------------------------

// baselineModel compiles the comparison with an alert's kept baseline.
func (b *Builder) baselineModel(cmd *spl.BaselineCmd) error {
	if b.opts.Baselines == nil {
		return ErrNoBaselines
	}
	def, err := b.opts.Baselines(cmd.Model)
	if err != nil {
		return err
	}
	// The alert's thresholds, the command's own over them.
	th := def.Thresholds
	if cmd.Sensitivity != "" {
		th.Sensitivity = cmd.Sensitivity
	}
	if cmd.Threshold > 0 {
		th.Threshold = cmd.Threshold
	}
	if cmd.Factor > 0 {
		th.Factor = cmd.Factor
	}
	if cmd.Direction != "" {
		th.Direction = cmd.Direction
	}
	if cmd.HasVolume {
		th.MinVolume, th.HasVolume = cmd.MinVolume, true
	}
	if cmd.Warmup != "" {
		th.Warmup = cmd.Warmup
	}
	if cmd.Entities > 0 {
		th.Entities = cmd.Entities
	}
	if cmd.Recent != "" {
		th.Recent = cmd.Recent
	}
	set := th.Settings()
	set.Only = cmd.Only
	if def.Mode != spl.BaselineBand {
		if def.BuildEnd.Before(b.earliest) {
			return fmt.Errorf("baseline model=%s: its baseline was built up to %s, before this search's range starts; it is built again on its schedule, or with Build now on the Unusual activity page", cmd.Model, def.BuildEnd.UTC().Format(time.RFC3339))
		}
		return b.baselinePairs(&spl.BaselineCmd{Mode: def.Mode, Field: def.Field, By: def.By, Only: cmd.Only}, set, def)
	}
	return b.baselineBandModel(def, set)
}

// modelBuckets are the buckets of the search's range, each with its
// season keys and whether the range cuts it: an array literal of
// (start, week key, day key, cut).
func modelBuckets(earliest, latest time.Time, d time.Duration, loc *time.Location) ([]string, error) {
	start := earliest.Truncate(d)
	if d >= 24*time.Hour {
		y, m, dd := earliest.In(loc).Date()
		start = time.Date(y, m, dd, 0, 0, 0, 0, loc)
	}
	var out []string
	for t := start; t.Before(latest); {
		next := t.Add(d)
		if d >= 24*time.Hour {
			y, m, dd := t.In(loc).Date()
			next = time.Date(y, m, dd+1, 0, 0, 0, 0, loc)
		}
		lt := t.In(loc)
		wd := (int(lt.Weekday()) + 6) % 7 // Monday 0
		kw, kd := wd*24+lt.Hour(), lt.Hour()
		if d >= 24*time.Hour {
			kw, kd = wd, 0
		}
		cut := t.Before(earliest) || next.After(latest)
		out = append(out, fmt.Sprintf("(%d, toUInt16(%d), toUInt16(%d), %d)", t.UnixMilli(), kw, kd, map[bool]int{true: 1, false: 0}[cut]))
		if len(out) > 1000 {
			return nil, errors.New("baseline model= compares at most 1,000 buckets; narrow the time range")
		}
		t = next
	}
	return out, nil
}

func litIn(col string, xs []string) string {
	if len(xs) == 0 {
		return "0"
	}
	return col + " IN (" + litList(xs) + ")"
}

// baselineBandModel compares the search's buckets with the kept band.
func (b *Builder) baselineBandModel(def *BaselineDef, set spl.BaselineSettings) error {
	sp, dur, err := baselineSpan(def.Span)
	if err != nil {
		return err
	}
	// A kept baseline's buckets and seasons are UTC's, whatever the
	// search's zone (D336-2): its build and its alert read them alike.
	buckets, err := modelBuckets(b.earliest, b.latest, dur, time.UTC)
	if err != nil {
		return err
	}
	if len(buckets) == 0 {
		return errors.New("baseline model=: the time range holds no bucket")
	}
	fn := spl.BaselineMetrics[def.Agg.Func]
	metric := def.Agg.DefaultName()
	timeExpr, _, _ := b.ref("_time")
	b.dropHidden()

	// 1. The metric per entity and bucket.
	keys, names, notNull := b.baselineKeys(def.By)
	mexpr, _, _, err := b.agg(spl.Agg{Func: fn, Field: def.Agg.Field})
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	group := append(append([]string{}, names...), "`_time`")
	keys = append(keys, fmt.Sprintf("toDateTime64(toStartOfInterval(%s, %s, 'UTC'), 3, 'UTC')", timeExpr, sp.interval())+" AS `_time`")
	b.commit(b.aggregate(keys, group, []string{mexpr + " AS `__v`"}, "WHERE "+strings.Join(notNull, " AND ")), b.schema)
	b.begin()

	// 2. Every kept entity and bucket of the range, with what the
	// entity did in it.
	model := q(b.opts.Database) + "." + q(def.Model)
	v := "toFloat64(c.`__v`)"
	if counting(fn) {
		v = "toFloat64(coalesce(c.`__v`, 0))"
	}
	inner := "SELECT " + BaselineEntityKey(b.cols(names)) + " AS `__ek`, toUnixTimestamp64Milli(" + b.column("_time") + ") AS `__tm`, " + b.column("__v") + " AS `__v`\nFROM (\n" + indent(b.sql) + "\n) AS " + b.in
	grid := "SELECT m.`entity` AS `__ek`, toInt64(b.1) AS `__tm`, toBool(b.4) AS `__partial`, m.`expected` AS `__med`, m.`mad` AS `__mad`, m.`samples` AS `__n`, m.`first_seen` AS `__first`,\n" +
		"    " + litIn("m.`entity`", def.Suppressed) + " AS `__supp`, " + litIn("m.`entity`", def.Reset) + " AS `__reset`\n" +
		"FROM " + model + " AS m\nARRAY JOIN [" + strings.Join(buckets, ", ") + "] AS b\n" +
		fmt.Sprintf("WHERE m.`rule` = %s AND m.`build` = %d AND m.`key` = multiIf(m.`season` = 'week', b.2, m.`season` = 'day', b.3, toUInt16(0))", lit(def.Rule), def.Build)
	var split []string
	for i, n := range names {
		split = append(split, fmt.Sprintf("splitByChar(char(31), g.`__ek`)[%d] AS %s", i+1, n))
	}
	b.n++
	b.sql = "SELECT " + strings.Join(split, ", ") + ", fromUnixTimestamp64Milli(g.`__tm`, 'UTC') AS `_time`, " + v + " AS `__v`, g.`__partial` AS `__partial`, " +
		"g.`__med` AS `__med`, g.`__mad` AS `__mad`, g.`__n` AS `__n`, g.`__first` AS `__first`, g.`__supp` AS `__supp`, g.`__reset` AS `__reset`\n" +
		"FROM (\n" + indent(grid) + "\n) AS g\nLEFT JOIN (\n" + indent(inner) + "\n) AS c ON g.`__ek` = c.`__ek` AND g.`__tm` = c.`__tm`"
	b.in = ""
	b.begin()
	return b.baselineScore(names, metric, fn, set, true)
}

// baselinePairsModel compares the search's pairs with the kept ones.
func (b *Builder) baselinePairsModel(names []string, fq, field, mode string, set spl.BaselineSettings, def *BaselineDef, recentStart time.Time) error {
	vals := q(b.opts.Database) + "." + q(def.Values)
	where := fmt.Sprintf("`rule` = %s AND `build` = %d", lit(def.Rule), def.Build)
	cur := "SELECT *, " + BaselineEntityKey(b.cols(names)) + " AS `__ek`\nFROM (\n" + indent(b.sql) + "\n) AS " + b.in
	sel := "c.*, s.`__known` AS `__known`, e.`__efirst` AS `__efirst`, " + litIn("c.`__ek`", def.Suppressed) + " AS `__supp`, " + litIn("c.`__ek`", def.Reset) + " AS `__reset`"
	joins := "LEFT JOIN (\n    SELECT `entity` AS `__ek`, `value` AS `__val`, toUInt8(1) AS `__known` FROM " + vals + " WHERE " + where + "\n) AS s ON c.`__ek` = s.`__ek` AND c." + fq + " = s.`__val`\n" +
		"LEFT JOIN (\n    SELECT `entity` AS `__ek`, min(`first_seen`) AS `__efirst` FROM " + vals + " WHERE " + where + " GROUP BY `entity`\n) AS e ON c.`__ek` = e.`__ek`"
	if mode == spl.BaselineRare {
		sel += ", v.`__stored` AS `__stored`"
		joins += "\nLEFT JOIN (\n    SELECT `value` AS `__val`, uniqExact(`entity`) AS `__stored` FROM " + vals + " WHERE " + where + " GROUP BY `value`\n) AS v ON c." + fq + " = v.`__val`"
	}
	b.n++
	b.sql = "SELECT " + sel + "\nFROM (\n" + indent(cur) + "\n) AS c\n" + joins
	b.in = ""
	b.begin()
	c := b.column
	label := b.entityLabel(names)
	unknown := c("__efirst") + " = toDateTime64(0, 3, 'UTC')"
	if mode == spl.BaselineNew {
		warm := c("__first") + " < " + c("__efirst") + " + toIntervalSecond(" + secs(set.Warmup) + ")"
		state := "multiIf(" + c("__supp") + ", 'suppressed', " + c("__reset") + " OR " + unknown + " OR " + warm + ", 'warming up', 'ready')"
		unusual := "toUInt8(" + state + " = 'ready' AND " + c("__known") + " = 0 AND " + c("__first") + " >= " + ts(recentStart) + ")"
		reason := "if(" + unusual + ", format('first {} {} for {} since {}', " + lit(field) + ", toString(" + c(field) + "), " + label + ", formatDateTime(" + ts(def.HistoryStart) + ", '%Y-%m-%d %H:%i', 'UTC')), '')"
		return b.pairsOutput(names, field, set.Only, state, unusual, reason, c("__efirst")+" AS `entity_first_seen`", Field{"entity_first_seen", KTime}, "")
	}
	// Rare: the value's entities kept, and the ones new to it here.
	b.commit(b.wrap("*, "+c("__stored")+" + countIf("+c("__known")+" = 0) OVER (PARTITION BY "+c(field)+") AS `__vents`"), b.schema)
	b.begin()
	c = b.column
	warming := def.BuildEnd.Sub(def.HistoryStart) < set.Warmup
	state := "multiIf(" + c("__supp") + ", 'suppressed', " + map[bool]string{true: "1", false: "0"}[warming] + ", 'warming up', 'ready')"
	unusual := fmt.Sprintf("toUInt8(%s = 'ready' AND %s < %d AND %s >= %s)", state, c("__vents"), set.Entities, c("__last"), ts(recentStart))
	reason := "if(" + unusual + ", format('{} {} seen by {} entities, {} among them', " + lit(field) + ", toString(" + c(field) + "), toString(" + c("__vents") + "), " + b.entityLabel(names) + "), '')"
	return b.pairsOutput(names, field, set.Only, state, unusual, reason, c("__vents")+" AS `entities`", Field{"entities", KNumber}, "")
}
