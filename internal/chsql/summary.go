// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Summaries (docs/SUMMARIES.md; docs/decisions/SUMMARIES.md).
//
// A summary keeps the aggregate states of a stats or timechart search
// per bucket of its span in an AggregatingMergeTree table: the same
// states the shards of a cluster send the initiator (shards.go). The
// compiler has two forms for it.
//
//   - Build compiles the summary's own search into the query that fills
//     it: the base search and the streaming commands, then one layer
//     that groups by the span's bucket of _time and the BY fields and
//     returns the -State form of every aggregate function, named __s1,
//     __s2 and on. The same query, over no time range, is what the
//     materialized view runs on every insert; over a range, what a
//     backfill or a roll-up inserts.
//   - Read compiles a search that matches a summary (the planner decides
//     that, plan/summary.go) into a query whose aggregate reads the
//     summary's states for the time it covers and the events' states for
//     the rest, the two unioned, then finishes the states with their
//     -Merge forms as the initiator of a cluster does. The span's
//     buckets nest in the search's own, so regrouping the summary's
//     rows by the search's bucket is exact.

// TimeRange is a half-open range of event times, [From, To). A zero To
// is open: every time from From on.
type TimeRange struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to,omitzero"`
}

// Open says the range has no end.
func (r TimeRange) Open() bool { return r.To.IsZero() }

// Summary compiles a stats or timechart for a summary (Options.Summary).
type Summary struct {
	// Build compiles the query that fills the summary; otherwise the
	// query reads it.
	Build bool
	// Span is the summary's bucket, such as 5m or 1h.
	Span string
	// Ranges are the times the events are read over: what a build fills
	// (none: every time, the materialized view's form), and for a read
	// the times the summary does not cover (none: the summary alone).
	Ranges []TimeRange
	// Parts, when set, are what a build fills in place of Ranges: times
	// whose events may be bounded by when they were indexed, which is how
	// a fill counts each event that arrives late once (the look-back of
	// internal/summary).
	Parts []FillPart
	// Table is the summary table a read takes its rows from, qualified
	// and quoted: the Distributed table over the shards' summaries on a
	// cluster.
	Table string
	// Covered are the times a read takes from the summary.
	Covered []TimeRange
	// States are the summary's state columns by the expression that
	// fills them (the -State call, without its alias), which is how a
	// read finds the column for each of the search's aggregates.
	States map[string]string
	// Columns, when set, are the summary's state columns in their order,
	// which a read takes positionally instead of by expression: the
	// explicit read of `from summary=`, which compiles the summary's own
	// search.
	Columns []string
}

// FillPart is part of what a build fills: the events of Range, and when
// IndexedFrom or IndexedTo is set only those whose _indextime is in
// [IndexedFrom, IndexedTo) (a zero bound is open).
type FillPart struct {
	Range       TimeRange `json:"range"`
	IndexedFrom time.Time `json:"indexed_from,omitzero"`
	IndexedTo   time.Time `json:"indexed_to,omitzero"`
}

// partsCond renders fill parts as one condition on _time and _indextime.
func partsCond(parts []FillPart) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		c := rangesCond("`_time`", []TimeRange{p.Range})
		if !p.IndexedFrom.IsZero() {
			c += " AND `_indextime` >= " + ts(p.IndexedFrom)
		}
		if !p.IndexedTo.IsZero() {
			c += " AND `_indextime` < " + ts(p.IndexedTo)
		}
		out = append(out, c)
	}
	switch len(out) {
	case 0:
		return "0"
	case 1:
		return out[0]
	}
	return "((" + strings.Join(out, ") OR (") + "))"
}

// SummaryState is one aggregate state column of a summary and the
// expression that fills it.
type SummaryState struct {
	Column string `json:"column"`
	Expr   string `json:"expr"`
}

// summaryAlias names the summary table in a read.
const summaryAlias = "`sm`"

// ErrSummaryShape marks a search that cannot be compiled against a
// summary: the planner then compiles it as usual.
var ErrSummaryShape = errors.New("the search does not read the summary")

// SummaryErr is why a compilation against a summary failed, nil when it
// did not (or there was no summary).
func (b *Builder) SummaryErr() error {
	if b.opts.Summary != nil && b.sumErr == nil && !b.sumDone {
		return fmt.Errorf("%w: no stats or timechart reads it", ErrSummaryShape)
	}
	return b.sumErr
}

// SummaryStates are the state columns a Build compilation fills, in order.
func (b *Builder) SummaryStates() []SummaryState { return b.sumStates }

// SummaryKeys are the key columns a Build compilation groups by, _time
// first.
func (b *Builder) SummaryKeys() []string { return b.sumKeyNames }

func (b *Builder) summaryFail(format string, args ...any) {
	if b.sumErr == nil {
		b.sumErr = fmt.Errorf("%w: "+format, append([]any{ErrSummaryShape}, args...)...)
	}
}

// rangesCond renders ranges as a condition on _time: one range a pair
// of comparisons, several their disjunction, none at all "0".
func rangesCond(col string, ranges []TimeRange) string {
	var parts []string
	for _, r := range ranges {
		c := col + " >= " + ts(r.From)
		if !r.Open() {
			c += " AND " + col + " < " + ts(r.To)
		}
		parts = append(parts, c)
	}
	switch len(parts) {
	case 0:
		return "0"
	case 1:
		return parts[0]
	}
	return "((" + strings.Join(parts, ") OR (") + "))"
}

// summaryTimeConds are the base search's conditions on _time when the
// compilation is for a summary: the ranges the events are read over, or
// none for a build over every time.
func (b *Builder) summaryTimeConds() []string {
	s := b.opts.Summary
	if s.Build && len(s.Parts) > 0 {
		return []string{partsCond(s.Parts)}
	}
	if s.Build && len(s.Ranges) == 0 {
		return nil
	}
	return []string{rangesCond("`_time`", s.Ranges)}
}

// summarySpan is the summary's bucket.
func (b *Builder) summarySpan() (span, error) {
	sp, err := parseSpan(b.opts.Summary.Span)
	if err != nil {
		return sp, fmt.Errorf("the summary's span: %w", err)
	}
	if sp.Dur == 0 {
		return sp, fmt.Errorf("the summary's span must be fixed, not %s", b.opts.Summary.Span)
	}
	return sp, nil
}

// summaryAggregate is aggregate for a summary's first grouping layer.
// keys are the layer's `expr AS name` items (the build's begin with the
// span's bucket), keyNames their names, sumKeys the read's keys over the
// summary table's columns, aggs the merge layer's items over the
// pending states. It returns what the caller commits.
func (b *Builder) summaryAggregate(keys, keyNames, sumKeys, aggs []string, where string, rest ...string) string {
	s := b.opts.Summary
	group := ""
	if len(keyNames) > 0 {
		group = "GROUP BY " + strings.Join(keyNames, ", ")
	}
	states := b.states
	b.states = nil
	b.sumDone = true
	if s.Build {
		// The layer the summary keeps, and nothing after it.
		for i, st := range states {
			expr, col := splitAlias(st)
			if col == "" {
				b.summaryFail("state %d has no column", i+1)
			}
			b.sumStates = append(b.sumStates, SummaryState{Column: strings.Trim(col, "`"), Expr: expr})
		}
		for _, k := range keyNames {
			b.sumKeyNames = append(b.sumKeyNames, strings.Trim(k, "`"))
		}
		b.shards = false
		b.inProcess = "the summary's states"
		return b.wrap(strings.Join(append(append([]string{}, keys...), states...), ", "), where, group)
	}
	// The events' states for the times the summary does not cover.
	raw := ""
	if len(s.Ranges) > 0 {
		raw = b.wrap(strings.Join(append(append([]string{}, keys...), states...), ", "), where, group)
		if b.opts.Cluster != "" {
			raw = "SELECT *\nFROM cluster(" + lit(b.opts.Cluster) + ", view(\n" + indent(raw) + "\n))"
		}
	}
	// The summary's states for the times it covers, each mapped to the
	// column the search's layer names it.
	sel := append([]string{}, sumKeys...)
	for i, st := range states {
		expr, col := splitAlias(st)
		var have string
		switch {
		case s.Columns != nil:
			if i < len(s.Columns) {
				have = s.Columns[i]
			}
		default:
			have = s.States[expr]
		}
		if have == "" {
			b.summaryFail("the summary keeps no %s", expr)
			have = "NULL"
		} else {
			// Qualified: the select's own aliases (__s1 for the summary's
			// __s3, say) would shadow a bare column name.
			have = summaryAlias + "." + q(have)
		}
		sel = append(sel, have+" AS "+col)
	}
	from := "SELECT " + strings.Join(sel, ", ") + "\nFROM " + s.Table + " AS " + summaryAlias + "\nWHERE " + rangesCond(summaryAlias+".`_time`", s.Covered)
	if raw != "" {
		from += "\nUNION ALL\n" + raw
	}
	b.n++
	b.begin()
	b.splice = from
	b.gather = true
	merged := make([]string, 0, len(keyNames)+len(aggs))
	merged = append(merged, keyNames...)
	merged = append(merged, aggs...)
	return b.wrap(strings.Join(merged, ", "), append([]string{group}, rest...)...)
}

// summaryLayer is the grouping layer of top, rare and chart (the
// counts and aggregates by their fields): over a summary's states when
// the compilation reads one, sumKeys being the keys over the summary's
// columns, and otherwise aggregate's. A summary keeps a stats or
// timechart only, so a build refuses them.
func (b *Builder) summaryLayer(cmd string, keys, keyNames, sumKeys, aggs []string, where string, rest ...string) (string, error) {
	if b.opts.Summary == nil || b.sumDone {
		return b.aggregate(keys, keyNames, aggs, where, rest...), nil
	}
	if b.opts.Summary.Build {
		return "", fmt.Errorf("a summary keeps a stats or timechart, not %s", cmd)
	}
	return b.summaryAggregate(keys, keyNames, sumKeys, aggs, where, rest...), nil
}

// summaryColumns are the read keys of a layer grouped by names: each the
// summary's column of the same name.
func summaryColumns(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = summaryAlias + "." + n + " AS " + n
	}
	return out
}

// splitAlias takes `expr AS `col“ apart.
func splitAlias(item string) (expr, col string) {
	i := strings.LastIndex(item, " AS ")
	if i < 0 {
		return item, ""
	}
	return item[:i], item[i+4:]
}

// SummaryOrderBy is the ORDER BY of a summary table: its keys, _time
// first.
func SummaryOrderBy(keys []string) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = q(k)
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

// Quote quotes an identifier as the compiler does.
func Quote(name string) string { return q(name) }

// Literal renders a string literal as the compiler does.
func Literal(s string) string { return lit(s) }

// TimeLiteral renders a time as the compiler does.
func TimeLiteral(t time.Time) string { return ts(t) }

// RangesCond renders ranges as a condition on the column col.
func RangesCond(col string, ranges []TimeRange) string { return rangesCond(col, ranges) }

// SpanDuration is a span's length, 0 for a calendar span (months and
// longer), with an error for a span the compiler does not read.
func SpanDuration(s string) (time.Duration, error) {
	sp, err := parseSpan(s)
	return sp.Dur, err
}

// SpanZoned says a span's buckets follow the search's zone (a day or
// longer).
func SpanZoned(s string) bool {
	sp, err := parseSpan(s)
	return err == nil && sp.zoned()
}

// AutoSpan is the span timechart picks for a range without span=.
func AutoSpan(rng time.Duration) string {
	sp := autoSpan(rng)
	return fmt.Sprintf("%d%s", sp.N, map[string]string{"SECOND": "s", "MINUTE": "m", "HOUR": "h", "DAY": "d"}[sp.Unit])
}
