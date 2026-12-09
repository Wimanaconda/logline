// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Summaries (docs/SUMMARIES.md). A summary is a stats or timechart search
// whose aggregate states are kept per bucket of its span in a table of
// their own (chsql/summary.go). The planner reads one in place of the
// events when a search matches it:
//
//   - the search's stats or timechart is the summary's kind (top, rare
//     and chart read a stats summary: they are counts and aggregates by
//     their fields), over the summary's BY fields or some of them
//     (timechart's usenull and nullstr alike), and every aggregate it
//     asks for is one the summary keeps. A BY field of the summary the
//     search leaves out is merged over, which is sound only when every
//     event the search reads has it: the summary left out the events
//     without it, and the search counts them (byFrom);
//   - the search before that command compiles to the very query that
//     fills the summary: its filters, its fields and every search-time
//     field it uses are the summary's (the match is on the compiled SQL,
//     so two spellings of one filter match and a changed field
//     definition does not);
//   - a timechart's span is a whole number of the summary's buckets, and
//     the search's day boundaries fall on the summary's buckets;
//   - the summary covers some whole buckets of the search's range.
//
// The search then reads the summary for the buckets it covers and the
// events for the rest, the two unioned before the states are finished.
// Whether the reader may read the summary at all (its owner's sharing
// and the reader's indexes) is the caller's: Options.Summaries lists the
// ones the reader may use.

// SummaryDef is a summary a search may read.
type SummaryDef struct {
	ID   string
	Name string
	// Query is the summary's search; Span its bucket.
	Query string
	Span  string
	// Table is the table its rows are read from, qualified and quoted.
	Table string
	// Template is its fill query over every time, as compiled when the
	// summary was made (CompileSummary): a search matches it when the
	// same query compiled from the search is this text.
	Template string
	// States are its aggregate state columns.
	States []chsql.SummaryState
	// Covered are the times it holds, whole buckets.
	Covered []chsql.TimeRange
}

// SummaryUse says a plan reads a summary: the times it reads from it and
// the times it reads from the events.
type SummaryUse struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Span     string            `json:"span"`
	Covered  []chsql.TimeRange `json:"covered"`
	Raw      []chsql.TimeRange `json:"raw,omitempty"`
	Explicit bool              `json:"explicit,omitempty"`
	// Merged are the summary's BY fields the search does not group by:
	// its states are merged over them.
	Merged []string `json:"merged,omitempty"`
}

// SummaryShape is what a summary's search compiles to.
type SummaryShape struct {
	Kind string   // stats or timechart
	By   []string // the BY fields
	// Template is the fill query over every time; States and Keys its
	// state and key columns.
	Template string
	States   []chsql.SummaryState
	Keys     []string
	// Indexes are the indexes the search names, which bound what the
	// summary holds and who may read it.
	Indexes []string
	// Viewable says the fill query reads the events table alone, so a
	// materialized view can fill the summary as events arrive; otherwise
	// Why says what it reads besides, and a roll-up fills each closed
	// bucket instead.
	Viewable bool
	Why      string
}

// summaryAggs are the aggregations a summary keeps: those whose states
// merge to the value the events give, across buckets and shards. list
// keeps the first hundred values in the order they come, and mode a
// frequency sketch, so neither merges exactly.
var summaryAggs = map[string]bool{
	"count": true, "c": true, "dc": true, "distinct_count": true, "estdc": true,
	"sum": true, "avg": true, "mean": true, "min": true, "max": true, "sumsq": true,
	"median": true, "stdev": true, "stdevp": true, "var": true, "varp": true, "range": true,
	"earliest": true, "latest": true, "first": true, "last": true, "values": true, "rate": true,
}

func summaryAggOK(fn string) bool {
	if summaryAggs[fn] {
		return true
	}
	return strings.HasPrefix(fn, "perc") || strings.HasPrefix(fn, "p") && len(fn) > 1 && fn[1] >= '0' && fn[1] <= '9' ||
		strings.HasPrefix(fn, "exactperc") || strings.HasPrefix(fn, "upperperc")
}

// ValidSummarySpan checks a summary's span: a fixed length of a minute
// or more that divides a day, so its buckets nest in hours and days.
func ValidSummarySpan(span string) (time.Duration, error) {
	d, err := chsql.SpanDuration(span)
	if err != nil {
		return 0, err
	}
	if d < time.Minute || (24*time.Hour)%d != 0 {
		return 0, fmt.Errorf("a summary's span is a minute or more and divides a day (1m, 5m, 10m, 15m, 30m, 1h, 2h, 1d...), not %s", span)
	}
	return d, nil
}

// summarySearch parses a summary's search and checks its form: search
// terms without a time range, streaming commands, then one stats or
// timechart at the end.
func summarySearch(query string) (*spl.Pipeline, error) {
	return summarySearchOf(query, spl.Parse)
}

// summarySearchOf is summarySearch with the parser to use: spl.Parse
// for a search as written, spl.ParseExpanded for a summary's kept text
// (Summary.ExpandedQuery), which today's macros must not change.
func summarySearchOf(query string, parse func(string) (*spl.Pipeline, error)) (*spl.Pipeline, error) {
	p, err := parse(query)
	if err != nil {
		return nil, err
	}
	first, ok := p.Commands[0].(*spl.SearchCmd)
	if !ok {
		return nil, fmt.Errorf("a summary's search starts with search terms, not the %s command", p.Commands[0].Name())
	}
	if first.Earliest != "" || first.Latest != "" {
		return nil, errors.New("a summary takes its time range from each search that reads it; remove earliest= and latest=")
	}
	if len(p.Commands) < 2 {
		return nil, errors.New("a summary's search ends with stats or timechart")
	}
	var aggs []spl.Agg
	switch c := p.Commands[len(p.Commands)-1].(type) {
	case *spl.StatsCmd:
		aggs = c.Aggs
	case *spl.TimechartCmd:
		aggs = c.Aggs
	default:
		return nil, fmt.Errorf("a summary's search ends with stats or timechart, not %s", c.Name())
	}
	for _, c := range p.Commands[1 : len(p.Commands)-1] {
		switch c.(type) {
		case *spl.StatsCmd, *spl.TimechartCmd, *spl.ChartCmd, *spl.TopCmd, *spl.SortCmd, *spl.HeadCmd, *spl.DedupCmd,
			*spl.EventstatsCmd, *spl.StreamstatsCmd, *spl.TransactionCmd, *spl.JoinCmd, *spl.AppendCmd:
			return nil, fmt.Errorf("a summary's search has one stats or timechart, at the end, after commands that work event by event; %s does not", c.Name())
		}
	}
	for _, a := range aggs {
		if !summaryAggOK(a.Func) {
			return nil, fmt.Errorf("a summary cannot keep %s: its values do not merge exactly across buckets (list and mode)", a.Func)
		}
	}
	return p, nil
}

// SummaryIndexes are the indexes a search names at its top level:
// index=<name> terms ANDed with the rest, or an OR of them. A summary's
// search must name its indexes, so what it holds, and who may read it,
// does not depend on who made it.
func SummaryIndexes(first *spl.SearchCmd) []string {
	var out []string
	add := func(e spl.SearchExpr) bool {
		switch x := e.(type) {
		case *spl.CmpExpr:
			if strings.EqualFold(x.Field, "index") && x.Op == "=" && x.Value != "" && !strings.ContainsAny(x.Value, "*?") {
				out = append(out, x.Value)
				return true
			}
		case *spl.InExpr:
			if strings.EqualFold(x.Field, "index") && len(x.Values) > 0 {
				for _, v := range x.Values {
					if strings.ContainsAny(v, "*?") {
						return false
					}
				}
				out = append(out, x.Values...)
				return true
			}
		case *spl.OrExpr:
			var names []string
			for _, t := range x.Terms {
				c, ok := t.(*spl.CmpExpr)
				if !ok || !strings.EqualFold(c.Field, "index") || c.Op != "=" || c.Value == "" || strings.ContainsAny(c.Value, "*?") {
					return false
				}
				names = append(names, c.Value)
			}
			out = append(out, names...)
			return true
		}
		return false
	}
	if first == nil || first.Expr == nil {
		return nil
	}
	if and, ok := first.Expr.(*spl.AndExpr); ok {
		var sets [][]string
		for _, t := range and.Terms {
			out = nil
			if add(t) {
				sets = append(sets, out)
			}
		}
		// Several index terms ANDed: an event is in all of them, which is
		// at most the first's.
		out = nil
		if len(sets) > 0 {
			out = sets[0]
		}
	} else {
		add(first.Expr)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// summaryOptions are the planning options a summary's fill query is
// compiled under: the caller's search-time fields and lookups, every
// index (the search names its own), one host (a cluster runs the query
// on each shard), no enrichment.
func (opts Options) summaryOptions(span string, ranges []chsql.TimeRange, parts []chsql.FillPart) Options {
	o := opts
	o.Indexes = chsql.EveryIndex
	o.Cluster = ""
	o.Intel = nil
	o.Summaries = nil
	o.summary = &chsql.Summary{Build: true, Span: span, Ranges: ranges, Parts: parts}
	return o
}

// compileFill compiles p, a summary's search or one shaped like it, into
// the summary's fill query over ranges.
func (opts Options) compileFill(p *spl.Pipeline, span string, ranges []chsql.TimeRange) (string, *chsql.Builder, error) {
	return opts.compileFillParts(p, span, ranges, nil)
}

// compileFillParts is compileFill over parts, when there are any, in
// place of ranges.
func (opts Options) compileFillParts(p *spl.Pipeline, span string, ranges []chsql.TimeRange, parts []chsql.FillPart) (string, *chsql.Builder, error) {
	o := opts.summaryOptions(span, ranges, parts)
	if _, _, err := o.timeRange(); err != nil {
		return "", nil, err
	}
	first := p.Commands[0].(*spl.SearchCmd)
	// The range is the fill's own (Summary.Ranges); the builder's is a
	// placeholder nothing in a fill reads.
	b := chsql.New(chsql.Options{Database: o.Database, Table: o.Table, Now: o.Now, Earliest: time.Unix(0, 0), Latest: time.Unix(1, 0),
		Indexes: o.Indexes, Lookup: o.chsqlLookup(), Paths: o.Paths, GeoIP: o.GeoIP, Summary: o.summary})
	base, after, err := searchTime(b, p, first, o.SearchTime, func(name string) bool { _, err := o.resolve(name); return err == nil })
	if err != nil {
		return "", nil, fmt.Errorf("search-time fields: %w", err)
	}
	if err := b.Base(base); err != nil {
		return "", nil, err
	}
	for _, cmd := range append(append([]spl.Command(nil), after...), p.Commands[1:]...) {
		if err := b.Push(cmd); err != nil {
			if errors.Is(err, chsql.ErrNotPushable) {
				return "", nil, fmt.Errorf("a summary needs a search ClickHouse runs whole: %s runs in the engine", cmd.Name())
			}
			return "", nil, err
		}
	}
	sql := b.FinishWith(0, 0)
	if err := b.SummaryErr(); err != nil {
		return "", nil, err
	}
	return sql, b, nil
}

// CompileSummary checks a summary's search at its span and compiles its
// fill query over every time.
func CompileSummary(query, span string, opts Options) (*SummaryShape, error) {
	return compileSummary(query, span, opts, spl.Parse)
}

// CompileSummaryExpanded is CompileSummary of a search whose macros were
// expanded already (spl.Expand), read as it is.
func CompileSummaryExpanded(expanded, span string, opts Options) (*SummaryShape, error) {
	return compileSummary(expanded, span, opts, spl.ParseExpanded)
}

func compileSummary(query, span string, opts Options, parse func(string) (*spl.Pipeline, error)) (*SummaryShape, error) {
	if _, err := ValidSummarySpan(span); err != nil {
		return nil, err
	}
	p, err := summarySearchOf(query, parse)
	if err != nil {
		return nil, err
	}
	p, err = opts.resolveSubsearches(p)
	if err != nil {
		return nil, err
	}
	first := p.Commands[0].(*spl.SearchCmd)
	sh := &SummaryShape{Indexes: SummaryIndexes(first)}
	if len(sh.Indexes) == 0 {
		return nil, errors.New("name the indexes the summary reads in its search terms, such as index=web or (index=web OR index=proxy); a summary holds those indexes and only readers of all of them use it")
	}
	switch c := p.Commands[len(p.Commands)-1].(type) {
	case *spl.StatsCmd:
		sh.Kind, sh.By = "stats", c.By
	case *spl.TimechartCmd:
		sh.Kind = "timechart"
		if c.By != "" {
			sh.By = []string{c.By}
		}
	}
	sql, b, err := opts.compileFill(p, span, nil)
	if err != nil {
		return nil, err
	}
	sh.Template, sh.States, sh.Keys = sql, b.SummaryStates(), b.SummaryKeys()
	// A materialized view sees the inserted rows alone: a fill that joins
	// a lookup, reads a dictionary or needs the search-time fields cannot
	// run there.
	switch {
	case strings.Contains(sql, "JOIN"):
		sh.Why = "it joins a lookup"
	case strings.Contains(sql, "dictGet"):
		sh.Why = "it reads a dictionary"
	default:
		plain, _, perr := Options{Database: opts.Database, Table: opts.Table, Now: opts.Now}.compileFill(p, span, nil)
		if perr != nil || plain != sql {
			sh.Why = "it uses search-time fields"
		} else {
			sh.Viewable = true
		}
	}
	return sh, nil
}

// SummaryFill is a summary's fill query over ranges; none is every time,
// the materialized view's form. opts are the planning options the
// summary was made under.
func SummaryFill(query, span string, ranges []chsql.TimeRange, opts Options) (string, error) {
	return SummaryFillParts(query, span, ranges, nil, opts)
}

// SummaryFillParts is SummaryFill over parts, times whose events may be
// bounded by when they were indexed, when there are any.
func SummaryFillParts(query, span string, ranges []chsql.TimeRange, parts []chsql.FillPart, opts Options) (string, error) {
	return summaryFillParts(query, span, ranges, parts, opts, spl.Parse)
}

// SummaryFillExpanded is SummaryFillParts of a search whose macros were
// expanded already (spl.Expand), read as it is: what a summary is filled
// from, so a macro changed after it was made does not change what it
// reads.
func SummaryFillExpanded(expanded, span string, ranges []chsql.TimeRange, parts []chsql.FillPart, opts Options) (string, error) {
	return summaryFillParts(expanded, span, ranges, parts, opts, spl.ParseExpanded)
}

// SummaryIndexesOf are the indexes a summary's expanded search names
// (SummaryIndexes), read as it is.
func SummaryIndexesOf(expanded string) ([]string, error) {
	p, err := summarySearchOf(expanded, spl.ParseExpanded)
	if err != nil {
		return nil, err
	}
	return SummaryIndexes(p.Commands[0].(*spl.SearchCmd)), nil
}

func summaryFillParts(query, span string, ranges []chsql.TimeRange, parts []chsql.FillPart, opts Options, parse func(string) (*spl.Pipeline, error)) (string, error) {
	p, err := summarySearchOf(query, parse)
	if err != nil {
		return "", err
	}
	if p, err = opts.resolveSubsearches(p); err != nil {
		return "", err
	}
	sql, _, err := opts.compileFillParts(p, span, ranges, parts)
	return sql, err
}

// MatchesSummary says whether a search has a summary's shape: the
// planner would read it for any range the summary covers. It is what
// the Summaries page lists a summary's users by.
func MatchesSummary(query string, def SummaryDef, opts Options) bool {
	p, err := spl.Parse(query)
	if err != nil {
		return false
	}
	if p, err = opts.resolveSubsearches(p); err != nil {
		return false
	}
	if err := opts.fillTimes(); err != nil {
		return false
	}
	i, prefix := summaryPrefix(p)
	if i < 0 {
		return false
	}
	e, l, err := opts.searchRange(p.Commands[0].(*spl.SearchCmd))
	if err != nil {
		return false
	}
	_, _, ok := opts.matchSummary(p.Commands[i], prefix, def, e, l)
	return ok
}

// fillTimes sets the clock and the default range as timeRange does.
func (opts *Options) fillTimes() error {
	_, _, err := opts.timeRange()
	return err
}

// summaryPrefix finds the first stats, timechart, top, rare or chart of
// a search that starts with search terms, and the search before it
// without its time range; -1 when there is none.
func summaryPrefix(p *spl.Pipeline) (int, []spl.Command) {
	first, ok := p.Commands[0].(*spl.SearchCmd)
	if !ok {
		return -1, nil
	}
	for i, c := range p.Commands {
		switch c.(type) {
		case *spl.StatsCmd, *spl.TimechartCmd, *spl.TopCmd, *spl.ChartCmd:
			base := *first
			base.Earliest, base.Latest = "", ""
			prefix := append([]spl.Command{&base}, p.Commands[1:i]...)
			return i, prefix
		}
	}
	return -1, nil
}

// searchRange is the range a search reads: its own earliest= and
// latest= over the defaults.
func (opts Options) searchRange(first *spl.SearchCmd) (time.Time, time.Time, error) {
	e, l, err := opts.timeRange()
	if err != nil {
		return e, l, err
	}
	if first.Earliest != "" {
		if e, err = spl.ParseTimeIn(first.Earliest, opts.Now, opts.TimeZone); err != nil {
			return e, l, err
		}
	}
	if first.Latest != "" {
		if l, err = spl.ParseTimeIn(first.Latest, opts.Now, opts.TimeZone); err != nil {
			return e, l, err
		}
	}
	return e, l, nil
}

// matchSummary checks the search's aggregating command (tc, after
// prefix) against def over [e, l). It returns the summary's span length
// and the summary's BY fields the search merges over.
func (opts Options) matchSummary(tc spl.Command, prefix []spl.Command, def SummaryDef, e, l time.Time) (time.Duration, []string, bool) {
	sdur, err := ValidSummarySpan(def.Span)
	if err != nil {
		return 0, nil, false
	}
	dp, err := spl.Parse(def.Query)
	if err != nil {
		return 0, nil, false
	}
	dtc := dp.Commands[len(dp.Commands)-1]
	var merged []string
	ok := false
	switch u := tc.(type) {
	case *spl.StatsCmd:
		if d, is := dtc.(*spl.StatsCmd); is {
			merged, ok = opts.byFrom(u.By, d.By, prefix)
		}
	case *spl.TopCmd:
		// top and rare count by their BY fields and their fields, leaving
		// out the events without one of them, as stats does.
		if d, is := dtc.(*spl.StatsCmd); is {
			merged, ok = opts.byFrom(append(append([]string{}, u.By...), u.Fields...), d.By, prefix)
		}
	case *spl.ChartCmd:
		// chart aggregates by its row field and its column field; with
		// usenull it counts the events without the column field under
		// nullstr, which a stats summary left out, so they must have it.
		d, is := dtc.(*spl.StatsCmd)
		if !is || u.Span != "" || u.Bins > 0 || (u.By != "" && u.UseNull && !opts.present(u.By, prefix)) {
			break
		}
		var by []string
		for _, f := range []string{u.Over, u.By} {
			if f != "" {
				by = append(by, f)
			}
		}
		merged, ok = opts.byFrom(by, d.By, prefix)
	case *spl.TimechartCmd:
		d, is := dtc.(*spl.TimechartCmd)
		switch {
		case !is:
		case u.By == d.By:
			ok = u.UseNull == d.UseNull && (!u.UseNull || u.NullStr == d.NullStr)
		case u.By == "":
			// Without a split, from a summary split by a field: its series
			// merged. With usenull the summary counted the events without
			// the field under nullstr; without it they must have it.
			ok, merged = d.UseNull || opts.present(d.By, prefix), []string{d.By}
		}
		if !ok {
			break
		}
		span := u.Span
		if span == "" || strings.EqualFold(span, "auto") {
			span = chsql.AutoSpan(l.Sub(e))
		}
		ok = opts.nests(span, sdur, e, l)
	}
	if !ok {
		return 0, nil, false
	}
	// The search up to its aggregating command, then the summary's own:
	// the fill query this compiles to is the summary's when the two read
	// the same events the same way.
	cand := &spl.Pipeline{Commands: append(append([]spl.Command(nil), prefix...), dtc)}
	sql, _, err := opts.compileFill(cand, def.Span, nil)
	if err != nil || sql != def.Template {
		return 0, nil, false
	}
	return sdur, merged, true
}

// byFrom checks a search's BY fields against a summary's: each is one of
// the summary's, and each of the summary's the search leaves out, which
// the search merges over and returns, is one every event the search
// reads has (present). Every state a summary keeps merges exactly, over
// buckets as over a field (D351-3); what decides is the events without
// the field, which the summary left out and the search counts.
func (opts Options) byFrom(search, summary []string, prefix []spl.Command) ([]string, bool) {
	for _, f := range search {
		if !slices.Contains(summary, f) {
			return nil, false
		}
	}
	var merged []string
	for _, f := range summary {
		if slices.Contains(search, f) {
			continue
		}
		if !opts.present(f, prefix) {
			return nil, false
		}
		merged = append(merged, f)
	}
	return merged, true
}

// eventColumns are the fields every event has: the events table's own
// columns, which are never null.
var eventColumns = map[string]bool{"host": true, "source": true, "sourcetype": true, "index": true}

// present says every event at the end of prefix has the field: a search
// term of the prefix keeps only the events that have it, or it is one of
// the events' own columns, and nothing after that may change it. It
// answers no where it cannot tell.
func (opts Options) present(field string, prefix []spl.Command) bool {
	for i := len(prefix) - 1; i >= 0; i-- {
		switch c := prefix[i].(type) {
		case *spl.SearchCmd:
			if c.Expr != nil && requiresField(c.Expr, field) {
				return true
			}
			if i == 0 && eventColumns[field] {
				// A search-time field of that name would replace the
				// column.
				for _, d := range opts.SearchTime {
					if slices.Contains(d.Fields, field) {
						return false
					}
				}
				return true
			}
		case *spl.WhereCmd:
			// Keeps some events and changes no field.
		case *spl.EvalCmd:
			for _, a := range c.Assigns {
				if a.Field == field {
					return false
				}
			}
		default:
			// It may set, rename or remove the field.
			return false
		}
	}
	return false
}

// requiresField says a search expression matches only events that have
// the field. An event without the field matches no comparison on it
// (chsql's present, D386-1): field=value, field!=value, field="",
// field=*, field<value and an IN list all need it, with the presence
// stats BY uses (the field is not null), so the summary's rows hold
// exactly the events the search reads. NOT of a comparison matches the
// events without the field and proves nothing.
func requiresField(e spl.SearchExpr, field string) bool {
	switch x := e.(type) {
	case *spl.AndExpr:
		for _, t := range x.Terms {
			if requiresField(t, field) {
				return true
			}
		}
	case *spl.OrExpr:
		for _, t := range x.Terms {
			if !requiresField(t, field) {
				return false
			}
		}
		return len(x.Terms) > 0
	case *spl.CmpExpr:
		return x.Field == field
	case *spl.InExpr:
		return x.Field == field && len(x.Values) > 0
	}
	return false
}

// nests says the summary's buckets of length s nest in the search's
// buckets of span: the span is a whole number of them, and where the
// span's buckets follow the search's zone, the zone's offset is too.
func (opts Options) nests(span string, s time.Duration, e, l time.Time) bool {
	u, err := chsql.SpanDuration(span)
	if err != nil {
		return false
	}
	if u != 0 && u%s != 0 {
		return false
	}
	if u == 0 || chsql.SpanZoned(span) {
		loc := opts.TimeZone
		if loc == nil {
			loc = time.UTC
		}
		for _, t := range []time.Time{e, l} {
			_, off := t.In(loc).Zone()
			if time.Duration(off)*time.Second%s != 0 {
				return false
			}
		}
	}
	return true
}

// SplitCovered splits [e, l) into the whole buckets of length s the
// summary covers and the rest.
func SplitCovered(covered []chsql.TimeRange, e, l time.Time, s time.Duration) (in, out []chsql.TimeRange) {
	for _, r := range covered {
		from, to := r.From, r.To
		if from.Before(e) {
			from = e
		}
		if r.Open() || to.After(l) {
			to = l
		}
		from = ceilTime(from, s)
		to = to.Truncate(s)
		if to.After(from) {
			in = append(in, chsql.TimeRange{From: from.UTC(), To: to.UTC()})
		}
	}
	in = MergeRanges(in)
	cur := e
	for _, r := range in {
		if r.From.After(cur) {
			out = append(out, chsql.TimeRange{From: cur.UTC(), To: r.From})
		}
		cur = r.To
	}
	if l.After(cur) {
		out = append(out, chsql.TimeRange{From: cur.UTC(), To: l.UTC()})
	}
	return in, out
}

func ceilTime(t time.Time, d time.Duration) time.Time {
	f := t.Truncate(d)
	if f.Equal(t) {
		return t
	}
	return f.Add(d)
}

// MergeRanges sorts ranges and joins the ones that touch or overlap.
func MergeRanges(rs []chsql.TimeRange) []chsql.TimeRange {
	if len(rs) == 0 {
		return nil
	}
	rs = slices.Clone(rs)
	sort.Slice(rs, func(i, j int) bool { return rs[i].From.Before(rs[j].From) })
	out := []chsql.TimeRange{rs[0]}
	for _, r := range rs[1:] {
		last := &out[len(out)-1]
		if last.Open() {
			continue
		}
		if !r.From.After(last.To) {
			if r.Open() || r.To.After(last.To) {
				last.To = r.To
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func rangesLength(rs []chsql.TimeRange) time.Duration {
	var d time.Duration
	for _, r := range rs {
		d += r.To.Sub(r.From)
	}
	return d
}

// trySummaries plans p against the summary that covers most of its
// range, nil when none matches.
func (opts Options) trySummaries(p *spl.Pipeline, outputLookup string, output *spl.OutputlookupCmd) *Plan {
	i, prefix := summaryPrefix(p)
	if i < 0 {
		return nil
	}
	e, l, err := opts.searchRange(p.Commands[0].(*spl.SearchCmd))
	if err != nil || !l.After(e) {
		return nil
	}
	type cand struct {
		def     SummaryDef
		s       time.Duration
		in, out []chsql.TimeRange
		merged  []string
	}
	var cands []cand
	for _, def := range opts.Summaries {
		s, merged, ok := opts.matchSummary(p.Commands[i], prefix, def, e, l)
		if !ok {
			continue
		}
		in, out := SplitCovered(def.Covered, e, l, s)
		if len(in) == 0 {
			continue
		}
		cands = append(cands, cand{def: def, s: s, in: in, out: out, merged: merged})
	}
	// The one that covers most of the range, then the coarser, then the
	// one with the fewest fields to merge over (the fewest rows); the next
	// when one does not keep a state the search needs.
	sort.SliceStable(cands, func(a, b int) bool {
		x, y := cands[a], cands[b]
		if lx, ly := rangesLength(x.in), rangesLength(y.in); lx != ly {
			return lx > ly
		}
		if x.s != y.s {
			return x.s > y.s
		}
		return len(x.merged) < len(y.merged)
	})
	for _, c := range cands {
		o := opts
		o.Summaries = nil
		o.summary = &chsql.Summary{Span: c.def.Span, Table: c.def.Table, Covered: c.in, Ranges: c.out, States: stateMap(c.def.States)}
		pl, err := o.buildBody(p, outputLookup, output)
		if err != nil {
			continue
		}
		pl.Summary = &SummaryUse{ID: c.def.ID, Name: c.def.Name, Span: c.def.Span, Covered: c.in, Raw: c.out, Merged: c.merged}
		return pl
	}
	return nil // the search as it is, from the events
}

func stateMap(states []chsql.SummaryState) map[string]string {
	m := make(map[string]string, len(states))
	for _, s := range states {
		m[s.Expr] = s.Column
	}
	return m
}

// buildFrom plans `| from summary=<name> [span=<span>] | ...`: the
// summary's own search over the search's range, read from the summary
// table alone, then the rest of the pipeline.
func (opts Options) buildFrom(fc *spl.FromCmd, p *spl.Pipeline, outputLookup string, output *spl.OutputlookupCmd) (*Plan, error) {
	var def *SummaryDef
	for i := range opts.Summaries {
		if opts.Summaries[i].Name == fc.Summary {
			def = &opts.Summaries[i]
			break
		}
	}
	if def == nil {
		return nil, fmt.Errorf("from: there is no summary named %s that you can read", fc.Summary)
	}
	dp, err := spl.Parse(def.Query)
	if err != nil {
		return nil, fmt.Errorf("from: summary %s: %w", def.Name, err)
	}
	e, l, err := opts.timeRange()
	if err != nil {
		return nil, err
	}
	last := len(dp.Commands) - 1
	tc, isChart := dp.Commands[last].(*spl.TimechartCmd)
	switch {
	case fc.Span != "" && !isChart:
		return nil, fmt.Errorf("from: span= rolls up a timechart summary's buckets; %s is a stats summary", def.Name)
	case isChart:
		c := *tc
		c.Span = def.Span
		if fc.Span != "" {
			s, err := ValidSummarySpan(def.Span)
			if err != nil {
				return nil, err
			}
			if !opts.nests(fc.Span, s, e, l) {
				return nil, fmt.Errorf("from: span=%s is not a whole number of the summary's %s buckets", fc.Span, def.Span)
			}
			c.Span = fc.Span
		}
		dp.Commands[last] = &c
	}
	cols := make([]string, len(def.States))
	for i, s := range def.States {
		cols[i] = s.Column
	}
	all := &spl.Pipeline{Commands: append(dp.Commands, p.Commands[1:]...)}
	o := opts
	o.Summaries = nil
	covered := []chsql.TimeRange{{From: e.UTC(), To: l.UTC()}}
	o.summary = &chsql.Summary{Span: def.Span, Table: def.Table, Covered: covered, Columns: cols}
	pl, err := o.buildBody(all, outputLookup, output)
	if err != nil {
		if errors.Is(err, chsql.ErrSummaryShape) {
			return nil, fmt.Errorf("from: summary %s: %w", def.Name, err)
		}
		return nil, err
	}
	pl.Summary = &SummaryUse{ID: def.ID, Name: def.Name, Span: def.Span, Covered: covered, Explicit: true}
	return pl, nil
}

// describeSummary renders a plan's use of a summary for Describe.
func describeSummary(u *SummaryUse) string {
	rng := func(rs []chsql.TimeRange) string {
		var parts []string
		for _, r := range rs {
			parts = append(parts, r.From.UTC().Format(time.RFC3339)+" to "+r.To.UTC().Format(time.RFC3339))
		}
		if len(parts) == 0 {
			return "none"
		}
		return strings.Join(parts, ", ")
	}
	s := "-- summary: " + u.Name + " (span " + u.Span
	if u.Explicit {
		s += ", read with from"
	}
	s += ")\n--   from the summary: " + rng(u.Covered) + "\n"
	if !u.Explicit {
		s += "--   from the events: " + rng(u.Raw) + "\n"
	}
	if len(u.Merged) > 0 {
		s += "--   merged over: " + strings.Join(u.Merged, ", ") + "\n"
	}
	return s
}
