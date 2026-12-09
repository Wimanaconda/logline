// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package exec runs the residual of a pipeline in-process on rows that came
// back from ClickHouse. It is deliberately small: the planner pushes
// everything it can into SQL, so only commands that cannot be expressed
// there, or that follow such a command, land here.
package exec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Row is one result row. Values are string, float64, int64, bool, time.Time,
// []any, map[string]any or nil.
type Row map[string]any

// Table is an ordered result set.
type Table struct {
	Columns []string
	Rows    []Row
	// Events says the rows are raw events, as a subsearch's may be; the
	// datasets of union and multisearch keep them newest first.
	Events bool
}

// Step is one residual operation.
type Step interface {
	Describe() string
	Apply(*Table) (*Table, error)
}

// FromCommand converts a parsed command into a residual step, or explains
// why it cannot run in-process yet. env is the search's clock, zone and
// range, which expressions and timechart read.
func FromCommand(cmd spl.Command, env *Env) (Step, error) {
	switch c := cmd.(type) {
	case *spl.SearchCmd:
		if c.Earliest != "" || c.Latest != "" {
			return nil, fmt.Errorf("earliest= and latest= are only allowed in the first search")
		}
		return &Search{Expr: c.Expr}, nil
	case *spl.ReturnCmd:
		return &Return{Count: c.Count, Items: c.Items}, nil
	case *spl.FormatCmd:
		return FormatStep{MvSep: c.MvSep, MaxResults: c.MaxResults, Seps: c.Seps, EmptyStr: c.EmptyStr}, nil
	case *spl.InputlookupCmd:
		if c.Append {
			return nil, fmt.Errorf("inputlookup append=true needs the planner to read its table")
		}
		return nil, fmt.Errorf("inputlookup is only allowed as the first command, or with append=true")
	case *spl.OutputlookupCmd:
		return nil, fmt.Errorf("outputlookup is only allowed as the last command")
	case *spl.LookupCmd, *spl.JoinCmd, *spl.AppendCmd, *spl.AppendcolsCmd, *spl.UnionCmd:
		return nil, fmt.Errorf("the %s command needs the planner to resolve its table", cmd.Name())
	case *spl.MultisearchCmd:
		return nil, fmt.Errorf("multisearch is only allowed as the first command")
	case *spl.IplocationCmd:
		return nil, fmt.Errorf("iplocation reads the GeoIP database in ClickHouse, so it must come before the commands that run in the engine")
	case *spl.IocCmd:
		return nil, fmt.Errorf("ioc reads the threat intelligence indicators in ClickHouse, so it must come before the commands that run in the engine")
	case *spl.BaselineCmd:
		return nil, fmt.Errorf("baseline compares in ClickHouse, so it must come before the commands that run in the engine")
	case *spl.TransactionCmd:
		return &Transaction{Cmd: c, Env: env}, nil
	case *spl.SelfjoinCmd:
		return &SelfJoin{Overwrite: c.Overwrite, Max: c.Max, KeepSingle: c.KeepSingle, Fields: c.Fields}, nil
	case *spl.AppendpipeCmd:
		var steps []Step
		for _, sc := range c.Pipeline.Commands {
			s, err := FromCommand(sc, env)
			if err != nil {
				return nil, fmt.Errorf("appendpipe: %w", err)
			}
			steps = append(steps, s)
		}
		return &AppendPipe{Steps: steps}, nil
	case *spl.WhereCmd:
		return &Where{Expr: c.Expr, Env: env}, nil
	case *spl.EvalCmd:
		return &Eval{Assigns: c.Assigns, Env: env}, nil
	case *spl.FieldsCmd:
		return &Fields{Remove: c.Remove, Names: c.Fields}, nil
	case *spl.TableCmd:
		return &Fields{Names: c.Fields, Strict: true}, nil
	case *spl.RenameCmd:
		return &Rename{Pairs: c.Pairs}, nil
	case *spl.HeadCmd:
		return &Head{N: c.N, Expr: c.Expr, KeepLast: c.KeepLast, Null: c.Null, Env: env}, nil
	case *spl.SortCmd:
		limit := c.Limit
		if limit < 0 {
			limit = 10000
		}
		return &Sort{Keys: c.Keys, Limit: limit}, nil
	case *spl.DedupCmd:
		return &Dedup{Count: c.Count, Fields: c.Fields, SortBy: c.SortBy, KeepEvents: c.KeepEvents, KeepEmpty: c.KeepEmpty, Consecutive: c.Consecutive}, nil
	case *spl.BinCmd:
		return &Bin{Field: c.Field, Span: c.Span, As: c.As, Env: env}, nil
	case *spl.RexCmd:
		return &Rex{Field: c.Field, Regex: c.Regex, MaxMatch: c.MaxMatch, Sed: c.Sed}, nil
	case *spl.StatsCmd:
		return &Stats{Aggs: c.Aggs, By: c.By, Env: env}, nil
	case *spl.EventstatsCmd:
		return &Eventstats{Aggs: c.Aggs, By: c.By, Env: env}, nil
	case *spl.StreamstatsCmd:
		return &Streamstats{Aggs: c.Aggs, By: c.By, Current: c.Current, Window: c.Window, Global: c.Global,
			ResetOnChange: c.ResetOnChange, ResetBefore: c.ResetBefore, ResetAfter: c.ResetAfter, TimeWindow: c.TimeWindow, AllNum: c.AllNum, Env: env}, nil
	case *spl.TopCmd:
		return &Top{Rare: c.Rare, Limit: c.Limit, Fields: c.Fields, By: c.By, ShowCount: c.ShowCount, ShowPerc: c.ShowPerc,
			CountField: c.CountField, PercentField: c.PercentField, UseOther: c.UseOther, OtherStr: c.OtherStr}, nil
	case *spl.TimechartCmd:
		return &Timechart{Cmd: c, Env: env}, nil
	case *spl.ChartCmd:
		return &Chart{Cmd: c, Env: env}, nil
	case *spl.FillnullCmd:
		return &FillNull{Value: c.Value, Fields: c.Fields}, nil
	case *spl.MvexpandCmd:
		return &MvExpand{Field: c.Field, Limit: c.Limit}, nil
	case *spl.SpathCmd:
		return &Spath{Input: c.Input, Output: c.OutputField(), Path: c.Path, Steps: c.Steps}, nil
	}
	if step, ok, err := fromEveryday(cmd, env); ok {
		return step, err
	}
	return nil, fmt.Errorf("%s cannot run in-process yet", cmd.Name())
}

// Run applies steps in order.
func Run(t *Table, steps []Step) (*Table, error) { return RunTimed(t, steps, nil) }

// Timing is told, after each step of RunTimed, how long it took and how
// many rows it left.
type Timing func(step Step, rows int, elapsed time.Duration)

// RunTimed is Run with each step's time and row count reported to
// timing, when there is one.
func RunTimed(t *Table, steps []Step, timing Timing) (*Table, error) {
	var err error
	for _, s := range steps {
		start := time.Now()
		if t, err = s.Apply(t); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Describe(), err)
		}
		if timing != nil {
			timing(s, len(t.Rows), time.Since(start))
		}
	}
	return t, nil
}

// ---- pivot ------------------------------------------------------------------

// Pivot turns `timechart ... by field` and `chart ... over x by y` long
// rows into Splunk's wide form: one row per RowField value, in the order
// the rows came, and one column per series. With a Limit it keeps the
// series whose first value sums highest over the whole range (lowest with
// Bottom), ties by name, and with UseOther adds the rest up, bucket by
// bucket, into one series named OtherStr, which comes last. Splunk filters
// timechart series the same way, after aggregation, so OTHER is a sum
// whatever the aggregation. A cell no row filled is null, as an aggregate
// of no events is, except for the values Zero names, which read 0: a
// timechart's count and dc.
type Pivot struct {
	RowField    string
	SeriesField string
	Values      []string
	Start, End  time.Time
	Step        time.Duration
	// FillN and FillUnit are the span (5 and MINUTE, 1 and DAY) and Loc
	// the search's zone: a span of a day or longer fills by the zone's
	// days, a shorter one by Step from the epoch.
	FillN    int
	FillUnit string
	Loc      *time.Location
	Limit    int
	Bottom   bool
	UseOther bool
	OtherStr string
	Zero     []string
	// Where, when set, picks the series in place of Limit.
	Where *SeriesWhere
	// MaxBuckets bounds a fill (Start to End): the buckets times the
	// series; 0 is spl.DefaultMaxBuckets.
	MaxBuckets int
}

// SeriesWhere is chart's where clause: Agg (count, sum, avg, min or max)
// summarizes a series' cells of the first value, and the series is kept
// when the summary is among the Top or Bottom N (NotIn: is not), or
// compares to Value by Op. The series dropped are not folded into OTHER.
type SeriesWhere struct {
	Agg    string
	Top    int
	Bottom int
	NotIn  bool
	Op     string
	Value  float64
}

func (w *SeriesWhere) String() string {
	switch {
	case w.Top > 0 && w.NotIn:
		return fmt.Sprintf("%s notin top%d", w.Agg, w.Top)
	case w.Top > 0:
		return fmt.Sprintf("%s in top%d", w.Agg, w.Top)
	case w.Bottom > 0 && w.NotIn:
		return fmt.Sprintf("%s notin bottom%d", w.Agg, w.Bottom)
	case w.Bottom > 0:
		return fmt.Sprintf("%s in bottom%d", w.Agg, w.Bottom)
	}
	return fmt.Sprintf("%s %s %s", w.Agg, w.Op, strconv.FormatFloat(w.Value, 'f', -1, 64))
}

// summary is Agg over a series' cells.
func (w *SeriesWhere) summary(cells []float64) float64 {
	switch w.Agg {
	case "count":
		return float64(len(cells))
	case "sum", "avg":
		sum := 0.0
		for _, c := range cells {
			sum += c
		}
		if w.Agg == "avg" && len(cells) > 0 {
			return sum / float64(len(cells))
		}
		return sum
	case "min", "max":
		if len(cells) == 0 {
			return 0
		}
		m := cells[0]
		for _, c := range cells[1:] {
			if (w.Agg == "min" && c < m) || (w.Agg == "max" && c > m) {
				m = c
			}
		}
		return m
	}
	return 0
}

func (w *SeriesWhere) compare(v float64) bool {
	switch w.Op {
	case ">":
		return v > w.Value
	case ">=":
		return v >= w.Value
	case "<":
		return v < w.Value
	case "<=":
		return v <= w.Value
	case "=":
		return v == w.Value
	case "!=":
		return v != w.Value
	}
	return false
}

// whereSeries keeps the rows of the series the where clause picks.
func (p *Pivot) whereSeries(rows []Row) []Row {
	w := p.Where
	cells := map[string][]float64{}
	var names []string
	for _, r := range rows {
		name := Format(r[p.SeriesField])
		if _, seen := cells[name]; !seen {
			names = append(names, name)
			cells[name] = nil
		}
		if f, ok := toFloat(r[p.Values[0]]); ok {
			cells[name] = append(cells[name], f)
		}
	}
	keep := map[string]bool{}
	switch {
	case w.Top > 0 || w.Bottom > 0:
		n, bottom := w.Top, false
		if w.Bottom > 0 {
			n, bottom = w.Bottom, true
		}
		sort.SliceStable(names, func(i, j int) bool {
			a, b := w.summary(cells[names[i]]), w.summary(cells[names[j]])
			if a != b {
				if bottom {
					return a < b
				}
				return a > b
			}
			return names[i] < names[j]
		})
		for i, name := range names {
			keep[name] = (i < n) != w.NotIn
		}
	default:
		for _, name := range names {
			keep[name] = w.compare(w.summary(cells[name]))
		}
	}
	var out []Row
	for _, r := range rows {
		if keep[Format(r[p.SeriesField])] {
			out = append(out, r)
		}
	}
	return out
}

func (p *Pivot) Describe() string {
	s := fmt.Sprintf("pivot %s by %s: %s", p.RowField, p.SeriesField, strings.Join(p.Values, ", "))
	if p.Where != nil {
		s += fmt.Sprintf("; series where %s of %s", p.Where, p.Values[0])
	} else if p.Limit > 0 {
		dir := "top"
		if p.Bottom {
			dir = "bottom"
		}
		s += fmt.Sprintf("; %s %d series by sum of %s", dir, p.Limit, p.Values[0])
		if p.UseOther {
			s += fmt.Sprintf(", the rest as %q", p.OtherStr)
		}
	}
	switch {
	case len(p.Values) > 0 && len(p.Zero) == 0:
		s += "; empty cells null"
	case len(p.Zero) < len(p.Values):
		s += "; empty cells 0 for " + strings.Join(p.Zero, ", ") + ", null otherwise"
	}
	return s
}

// keepSeries applies the limit to the long rows: rows of a dropped series
// are removed, or relabeled as the OTHER series to be summed.
func (p *Pivot) keepSeries(rows []Row) []Row {
	if len(p.Values) == 0 {
		return rows
	}
	if p.Where != nil {
		return p.whereSeries(rows)
	}
	if p.Limit <= 0 {
		return rows
	}
	totals := map[string]float64{}
	for _, r := range rows {
		f, _ := toFloat(r[p.Values[0]])
		totals[Format(r[p.SeriesField])] += f
	}
	if len(totals) <= p.Limit {
		return rows
	}
	names := make([]string, 0, len(totals))
	for n := range totals {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := totals[names[i]], totals[names[j]]
		if a != b {
			if p.Bottom {
				return a < b
			}
			return a > b
		}
		return names[i] < names[j]
	})
	keep := map[string]bool{}
	for _, n := range names[:p.Limit] {
		keep[n] = true
	}
	var out []Row
	for _, r := range rows {
		if keep[Format(r[p.SeriesField])] {
			out = append(out, r)
			continue
		}
		if p.UseOther {
			nr := Row{otherMark: true}
			for k, v := range r {
				nr[k] = v
			}
			nr[p.SeriesField] = p.OtherStr
			out = append(out, nr)
		}
	}
	return out
}

// otherMark tags a long row folded into the OTHER series. It is never a
// column of the output.
const otherMark = "\x00other"

// addValues sums two aggregate values, keeping integers integral.
func addValues(a, b any) any {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	ai, aInt := a.(int64)
	bi, bInt := b.(int64)
	if aInt && bInt {
		return ai + bi
	}
	af, _ := toFloat(a)
	bf, _ := toFloat(b)
	return af + bf
}

func (p *Pivot) Apply(t *Table) (*Table, error) {
	type bucket struct {
		key  string
		time any
		row  Row
	}
	var order []string
	buckets := map[string]*bucket{}
	seriesSet := map[string]bool{}
	add := func(key string, tv any) *bucket {
		b, ok := buckets[key]
		if !ok {
			b = &bucket{key: key, time: tv, row: Row{p.RowField: tv}}
			buckets[key] = b
			order = append(order, key)
		}
		return b
	}
	fill := p.Step > 0 && !p.Start.IsZero() && !p.End.IsZero()
	if fill {
		// Every bucket is built in memory: bounded before the first is.
		if err := spl.CheckBuckets(spl.TimechartBuckets(p.Start, p.End, p.FillN, p.FillUnit, p.Step), 1, p.MaxBuckets); err != nil {
			return nil, err
		}
	}
	if sp := (span{p.FillN, p.FillUnit, p.Step}); p.Step > 0 && !p.Start.IsZero() && !p.End.IsZero() && sp.zoned() && p.Loc != nil && p.Loc != time.UTC {
		for ts := sp.bucketIn(p.Start, p.Loc); ts.Before(p.End); ts = sp.nextIn(ts, p.Loc) {
			add(timeKey(ts), ts)
		}
	} else if p.Step > 0 && !p.Start.IsZero() && !p.End.IsZero() {
		for ts := p.Start.Truncate(p.Step); ts.Before(p.End); ts = ts.Add(p.Step) {
			add(ts.UTC().Format(time.RFC3339Nano), ts.UTC())
		}
	}
	other := false
	for _, r := range p.keepSeries(t.Rows) {
		tv := r[p.RowField]
		key := timeKey(tv)
		b := add(key, tv)
		series := Format(r[p.SeriesField])
		isOther := r[otherMark] == true
		if isOther {
			other = true
		} else {
			seriesSet[series] = true
		}
		for _, v := range p.Values {
			col := series
			if len(p.Values) > 1 {
				col = v + ": " + series
			}
			// Each kept series has one row per bucket; only the folded rows
			// of OTHER (and a kept series that happens to share its name)
			// meet here.
			b.row[col] = addValues(b.row[col], r[v])
		}
	}
	var series []string
	for s := range seriesSet {
		series = append(series, s)
	}
	sort.Strings(series)
	if other {
		series = append(series, p.OtherStr)
	}
	if fill {
		// The filled table is a cell per bucket and series.
		if err := spl.CheckBuckets(int64(len(order)), int64(len(series)), p.MaxBuckets); err != nil {
			return nil, err
		}
	}
	out := &Table{Columns: []string{p.RowField}}
	for _, s := range series {
		for _, v := range p.Values {
			col := s
			if len(p.Values) > 1 {
				col = v + ": " + s
			}
			out.Columns = append(out.Columns, col)
		}
	}
	zero := map[string]bool{}
	for _, v := range p.Zero {
		zero[v] = true
	}
	empty := func(col string) any {
		// The column is the series name, or "value: series" with
		// several values.
		v := p.Values[0]
		if len(p.Values) > 1 {
			v, _, _ = strings.Cut(col, ": ")
		}
		if zero[v] {
			return int64(0)
		}
		return nil
	}
	for _, key := range order {
		b := buckets[key]
		for _, c := range out.Columns[1:] {
			if _, ok := b.row[c]; !ok {
				b.row[c] = empty(c)
			}
		}
		out.Rows = append(out.Rows, b.row)
	}
	return out, nil
}

func timeKey(v any) string {
	if t, ok := v.(time.Time); ok {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return Format(v)
}

// ---- search-time fields -----------------------------------------------------------

// FieldOp is one removal (Remove, a field-name pattern) or wildcard rename
// (From AS To) of search-time fields.
type FieldOp struct {
	Remove   string
	From, To string
}

func (o FieldOp) String() string {
	if o.Remove != "" {
		return "-" + o.Remove
	}
	return o.From + " AS " + o.To
}

// SearchTimeFields applies, in order, the removals and wildcard renames the
// query recorded for search-time fields to an events result, whose `fields`
// JSON column was flattened into one column per key. The query's own
// Columns are left alone and win over a flattened key of the same name.
type SearchTimeFields struct {
	Columns []string
	Ops     []FieldOp
}

func (s *SearchTimeFields) Describe() string {
	parts := make([]string, len(s.Ops))
	for i, op := range s.Ops {
		parts[i] = op.String()
	}
	return "search-time fields: " + strings.Join(parts, ", ")
}

func (s *SearchTimeFields) Apply(t *Table) (*Table, error) {
	materialized := map[string]bool{}
	for _, c := range s.Columns {
		materialized[c] = true
	}
	extra := map[string]bool{}
	for _, r := range t.Rows {
		dyn := map[string]any{}
		for k, v := range r {
			if !materialized[k] {
				dyn[k] = v
				delete(r, k)
			}
		}
		for _, op := range s.Ops {
			keys := sortedKeys(dyn)
			if op.Remove != "" {
				for _, k := range keys {
					if globMatch(op.Remove, k) {
						delete(dyn, k)
					}
				}
				continue
			}
			moved := map[string]any{}
			var order []string
			for _, k := range keys {
				to, ok := spl.WildcardRename(op.From, op.To, k)
				if !ok {
					continue
				}
				v := dyn[k]
				delete(dyn, k)
				if v == nil || to == "" {
					continue // a field without a value overwrites nothing
				}
				if _, dup := moved[to]; !dup {
					order = append(order, to)
				}
				moved[to] = v
			}
			for _, k := range order {
				dyn[k] = moved[k]
			}
		}
		for k, v := range dyn {
			if !materialized[k] {
				r[k] = v
				extra[k] = true
			}
		}
	}
	var cols []string
	for _, c := range t.Columns {
		if materialized[c] {
			cols = append(cols, c)
		}
	}
	cols = append(cols, sortedKeys(extra)...)
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- simple column steps ------------------------------------------------------

type Fields struct {
	Remove bool
	Strict bool // table semantics: exactly the listed columns, internal ones included only if listed
	Names  []string
}

func (f *Fields) Describe() string {
	switch {
	case f.Strict:
		return "table " + strings.Join(f.Names, ", ")
	case f.Remove:
		return "fields - " + strings.Join(f.Names, ", ")
	}
	return "fields + " + strings.Join(f.Names, ", ")
}

func (f *Fields) Apply(t *Table) (*Table, error) {
	var cols []string
	if f.Remove {
		for _, c := range t.Columns {
			if !matchAny(f.Names, c) {
				cols = append(cols, c)
			}
		}
	} else {
		seen := map[string]bool{}
		if !f.Strict {
			for _, c := range t.Columns {
				if strings.HasPrefix(c, "_") {
					cols = append(cols, c)
					seen[c] = true
				}
			}
		}
		for _, pat := range f.Names {
			for _, c := range t.Columns {
				if globMatch(pat, c) && !seen[c] {
					cols = append(cols, c)
					seen[c] = true
				}
			}
		}
	}
	out := &Table{Columns: cols}
	for _, r := range t.Rows {
		nr := Row{}
		for _, c := range cols {
			nr[c] = r[c]
		}
		out.Rows = append(out.Rows, nr)
	}
	return out, nil
}

type Rename struct{ Pairs []spl.RenamePair }

func (r *Rename) Describe() string {
	parts := make([]string, len(r.Pairs))
	for i, p := range r.Pairs {
		parts[i] = p.From + " AS " + p.To
	}
	return "rename " + strings.Join(parts, ", ")
}

// Apply renames pair by pair. A wildcard pair renames every matching
// column. A renamed value replaces whatever the new name held in that row.
func (r *Rename) Apply(t *Table) (*Table, error) {
	cols := append([]string(nil), t.Columns...)
	for _, p := range r.Pairs {
		var moves [][2]string // in column order, so a later column wins a shared name
		for i, c := range cols {
			to, ok := spl.WildcardRename(p.From, p.To, c)
			if !ok || to == c || to == "" {
				continue
			}
			moves = append(moves, [2]string{c, to})
			cols[i] = to
		}
		if len(moves) == 0 {
			continue
		}
		cols = dedupe(cols)
		for _, row := range t.Rows {
			vals := map[string]any{}
			var order []string
			for _, m := range moves {
				if v, ok := row[m[0]]; ok {
					if _, dup := vals[m[1]]; !dup {
						order = append(order, m[1])
					}
					vals[m[1]] = v
					delete(row, m[0])
				}
			}
			for _, to := range order {
				row[to] = vals[to]
			}
		}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

type Sort struct {
	Keys  []spl.SortKey
	Limit int
}

func (s *Sort) Describe() string {
	parts := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		sign := "+"
		if k.Desc {
			sign = "-"
		}
		parts[i] = sign + k.Field
	}
	return fmt.Sprintf("sort %d %s", s.Limit, strings.Join(parts, ", "))
}

func (s *Sort) Apply(t *Table) (*Table, error) {
	sort.SliceStable(t.Rows, func(i, j int) bool {
		for _, k := range s.Keys {
			c := compare(t.Rows[i][k.Field], t.Rows[j][k.Field])
			if c == 0 {
				continue
			}
			if k.Desc {
				return c > 0
			}
			return c < 0
		}
		return false
	})
	if s.Limit > 0 && len(t.Rows) > s.Limit {
		t.Rows = t.Rows[:s.Limit]
	}
	return t, nil
}

// compare orders nil first, then numbers, then everything else as strings.
func compare(a, b any) int {
	if a == nil || b == nil {
		switch {
		case a == nil && b == nil:
			return 0
		case a == nil:
			return -1
		}
		return 1
	}
	af, aok := toFloat(a)
	bf, bok := toFloat(b)
	if aok && bok {
		switch {
		case af < bf:
			return -1
		case af > bf:
			return 1
		}
		return 0
	}
	return strings.Compare(Format(a), Format(b))
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case time.Time:
		return float64(x.UnixMilli()) / 1000, true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	return 0, false
}

// Format renders a value the way the CLI prints it.
func Format(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case time.Time:
		return x.UTC().Format("2006-01-02T15:04:05.000Z")
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = Format(e)
		}
		return strings.Join(parts, "\n")
	}
	return fmt.Sprint(v)
}

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if globMatch(p, name) {
			return true
		}
	}
	return false
}

func globMatch(pattern, name string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for i := 1; i < len(parts); i++ {
		p := parts[i]
		if i == len(parts)-1 {
			return strings.HasSuffix(name, p)
		}
		idx := strings.Index(name, p)
		if idx < 0 {
			return false
		}
		name = name[idx+len(p):]
	}
	return true
}

func dedupe(cols []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cols {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}
