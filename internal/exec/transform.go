// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Transforming marks a step that turns events into a results table.
type Transforming interface{ transforming() }

// Transforms says whether any step turns the output into results.
func Transforms(steps []Step) bool {
	for _, s := range steps {
		if _, ok := s.(Transforming); ok {
			return true
		}
		// appendpipe's rows are results when its own steps make them.
		if a, ok := s.(*AppendPipe); ok && Transforms(a.Steps) {
			return true
		}
	}
	return false
}

func describeAggs(aggs []spl.Agg) string {
	parts := make([]string, len(aggs))
	for i, a := range aggs {
		parts[i] = a.DefaultName()
	}
	return strings.Join(parts, ", ")
}

// ---- stats ----------------------------------------------------------------------

// Stats aggregates the rows, per combination of the BY fields when there
// are any; a row without one of them belongs to no group and is left out,
// and the groups come out ordered by their values, as the SQL form does.
type Stats struct {
	Aggs []spl.Agg
	By   []string
	Env  *Env
}

func (*Stats) transforming() {}

func (s *Stats) Describe() string {
	d := "stats " + describeAggs(s.Aggs)
	if len(s.By) > 0 {
		d += " by " + strings.Join(s.By, ", ")
	}
	return d
}

func (s *Stats) Apply(t *Table) (*Table, error) {
	aggs, err := newAggs("stats", s.Aggs, s.Env)
	if err != nil {
		return nil, err
	}
	out := &Table{Columns: append([]string(nil), s.By...)}
	for _, g := range aggs {
		out.Columns = append(out.Columns, g.name)
	}
	var groups []*group
	if len(s.By) == 0 {
		groups = []*group{{rows: t.Rows}}
	} else {
		groups = groupRows(t, s.By)
		sortGroups(groups)
	}
	for _, g := range groups {
		vals, err := aggregate(aggs, g.rows)
		if err != nil {
			return nil, err
		}
		row := Row{}
		for i, f := range s.By {
			row[f] = g.vals[i]
		}
		for name, v := range vals {
			row[name] = v
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

// ---- eventstats -----------------------------------------------------------------

// Eventstats adds the aggregations over all rows, or over each BY group,
// to every row; a row without a BY field gets no values.
type Eventstats struct {
	Aggs []spl.Agg
	By   []string
	Env  *Env
}

func (s *Eventstats) Describe() string {
	d := "eventstats " + describeAggs(s.Aggs)
	if len(s.By) > 0 {
		d += " by " + strings.Join(s.By, ", ")
	}
	return d
}

func (s *Eventstats) Apply(t *Table) (*Table, error) {
	aggs, err := newAggs("eventstats", s.Aggs, s.Env)
	if err != nil {
		return nil, err
	}
	results := map[string]map[string]any{}
	if len(s.By) == 0 {
		if results[""], err = aggregate(aggs, t.Rows); err != nil {
			return nil, err
		}
	} else {
		for _, g := range groupRows(t, s.By) {
			if results[g.key], err = aggregate(aggs, g.rows); err != nil {
				return nil, err
			}
		}
	}
	cols := append([]string(nil), t.Columns...)
	for _, g := range aggs {
		if !hasColumn(t, g.name) {
			cols = append(cols, g.name)
		}
	}
	for _, r := range t.Rows {
		key, ok := groupKey(r, s.By)
		vals := results[key]
		for _, g := range aggs {
			if ok && vals != nil {
				r[g.name] = vals[g.name]
			} else {
				r[g.name] = g.empty()
			}
		}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

// ---- streamstats ----------------------------------------------------------------

// Streamstats adds running aggregations to each row over the rows before
// it in order (and itself with Current), per BY group: the last Window of
// them (0 for all), of any group with Global or the group's own without.
// Resets split the stream into runs, as the SQL form does: on a change of
// the BY values, before a row the ResetBefore expression holds for, after
// one ResetAfter holds for. TimeWindow keeps the rows within that much
// time of the row, in the stream's time order.
type Streamstats struct {
	Aggs          []spl.Agg
	By            []string
	Current       bool
	Window        int
	Global        bool
	ResetOnChange bool
	ResetBefore   spl.Expr
	ResetAfter    spl.Expr
	TimeWindow    string
	// AllNum leaves a numeric aggregation empty where a value in its
	// frame is not a number.
	AllNum bool
	Env    *Env
}

func (s *Streamstats) Describe() string {
	d := "streamstats " + describeAggs(s.Aggs)
	if len(s.By) > 0 {
		d += " by " + strings.Join(s.By, ", ")
	}
	if !s.Current {
		d += " current=false"
	}
	if s.Window > 0 {
		d += fmt.Sprintf(" window=%d", s.Window)
		if !s.Global {
			d += " global=false"
		}
	}
	if s.ResetOnChange {
		d += " reset_on_change"
	}
	if s.ResetBefore != nil {
		d += " reset_before=" + spl.FormatExpr(s.ResetBefore)
	}
	if s.ResetAfter != nil {
		d += " reset_after=" + spl.FormatExpr(s.ResetAfter)
	}
	if s.TimeWindow != "" {
		d += " time_window=" + s.TimeWindow
	}
	if s.AllNum {
		d += " allnum"
	}
	return d
}

// notAllNumbers reports whether a numeric aggregation (allnum=true)
// meets a value in rows that is not a number.
func notAllNumbers(a spl.Agg, rows []Row) bool {
	if !spl.NumericAgg(a.Func) || a.Field == "" {
		return false
	}
	for _, r := range rows {
		v := r[a.Field]
		if v == nil {
			continue
		}
		if _, ok := ToNumber(v); !ok {
			return true
		}
	}
	return false
}

func (s *Streamstats) Apply(t *Table) (*Table, error) {
	aggs, err := newAggs("streamstats", s.Aggs, s.Env)
	if err != nil {
		return nil, err
	}
	var window time.Duration
	if s.TimeWindow != "" {
		sp, err := parseSpan(s.TimeWindow)
		if err != nil {
			return nil, fmt.Errorf("streamstats time_window: %w", err)
		}
		if sp.Dur == 0 {
			return nil, fmt.Errorf("streamstats time_window: %s is a calendar span; use seconds, minutes, hours, days or weeks", s.TimeWindow)
		}
		if !hasColumn(t, "_time") {
			return nil, fmt.Errorf("streamstats time_window needs the _time field")
		}
		window = sp.Dur
	}
	cols := append([]string(nil), t.Columns...)
	for _, g := range aggs {
		if !hasColumn(t, g.name) {
			cols = append(cols, g.name)
		}
	}
	// Number the runs: a row's run changes at a reset.
	runs := make([]int, len(t.Rows))
	run, prevKey, resetNext := 0, "", false
	for i, r := range t.Rows {
		key, _ := groupKey(r, s.By)
		if i > 0 && s.ResetOnChange && key != prevKey {
			run++
		}
		if s.ResetBefore != nil {
			if ok, err := s.holds(s.ResetBefore, r); err != nil {
				return nil, fmt.Errorf("streamstats reset_before: %w", err)
			} else if ok {
				run++
			}
		}
		if resetNext {
			run++
			resetNext = false
		}
		if s.ResetAfter != nil {
			if ok, err := s.holds(s.ResetAfter, r); err != nil {
				return nil, fmt.Errorf("streamstats reset_after: %w", err)
			} else if ok {
				resetNext = true
			}
		}
		runs[i], prevKey = run, key
	}
	// The frame of each row: the rows of its run (and group, unless
	// global) within the window, the row itself with current.
	for i, r := range t.Rows {
		key, inGroup := groupKey(r, s.By)
		if !inGroup {
			for _, g := range aggs {
				r[g.name] = g.empty()
			}
			continue
		}
		var frame []Row
		seen := 0
		last := i
		if !s.Current {
			last = i - 1
		}
		for j := last; j >= 0 && runs[j] == runs[i]; j-- {
			jkey, jin := groupKey(t.Rows[j], s.By)
			if window > 0 {
				tj, _ := t.Rows[j]["_time"].(time.Time)
				ti, _ := r["_time"].(time.Time)
				if d := tj.Sub(ti); d > window || d < -window {
					break
				}
			}
			same := jin && jkey == key
			if s.Window > 0 && (s.Global || same) {
				if seen == s.Window {
					break
				}
				seen++
			}
			if same {
				frame = append(frame, t.Rows[j])
			}
		}
		// The frame was gathered newest first; aggregate in stream order.
		for a, b := 0, len(frame)-1; a < b; a, b = a+1, b-1 {
			frame[a], frame[b] = frame[b], frame[a]
		}
		if len(frame) == 0 {
			for _, g := range aggs {
				r[g.name] = g.empty()
			}
			continue
		}
		vals, err := aggregate(aggs, frame)
		if err != nil {
			return nil, err
		}
		for _, g := range aggs {
			r[g.name] = vals[g.name]
			if s.AllNum && notAllNumbers(g.spec, frame) {
				r[g.name] = nil
			}
		}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

func (s *Streamstats) holds(e spl.Expr, r Row) (bool, error) {
	v, err := s.Env.Eval(e, r)
	if err != nil {
		return false, err
	}
	b, ok := Truth(v)
	return ok && b, nil
}

// ---- top / rare -----------------------------------------------------------------

// Top counts the combinations of the fields, per BY group, and keeps the
// Limit most frequent (least, for rare), with the count and the share of
// the group's rows; the rest fold into one row reading OtherStr with
// UseOther. A row without one of the fields is left out.
type Top struct {
	Rare         bool
	Limit        int
	Fields       []string
	By           []string
	ShowCount    bool
	ShowPerc     bool
	CountField   string
	PercentField string
	UseOther     bool
	OtherStr     string
}

func (*Top) transforming() {}

func (c *Top) Describe() string {
	name := "top"
	if c.Rare {
		name = "rare"
	}
	d := fmt.Sprintf("%s %d %s", name, c.Limit, strings.Join(c.Fields, ", "))
	if len(c.By) > 0 {
		d += " by " + strings.Join(c.By, ", ")
	}
	if c.UseOther {
		d += ", the rest as " + fmt.Sprintf("%q", c.OtherStr)
	}
	return d
}

func (c *Top) Apply(t *Table) (*Table, error) {
	for _, f := range append(append([]string{}, c.By...), c.Fields...) {
		if !hasColumn(t, f) {
			return nil, fmt.Errorf("field %s does not exist", f)
		}
	}
	type entry struct {
		vals  []any
		count int64
	}
	type bucket struct {
		vals    []any
		entries []*entry
		index   map[string]*entry
		total   int64
	}
	var buckets []*bucket
	index := map[string]*bucket{}
	for _, r := range t.Rows {
		bkey, ok := groupKey(r, c.By)
		if !ok {
			continue
		}
		ekey, ok := groupKey(r, c.Fields)
		if !ok {
			continue
		}
		b := index[bkey]
		if b == nil {
			b = &bucket{index: map[string]*entry{}}
			for _, f := range c.By {
				b.vals = append(b.vals, r[f])
			}
			index[bkey] = b
			buckets = append(buckets, b)
		}
		e := b.index[ekey]
		if e == nil {
			e = &entry{}
			for _, f := range c.Fields {
				e.vals = append(e.vals, r[f])
			}
			b.index[ekey] = e
			b.entries = append(b.entries, e)
		}
		e.count++
		b.total++
	}
	sort.SliceStable(buckets, func(i, j int) bool {
		for k := range buckets[i].vals {
			if c := compareTyped(buckets[i].vals[k], buckets[j].vals[k]); c != 0 {
				return c < 0
			}
		}
		return false
	})
	out := &Table{Columns: append(append([]string{}, c.By...), c.Fields...)}
	if c.ShowCount {
		out.Columns = append(out.Columns, c.CountField)
	}
	if c.ShowPerc {
		out.Columns = append(out.Columns, c.PercentField)
	}
	for _, b := range buckets {
		sort.SliceStable(b.entries, func(i, j int) bool {
			if b.entries[i].count != b.entries[j].count {
				if c.Rare {
					return b.entries[i].count < b.entries[j].count
				}
				return b.entries[i].count > b.entries[j].count
			}
			for k := range b.entries[i].vals {
				if c := compareTyped(b.entries[i].vals[k], b.entries[j].vals[k]); c != 0 {
					return c < 0
				}
			}
			return false
		})
		kept := b.entries
		var rest []*entry
		if c.Limit > 0 && len(kept) > c.Limit {
			kept, rest = kept[:c.Limit], kept[c.Limit:]
		}
		emit := func(vals []any, count int64) {
			row := Row{}
			for i, f := range c.By {
				row[f] = b.vals[i]
			}
			for i, f := range c.Fields {
				row[f] = vals[i]
			}
			if c.ShowCount {
				row[c.CountField] = count
			}
			if c.ShowPerc {
				row[c.PercentField] = float64(count) * 100 / float64(b.total)
			}
			out.Rows = append(out.Rows, row)
		}
		for _, e := range kept {
			emit(e.vals, e.count)
		}
		if c.UseOther && len(rest) > 0 {
			var sum int64
			for _, e := range rest {
				sum += e.count
			}
			vals := make([]any, len(c.Fields))
			for i := range vals {
				vals[i] = c.OtherStr
			}
			emit(vals, sum)
		}
	}
	return out, nil
}

// ---- timechart / chart --------------------------------------------------------------

// Timechart buckets the rows by _time, aggregates per bucket (and per
// value of the BY field), and pivots the series into columns, as the SQL
// form and its pivot do.
type Timechart struct {
	Cmd *spl.TimechartCmd
	Env *Env
}

func (*Timechart) transforming() {}

func (c *Timechart) Describe() string {
	d := "timechart " + describeAggs(c.Cmd.Aggs)
	if c.Cmd.Span != "" {
		d += " span=" + c.Cmd.Span
	}
	if c.Cmd.By != "" {
		d += " by " + c.Cmd.By
	}
	return d
}

func (c *Timechart) Apply(t *Table) (*Table, error) {
	cmd := c.Cmd
	if !hasColumn(t, "_time") {
		return nil, fmt.Errorf("timechart needs the _time field")
	}
	var sp span
	if cmd.Span == "" || strings.EqualFold(cmd.Span, "auto") {
		sp = autoSpan(c.Env.Latest.Sub(c.Env.Earliest))
	} else {
		var err error
		if sp, err = parseSpan(cmd.Span); err != nil {
			return nil, fmt.Errorf("timechart: %w", err)
		}
	}
	rows := make([]Row, 0, len(t.Rows))
	for _, r := range t.Rows {
		ts, ok := r["_time"].(time.Time)
		if !ok {
			continue
		}
		nr := Row{}
		for k, v := range r {
			nr[k] = v
		}
		nr["_time"] = sp.bucketIn(ts, c.Env.Location())
		if cmd.By != "" {
			switch {
			case nr[cmd.By] == nil && cmd.UseNull:
				nr[cmd.By] = cmd.NullStr
			case nr[cmd.By] == nil:
				continue
			default:
				s, _ := ToString(nr[cmd.By])
				nr[cmd.By] = s
			}
		}
		rows = append(rows, nr)
	}
	by := []string{"_time"}
	if cmd.By != "" {
		by = append(by, cmd.By)
	}
	long, err := (&Stats{Aggs: cmd.Aggs, By: by, Env: c.Env}).Apply(&Table{Columns: t.Columns, Rows: rows})
	if err != nil {
		return nil, fmt.Errorf("timechart: %w", err)
	}
	values := long.Columns[len(by):]
	if cmd.By != "" {
		pivot := &Pivot{RowField: "_time", SeriesField: cmd.By, Values: values, Zero: spl.CountingNames(cmd.Aggs),
			Limit: cmd.Limit, Bottom: cmd.Bottom, UseOther: cmd.UseOther, OtherStr: cmd.OtherStr}
		if cmd.Cont {
			pivot.Start, pivot.End, pivot.Step = c.Env.Earliest, c.Env.Latest, sp.Dur
			pivot.FillN, pivot.FillUnit, pivot.Loc = sp.N, sp.Unit, c.Env.Loc
			pivot.MaxBuckets = c.Env.MaxBuckets
		}
		return pivot.Apply(long)
	}
	if !cmd.Cont {
		return long, nil
	}
	if err := spl.CheckBuckets(spl.TimechartBuckets(c.Env.Earliest, c.Env.Latest, sp.N, sp.Unit, sp.Dur), 1, c.Env.MaxBuckets); err != nil {
		return nil, err
	}
	// Fill the buckets no row fell in as WITH FILL does: 0 for the
	// counting aggregations, null for the rest.
	zero := map[string]bool{}
	for _, v := range spl.CountingNames(cmd.Aggs) {
		zero[v] = true
	}
	have := map[string]Row{}
	for _, r := range long.Rows {
		have[timeKey(r["_time"])] = r
	}
	out := &Table{Columns: long.Columns}
	loc := c.Env.Location()
	for ts := sp.bucketIn(c.Env.Earliest, loc); ts.Before(c.Env.Latest); ts = sp.nextIn(ts, loc) {
		r, ok := have[timeKey(ts)]
		if !ok {
			r = Row{"_time": ts}
			for _, v := range values {
				if zero[v] {
					r[v] = int64(0)
				} else {
					r[v] = nil
				}
			}
		}
		out.Rows = append(out.Rows, r)
	}
	return out, nil
}

// Chart aggregates per value of the row field (bucketed first with a
// span), and with a column field pivots its values into columns, as the
// SQL form and its pivot do: rows without the row field are left out,
// rows without the column field count under NullStr with UseNull.
type Chart struct {
	Cmd *spl.ChartCmd
	Env *Env
}

func (*Chart) transforming() {}

func (c *Chart) Describe() string {
	d := "chart " + describeAggs(c.Cmd.Aggs)
	if c.Cmd.Over != "" {
		d += " over " + c.Cmd.Over
	}
	if c.Cmd.By != "" {
		d += " by " + c.Cmd.By
	}
	return d
}

func (c *Chart) Apply(t *Table) (*Table, error) {
	cmd := c.Cmd
	if cmd.Span != "" {
		var err error
		if t, err = (&Bin{Field: cmd.Over, Span: cmd.Span}).Apply(t); err != nil {
			return nil, fmt.Errorf("chart: %w", err)
		}
	} else if cmd.Bins > 0 {
		var err error
		if t, err = chartBins(t, cmd.Over, cmd.Bins, c.Env); err != nil {
			return nil, fmt.Errorf("chart: %w", err)
		}
	}
	if cmd.By == "" {
		var by []string
		if cmd.Over != "" {
			by = []string{cmd.Over}
		}
		return (&Stats{Aggs: cmd.Aggs, By: by, Env: c.Env}).Apply(t)
	}
	if !hasColumn(t, cmd.Over) || (!hasColumn(t, cmd.By) && !cmd.UseNull) {
		return (&Stats{Aggs: cmd.Aggs, By: []string{cmd.Over, cmd.By}, Env: c.Env}).Apply(&Table{Columns: t.Columns})
	}
	rows := make([]Row, 0, len(t.Rows))
	for _, r := range t.Rows {
		nr := Row{}
		for k, v := range r {
			nr[k] = v
		}
		switch {
		case nr[cmd.By] == nil && cmd.UseNull:
			nr[cmd.By] = cmd.NullStr
		case nr[cmd.By] == nil:
			continue
		default:
			s, _ := ToString(nr[cmd.By])
			nr[cmd.By] = s
		}
		rows = append(rows, nr)
	}
	cols := t.Columns
	if !hasColumn(t, cmd.By) {
		cols = append(append([]string{}, cols...), cmd.By)
	}
	long, err := (&Stats{Aggs: cmd.Aggs, By: []string{cmd.Over, cmd.By}, Env: c.Env}).Apply(&Table{Columns: cols, Rows: rows})
	if err != nil {
		return nil, fmt.Errorf("chart: %w", err)
	}
	pivot := &Pivot{RowField: cmd.Over, SeriesField: cmd.By, Values: long.Columns[2:],
		Limit: cmd.Limit, Bottom: cmd.Bottom, UseOther: cmd.UseOther, OtherStr: cmd.OtherStr}
	if w := cmd.Where; w != nil {
		pivot.Where = &SeriesWhere{Agg: w.Agg, Top: w.Top, Bottom: w.Bottom, NotIn: w.NotIn, Op: w.Op, Value: w.Value}
	}
	return pivot.Apply(long)
}
