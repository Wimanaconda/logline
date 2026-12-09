// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// The in-process forms of the third round of commands (#276), with the
// semantics of their SQL forms (chsql/everyday.go); addtotals,
// addcoltotals and timewrap have only this form.

// fromEveryday is FromCommand for the third round's commands; ok is
// false for any other command.
func fromEveryday(cmd spl.Command, env *Env) (step Step, ok bool, err error) {
	switch c := cmd.(type) {
	case *spl.TailCmd:
		return &Tail{N: c.N}, true, nil
	case *spl.ReverseCmd:
		return &Reverse{}, true, nil
	case *spl.RegexCmd:
		return &Where{Expr: c.Where().Expr, Env: env}, true, nil
	case *spl.StrcatCmd:
		return &Eval{Assigns: c.Eval().Assigns, Env: env}, true, nil
	case *spl.NomvCmd:
		return &Eval{Assigns: c.Eval().Assigns, Env: env}, true, nil
	case *spl.RangemapCmd:
		return &Eval{Assigns: c.Eval().Assigns, Env: env}, true, nil
	case *spl.AddinfoCmd:
		return &Eval{Assigns: c.Eval(env.Earliest, env.Latest, env.Now).Assigns, Env: env}, true, nil
	case *spl.ConvertCmd:
		return &ExpandEval{Name: spl.FormatCommand(c), Build: func(have []string) (*spl.EvalCmd, error) { return c.Eval(have), nil }, Env: env}, true, nil
	case *spl.ForeachCmd:
		return &ExpandEval{Name: spl.FormatCommand(c), Build: c.Eval, Env: env}, true, nil
	case *spl.MakemvCmd:
		return &Makemv{Cmd: c}, true, nil
	case *spl.DeltaCmd:
		return &Delta{Field: c.Field, Output: c.Output(), P: c.P}, true, nil
	case *spl.AccumCmd:
		return &Accum{Field: c.Field, Output: c.Output()}, true, nil
	case *spl.AddtotalsCmd:
		return &Addtotals{Cmd: c}, true, nil
	case *spl.AddcoltotalsCmd:
		return &Addtotals{Cmd: &spl.AddtotalsCmd{Col: true, LabelField: c.LabelField, Label: c.Label, Fields: c.Fields}}, true, nil
	case *spl.TimewrapCmd:
		tw, err := newTimewrap(c, env)
		return tw, true, err
	case *spl.FieldsummaryCmd:
		return &Fieldsummary{Cmd: c}, true, nil
	case *spl.MakeresultsCmd, *spl.EventcountCmd:
		return nil, true, fmt.Errorf("%s is only allowed as the first command", cmd.Name())
	}
	return nil, false, nil
}

// MakeresultsTable is makeresults' rows: count of them, each with now (to
// the second) as _time, and with annotate the default fields, empty.
func MakeresultsTable(cmd *spl.MakeresultsCmd, now time.Time) *Table {
	t := &Table{Columns: []string{"_time"}}
	if cmd.Annotate {
		t.Columns = append(t.Columns, "_raw", "host", "source", "sourcetype")
	}
	at := now.Truncate(time.Second).UTC()
	for i := 0; i < cmd.Count; i++ {
		r := Row{"_time": at}
		for _, c := range t.Columns[1:] {
			r[c] = nil
		}
		t.Rows = append(t.Rows, r)
	}
	return t
}

// Tail keeps the last N rows, last first.
type Tail struct{ N int }

func (s *Tail) Describe() string { return fmt.Sprintf("tail %d", s.N) }

func (s *Tail) Apply(t *Table) (*Table, error) {
	rows := t.Rows
	if len(rows) > s.N {
		rows = rows[len(rows)-s.N:]
	}
	return &Table{Columns: t.Columns, Rows: reversed(rows), Events: t.Events}, nil
}

// Reverse puts the rows in the opposite order.
type Reverse struct{}

func (*Reverse) Describe() string { return "reverse" }

func (*Reverse) Apply(t *Table) (*Table, error) {
	return &Table{Columns: t.Columns, Rows: reversed(t.Rows), Events: t.Events}, nil
}

func reversed(rows []Row) []Row {
	out := make([]Row, len(rows))
	for i, r := range rows {
		out[len(rows)-1-i] = r
	}
	return out
}

// ExpandEval is a command that stands for an eval over the fields the
// rows have (convert, foreach): Build writes the eval from the columns.
type ExpandEval struct {
	Name  string
	Build func(have []string) (*spl.EvalCmd, error)
	Env   *Env
}

func (e *ExpandEval) Describe() string { return e.Name }

func (e *ExpandEval) Apply(t *Table) (*Table, error) {
	cmd, err := e.Build(t.Columns)
	if err != nil {
		return nil, err
	}
	return (&Eval{Assigns: cmd.Assigns, Env: e.Env}).Apply(t)
}

// Makemv splits a field's text into a multivalue field, as the SQL form
// does: a missing field becomes an empty multivalue, a multivalue one is
// left alone.
type Makemv struct{ Cmd *spl.MakemvCmd }

func (m *Makemv) Describe() string { return spl.FormatCommand(m.Cmd) }

func (m *Makemv) Apply(t *Table) (*Table, error) {
	var re *regexp.Regexp
	if m.Cmd.Tokenizer != "" {
		var err error
		if re, err = regexp.Compile(m.Cmd.Tokenizer); err != nil {
			return nil, fmt.Errorf("makemv tokenizer: %w", err)
		}
	}
	if !hasColumn(t, m.Cmd.Field) {
		return t, nil
	}
	for _, r := range t.Rows {
		v := r[m.Cmd.Field]
		if _, multi := v.([]any); multi {
			continue
		}
		out := []any{}
		if v != nil {
			s, _ := ToString(v)
			var parts []string
			if re != nil {
				for _, m := range re.FindAllStringSubmatch(s, -1) {
					if len(m) > 1 {
						parts = append(parts, m[1])
					} else {
						parts = append(parts, m[0])
					}
				}
			} else {
				parts = strings.Split(s, m.Cmd.Delim)
			}
			for _, p := range parts {
				if p != "" || m.Cmd.AllowEmpty {
					out = append(out, p)
				}
			}
		}
		r[m.Cmd.Field] = out
	}
	return t, nil
}

// Delta sets Output to the difference between Field and its value P rows
// before, counting the rows where it is a number.
type Delta struct {
	Field, Output string
	P             int
}

func (d *Delta) Describe() string {
	return fmt.Sprintf("delta %s AS %s p=%d", d.Field, d.Output, d.P)
}

func (d *Delta) Apply(t *Table) (*Table, error) {
	var seen []float64
	for _, r := range t.Rows {
		n, ok := number(r[d.Field])
		r[d.Output] = nil
		if !ok {
			continue
		}
		if len(seen) >= d.P {
			r[d.Output] = n - seen[len(seen)-d.P]
		}
		seen = append(seen, n)
	}
	return &Table{Columns: withColumn(t.Columns, d.Output), Rows: t.Rows, Events: t.Events}, nil
}

// Accum sets Output to the running total of Field over the rows where it
// is a number; where it is not, Output is empty, or with Output the field
// itself the value stays.
type Accum struct{ Field, Output string }

func (a *Accum) Describe() string { return fmt.Sprintf("accum %s AS %s", a.Field, a.Output) }

func (a *Accum) Apply(t *Table) (*Table, error) {
	total := 0.0
	for _, r := range t.Rows {
		n, ok := number(r[a.Field])
		if !ok {
			if a.Output != a.Field {
				r[a.Output] = nil
			}
			continue
		}
		total += n
		r[a.Output] = total
	}
	return &Table{Columns: withColumn(t.Columns, a.Output), Rows: t.Rows, Events: t.Events}, nil
}

// number is a value as a number, when it is one (a string that reads as
// one included).
func number(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	if _, multi := v.([]any); multi {
		return 0, false
	}
	return ToNumber(v)
}

func withColumn(cols []string, name string) []string {
	for _, c := range cols {
		if c == name {
			return cols
		}
	}
	return append(append([]string(nil), cols...), name)
}

// Addtotals is addtotals and addcoltotals: with Row a field per row
// holding the sum of its numeric fields, with Col a row after the others
// holding each numeric field's sum. The fields are the ones Fields names
// (wildcards allowed), or every one not starting with an underscore.
type Addtotals struct{ Cmd *spl.AddtotalsCmd }

func (a *Addtotals) Describe() string {
	if a.Cmd.Col && !a.Cmd.Row {
		s := "addcoltotals"
		if a.Cmd.LabelField != "" {
			s += fmt.Sprintf(" labelfield=%s label=%q", a.Cmd.LabelField, a.Cmd.Label)
		}
		if len(a.Cmd.Fields) > 0 {
			s += " " + strings.Join(a.Cmd.Fields, ", ")
		}
		return s
	}
	return spl.FormatCommand(a.Cmd)
}

// summed reports whether addtotals adds up the field name.
func (a *Addtotals) summed(name string) bool {
	if len(a.Cmd.Fields) == 0 {
		return !strings.HasPrefix(name, "_")
	}
	for _, f := range a.Cmd.Fields {
		if spl.WildcardMatch(f, name) {
			return true
		}
	}
	return false
}

func (a *Addtotals) Apply(t *Table) (*Table, error) {
	cols := t.Columns
	if a.Cmd.Row {
		for _, r := range t.Rows {
			total, any := 0.0, false
			for _, c := range cols {
				if c == a.Cmd.FieldName || !a.summed(c) {
					continue
				}
				if n, ok := number(r[c]); ok {
					total += n
					any = true
				}
			}
			r[a.Cmd.FieldName] = nil
			if any {
				r[a.Cmd.FieldName] = total
			}
		}
		cols = withColumn(cols, a.Cmd.FieldName)
	}
	rows := t.Rows
	if a.Cmd.Col {
		sum := Row{}
		for _, c := range cols {
			sum[c] = nil
			if c == a.Cmd.LabelField || !a.summed(c) {
				continue
			}
			total, any := 0.0, false
			for _, r := range rows {
				if n, ok := number(r[c]); ok {
					total += n
					any = true
				}
			}
			if any {
				sum[c] = total
			}
		}
		if a.Cmd.LabelField != "" {
			cols = withColumn(cols, a.Cmd.LabelField)
			sum[a.Cmd.LabelField] = a.Cmd.Label
		}
		rows = append(append([]Row(nil), rows...), sum)
	}
	return &Table{Columns: cols, Rows: rows, Events: t.Events}, nil
}

// chartBins buckets chart's row field into at most bins buckets, as the
// SQL form does: on _time the smallest span of the automatic list that
// cuts the search's range into that many, on a number the smallest
// power of ten that cuts the values' range into that many.
func chartBins(t *Table, field string, bins int, env *Env) (*Table, error) {
	if !hasColumn(t, field) {
		return t, nil
	}
	if field == "_time" {
		sp := binsSpan(env.Latest.Sub(env.Earliest), bins)
		return (&Bin{Field: field, Span: fmt.Sprintf("%d%s", sp.N, spanLetter[sp.Unit]), Env: env}).Apply(t)
	}
	lo, hi, any := 0.0, 0.0, false
	for _, r := range t.Rows {
		if n, ok := number(r[field]); ok {
			if !any || n < lo {
				lo = n
			}
			if !any || n > hi {
				hi = n
			}
			any = true
		}
	}
	if !any {
		return t, nil
	}
	size := 1.0
	for k := -12; k < 28; k++ {
		s := math.Pow(10, float64(k))
		if math.Floor(hi/s)-math.Floor(lo/s)+1 <= float64(bins) {
			size = s
			break
		}
	}
	for _, r := range t.Rows {
		if n, ok := number(r[field]); ok {
			r[field] = math.Floor(n/size) * size
		} else {
			r[field] = nil
		}
	}
	return t, nil
}

var spanLetter = map[string]string{"SECOND": "s", "MINUTE": "m", "HOUR": "h", "DAY": "d", "WEEK": "w"}

// Timewrap lays a timechart's rows out by period: the Span-long periods
// counted back from the end (the search's latest time, or now with
// align=now), each series becoming a column per period, named
// <series>_<period>, and the rows the times within the latest period.
type Timewrap struct {
	Cmd  *spl.TimewrapCmd
	Span time.Duration
	unit string // the span's unit word: second, minute, hour, day, week
	n    int
	Env  *Env
}

func newTimewrap(c *spl.TimewrapCmd, env *Env) (*Timewrap, error) {
	sp, err := parseSpan(c.Span)
	if err != nil {
		return nil, fmt.Errorf("timewrap: %w", err)
	}
	if sp.Dur == 0 {
		return nil, fmt.Errorf("timewrap: %s is a calendar span; use seconds, minutes, hours, days or weeks", c.Span)
	}
	return &Timewrap{Cmd: c, Span: sp.Dur, unit: strings.ToLower(sp.Unit), n: sp.N, Env: env}, nil
}

func (w *Timewrap) Describe() string { return spl.FormatCommand(w.Cmd) }

// period names the period k back from the latest (0).
func (w *Timewrap) period(k int, start time.Time) string {
	switch w.Cmd.Series {
	case "short":
		return fmt.Sprintf("s%d", k)
	case "exact":
		return Strftime(start.In(w.Env.Location()), w.Cmd.TimeFormat)
	}
	word := func(n int) string {
		if n == 1 {
			return w.unit
		}
		return fmt.Sprintf("%d%ss", n, w.unit)
	}
	if k == 0 {
		return "latest_" + word(w.n)
	}
	n := k * w.n
	if n == 1 {
		return "1" + w.unit + "_before"
	}
	return word(n) + "_before"
}

func (w *Timewrap) Apply(t *Table) (*Table, error) {
	if !hasColumn(t, "_time") {
		return nil, fmt.Errorf("timewrap needs the _time field; it follows timechart")
	}
	end := w.Env.Latest
	if w.Cmd.Align == "now" {
		end = w.Env.Now
	}
	var series []string
	for _, c := range t.Columns {
		if !strings.HasPrefix(c, "_") {
			series = append(series, c)
		}
	}
	type cellKey struct {
		at time.Time
		k  int
	}
	cells := map[cellKey]Row{}
	periods := map[int]time.Time{}
	times := map[time.Time]bool{}
	for _, r := range t.Rows {
		at, ok := r["_time"].(time.Time)
		if !ok || !at.Before(end) {
			continue
		}
		k := int((end.Sub(at) - 1) / w.Span)
		start := end.Add(-time.Duration(k+1) * w.Span)
		shifted := at.Add(time.Duration(k) * w.Span)
		periods[k] = start
		times[shifted] = true
		cells[cellKey{shifted, k}] = r
	}
	ks := make([]int, 0, len(periods))
	for k := range periods {
		ks = append(ks, k)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(ks))) // the oldest period first
	cols := []string{"_time"}
	for _, s := range series {
		for _, k := range ks {
			cols = append(cols, s+"_"+w.period(k, periods[k]))
		}
	}
	ats := make([]time.Time, 0, len(times))
	for at := range times {
		ats = append(ats, at)
	}
	sort.Slice(ats, func(i, j int) bool { return ats[i].Before(ats[j]) })
	out := &Table{Columns: dedupe(cols)}
	for _, at := range ats {
		row := Row{"_time": at}
		for _, s := range series {
			for _, k := range ks {
				name := s + "_" + w.period(k, periods[k])
				row[name] = nil
				if r, ok := cells[cellKey{at, k}]; ok {
					row[name] = r[s]
				}
			}
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}
