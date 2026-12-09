// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- lookup, join, append, return, format (docs/LOOKUPS.md) ------------------

// Lookup joins each row with the first row of a lookup table whose key
// fields match, filling the output fields; a row with no match gets no
// value in them, as the SQL form gives. OutputNew fills only the empty
// ones and leaves the others. The table's definition (Table.Def), when
// it has one, says how rows match (lookup.Matcher); Loc is the zone a
// time-based lookup reads its times in.
type Lookup struct {
	Table     *lookup.Table
	Keys      []spl.LookupField
	Outputs   []spl.LookupField
	OutputNew bool
	Loc       *time.Location
	// Sourcetype, when set, is an automatic lookup's: only rows of that
	// sourcetype take the outputs.
	Sourcetype string
}

func (l *Lookup) Describe() string {
	s := "lookup " + l.Table.Name
	for i, k := range l.Keys {
		if i > 0 {
			s += ","
		}
		s += " " + k.String()
	}
	kw := " OUTPUT"
	if l.OutputNew {
		kw = " OUTPUTNEW"
	}
	for i, o := range l.Outputs {
		if i == 0 {
			s += kw
		} else {
			s += ","
		}
		s += " " + o.String()
	}
	return s
}

func (l *Lookup) Apply(t *Table) (*Table, error) {
	keys := make([]string, len(l.Keys))
	for i, k := range l.Keys {
		keys[i] = k.Lookup
	}
	idx, err := l.Table.Index(keys)
	if err != nil {
		return nil, err
	}
	outs := make([]int, len(l.Outputs))
	for i, o := range l.Outputs {
		if outs[i] = l.Table.Col(o.Lookup); outs[i] < 0 {
			return nil, fmt.Errorf("lookup %s has no field %s", l.Table.Name, o.Lookup)
		}
	}
	if !l.Table.Def.IsZero() {
		return l.applyDefined(t, keys, outs)
	}
	for _, r := range t.Rows {
		if !l.takes(r) {
			continue
		}
		parts := make([]string, len(l.Keys))
		for i, k := range l.Keys {
			parts[i] = stringOf(r[k.Local])
		}
		match, ok := idx[lookup.Key(parts)]
		for i, o := range l.Outputs {
			if l.OutputNew && stringOf(r[o.Local]) != "" {
				continue
			}
			if !ok {
				if !l.OutputNew {
					delete(r, o.Local)
				}
				continue
			}
			r[o.Local] = match[outs[i]]
		}
	}
	for _, o := range l.Outputs {
		t.Columns = addColumn(t.Columns, o.Local)
	}
	return t, nil
}

// applyDefined is Apply under the table's definition: every match up to
// max_matches gives its values (a multivalue field when there are
// several), default_match fills the matches short of min_matches, and a
// time-based lookup matches by each row's _time.
func (l *Lookup) applyDefined(t *Table, keys []string, outs []int) (*Table, error) {
	def := l.Table.Def
	m, err := lookup.NewMatcher(l.Table, def, keys, func(v, format string) (float64, bool) {
		if format == "" {
			f, ok := toFloat(strings.TrimSpace(v))
			return f, ok
		}
		loc := l.Loc
		if loc == nil {
			loc = time.UTC
		}
		tm, ok := Strptime(v, format, loc)
		return float64(tm.UnixMilli()) / 1000, ok
	})
	if err != nil {
		return nil, err
	}
	vals := make([]string, len(l.Keys))
	for _, r := range t.Rows {
		if !l.takes(r) {
			continue
		}
		for i, k := range l.Keys {
			vals[i] = stringOf(r[k.Local])
		}
		var matches [][]string
		at, hasTime := toFloat(r["_time"])
		if def.TimeField == "" || (hasTime && r["_time"] != nil) {
			matches = m.Match(vals, at)
		}
		short := def.MinMatches - len(matches)
		for i, o := range l.Outputs {
			if l.OutputNew && stringOf(r[o.Local]) != "" {
				continue
			}
			var got []any
			for _, match := range matches {
				got = append(got, match[outs[i]])
			}
			for j := 0; j < short; j++ {
				got = append(got, def.DefaultMatch)
			}
			switch len(got) {
			case 0:
				if !l.OutputNew {
					delete(r, o.Local)
				}
			case 1:
				r[o.Local] = got[0]
			default:
				r[o.Local] = got
			}
		}
	}
	for _, o := range l.Outputs {
		t.Columns = addColumn(t.Columns, o.Local)
	}
	return t, nil
}

// takes says whether the lookup applies to a row: every row, or an
// automatic lookup's sourcetype's.
func (l *Lookup) takes(r Row) bool {
	return l.Sourcetype == "" || stringOf(r["sourcetype"]) == l.Sourcetype
}

// stringOf is a value as a lookup key compares it; a missing value is "".
func stringOf(v any) string {
	if v == nil {
		return ""
	}
	return Format(v)
}

func addColumn(cols []string, name string) []string {
	for _, c := range cols {
		if c == name {
			return cols
		}
	}
	return append(cols, name)
}

// Join adds the matching rows of the right table to each row, in the
// right table's order: at most Max of them (0 every one), each making a
// row of its own; inner keeps the rows with a match, left (outer) keeps
// them all. With UseTime a right row matches only when its _time is at or
// before the row's (Earlier) or at or after it.
type Join struct {
	Type      string
	Overwrite bool
	Max       int
	UseTime   bool
	Earlier   bool
	Fields    []string
	Right     *Table
}

func (j *Join) Describe() string {
	s := "join type=" + j.Type
	if j.Max != 1 {
		s += fmt.Sprintf(" max=%d", j.Max)
	}
	if j.UseTime {
		s += fmt.Sprintf(" usetime=true earlier=%t", j.Earlier)
	}
	if len(j.Fields) > 0 {
		s += " " + strings.Join(j.Fields, ", ")
	}
	return fmt.Sprintf("%s [%d rows]", s, len(j.Right.Rows))
}

// inTime says whether a right row's _time lets it join the row under
// usetime: a row or a right row without a time joins nothing.
func (j *Join) inTime(r, m Row) bool {
	lt, ok := toFloat(r["_time"])
	if !ok || r["_time"] == nil {
		return false
	}
	rt, ok := toFloat(m["_time"])
	if !ok || m["_time"] == nil {
		return false
	}
	if j.Earlier {
		return rt <= lt
	}
	return rt >= lt
}

func (j *Join) Apply(t *Table) (*Table, error) {
	fields := j.Fields
	if len(fields) == 0 {
		right := map[string]bool{}
		for _, c := range j.Right.Columns {
			right[c] = true
		}
		for _, c := range t.Columns {
			if right[c] {
				fields = append(fields, c)
			}
		}
		if len(fields) == 0 {
			return nil, fmt.Errorf("join: the results and the subsearch share no field to join on")
		}
	}
	index := make(map[string][]Row, len(j.Right.Rows))
	for _, r := range j.Right.Rows {
		k := joinKey(r, fields)
		index[k] = append(index[k], r)
	}
	out := &Table{Columns: append([]string(nil), t.Columns...)}
	for _, c := range j.Right.Columns {
		out.Columns = addColumn(out.Columns, c)
	}
	for _, r := range t.Rows {
		matched := 0
		for _, m := range index[joinKey(r, fields)] {
			if j.UseTime && !j.inTime(r, m) {
				continue
			}
			// With one match the row takes it in place; with several each
			// match gets a copy of the row as it came.
			row := r
			if j.Max != 1 {
				row = make(Row, len(r)+len(m))
				for k, v := range r {
					row[k] = v
				}
			}
			for _, c := range j.Right.Columns {
				v, has := m[c]
				if !has || v == nil {
					continue
				}
				if !j.Overwrite && stringOf(row[c]) != "" {
					continue
				}
				row[c] = v
			}
			out.Rows = append(out.Rows, row)
			matched++
			if j.Max > 0 && matched >= j.Max {
				break
			}
		}
		if matched == 0 && j.Type != "inner" {
			out.Rows = append(out.Rows, r)
		}
	}
	return out, nil
}

func joinKey(r Row, fields []string) string {
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = stringOf(r[f])
	}
	return lookup.Key(parts)
}

// Append adds the subsearch's rows after the results.
type Append struct{ Right *Table }

func (a *Append) Describe() string { return fmt.Sprintf("append [%d rows]", len(a.Right.Rows)) }

func (a *Append) Apply(t *Table) (*Table, error) {
	out := &Table{Columns: append([]string(nil), t.Columns...), Rows: append([]Row(nil), t.Rows...)}
	for _, c := range a.Right.Columns {
		out.Columns = addColumn(out.Columns, c)
	}
	out.Rows = append(out.Rows, a.Right.Rows...)
	return out, nil
}

// Return turns the first rows into one row with a `search` field, the
// way Splunk's return does at the end of a subsearch: `field` gives
// field="value", `$field` the value alone, `alias=field` alias="value";
// a row's items are ANDed, the rows ORed.
type Return struct {
	Count int
	Items []spl.ReturnItem
}

func (r *Return) Describe() string {
	return spl.FormatCommand(&spl.ReturnCmd{Count: r.Count, Items: r.Items})
}

// mvTerms are a field's values as search terms: one field="value", or a
// multivalue field's values ORed (by sep) in parentheses; the bare values
// when field is "".
func mvTerms(field string, v any, sep string) string {
	term := func(s string) string {
		if field == "" {
			return spl.QuoteValue(s)
		}
		return field + "=" + spl.QuoteValue(s)
	}
	vals, ok := v.([]any)
	if !ok {
		return term(stringOf(v))
	}
	var parts []string
	for _, e := range vals {
		if s := stringOf(e); s != "" {
			parts = append(parts, term(s))
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return "(" + strings.Join(parts, " "+sep+" ") + ")"
}

func (r *Return) Apply(t *Table) (*Table, error) {
	items := r.Items
	if len(items) == 0 {
		// Without items, return gives the first field of the results.
		for _, c := range t.Columns {
			if !strings.HasPrefix(c, "_") {
				items = []spl.ReturnItem{{Field: c}}
				break
			}
		}
		if len(items) == 0 {
			return nil, fmt.Errorf("return: the results have no field to return")
		}
	}
	var rows []string
	for i, row := range t.Rows {
		if i >= r.Count {
			break
		}
		var parts []string
		for _, it := range items {
			v, ok := row[it.Field]
			if !ok || v == nil {
				continue
			}
			var term string
			switch {
			case it.Value:
				term = mvTerms("", v, "OR")
			case it.Alias != "":
				term = mvTerms(it.Alias, v, "OR")
			default:
				term = mvTerms(it.Field, v, "OR")
			}
			if term != "" {
				parts = append(parts, term)
			}
		}
		if len(parts) == 0 {
			continue
		}
		if len(parts) == 1 {
			rows = append(rows, parts[0])
		} else {
			rows = append(rows, "("+strings.Join(parts, " AND ")+")")
		}
	}
	return &Table{Columns: []string{"search"}, Rows: []Row{{"search": SearchOf(rows)}}}, nil
}

// SearchOf ORs the row searches into one; none is a search that matches
// nothing, as Splunk's format gives.
func SearchOf(rows []string) string {
	if len(rows) == 0 {
		return "NOT ()"
	}
	if len(rows) == 1 {
		return rows[0]
	}
	return "(" + strings.Join(rows, " OR ") + ")"
}

// FormatStep turns the rows into one row with a `search` field, as
// Splunk's format does. By default every field of a row is ANDed and the
// rows ORed, with the parentheses only where they are needed; with the
// six strings each row is colprefix, the fields joined by colsep, colend,
// and the whole rowprefix, the rows joined by rowsep, rowend, every part
// separated by a space. A multivalue field's values are ORed (MvSep).
type FormatStep struct {
	MvSep      string
	MaxResults int
	Seps       []string
	EmptyStr   string
}

func (f FormatStep) Describe() string {
	return spl.FormatCommand(&spl.FormatCmd{MvSep: f.MvSep, MaxResults: f.MaxResults, Seps: f.Seps, EmptyStr: f.EmptyStr})
}

func (f FormatStep) Apply(t *Table) (*Table, error) {
	mvsep := f.MvSep
	if mvsep == "" {
		mvsep = "OR"
	}
	var rows []string
	for i, row := range t.Rows {
		if f.MaxResults > 0 && i >= f.MaxResults {
			break
		}
		terms := rowTerms(row, t.Columns, mvsep)
		if len(terms) == 0 {
			continue
		}
		if len(f.Seps) == 6 {
			rows = append(rows, f.Seps[1]+" "+strings.Join(terms, " "+f.Seps[2]+" ")+" "+f.Seps[3])
			continue
		}
		rows = append(rows, andTerms(terms))
	}
	var s string
	switch {
	case len(rows) == 0 && f.EmptyStr != "":
		s = f.EmptyStr
	case len(f.Seps) == 6 && len(rows) > 0:
		s = f.Seps[0] + " " + strings.Join(rows, " "+f.Seps[4]+" ") + " " + f.Seps[5]
	default:
		s = SearchOf(rows)
	}
	return &Table{Columns: []string{"search"}, Rows: []Row{{"search": s}}}, nil
}

// RowSearch is one row as search terms: field="value" for every field
// that has a value, except the ones whose names start with an
// underscore; a `search` or `query` field is taken as search text, and a
// multivalue field's values are ORed.
func RowSearch(row Row, cols []string) string {
	return andTerms(rowTerms(row, cols, "OR"))
}

func rowTerms(row Row, cols []string, mvsep string) []string {
	var parts []string
	for _, c := range cols {
		v, ok := row[c]
		if !ok || v == nil {
			continue
		}
		switch {
		case c == "search" || c == "query":
			if s := stringOf(v); s != "" {
				parts = append(parts, s)
			}
		case strings.HasPrefix(c, "_"):
			continue
		default:
			if s := mvTerms(c, v, mvsep); s != "" {
				parts = append(parts, s)
			}
		}
	}
	return parts
}

func andTerms(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return "(" + strings.Join(parts, " AND ") + ")"
}

// return and format turn whatever came before into a one-row table.
func (*Return) transforming()    {}
func (FormatStep) transforming() {}
