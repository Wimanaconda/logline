// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- appendcols, appendpipe, union, multisearch, selfjoin (docs/LOOKUPS.md) --

// AppendCols joins the right table's rows to the results by position:
// the first to the first, and so on; right rows past the results' end
// follow as rows of their own. Override lets the right values replace
// the results'; otherwise a value a result has stays.
type AppendCols struct {
	Override bool
	Right    *Table
}

func (a *AppendCols) Describe() string {
	s := "appendcols"
	if a.Override {
		s += " override=true"
	}
	return fmt.Sprintf("%s [%d rows]", s, len(a.Right.Rows))
}

func (a *AppendCols) Apply(t *Table) (*Table, error) {
	out := &Table{Columns: append([]string(nil), t.Columns...), Rows: append([]Row(nil), t.Rows...)}
	for _, c := range a.Right.Columns {
		out.Columns = addColumn(out.Columns, c)
	}
	for i, r := range a.Right.Rows {
		if i >= len(out.Rows) {
			out.Rows = append(out.Rows, copyRow(r))
			continue
		}
		row := out.Rows[i]
		for _, c := range a.Right.Columns {
			v, has := r[c]
			if !has || v == nil {
				continue
			}
			if !a.Override && stringOf(row[c]) != "" {
				continue
			}
			row[c] = v
		}
	}
	return out, nil
}

// AppendPipe runs its steps over a copy of the results and puts what they
// give after the results.
type AppendPipe struct{ Steps []Step }

func (a *AppendPipe) Describe() string {
	parts := make([]string, len(a.Steps))
	for i, s := range a.Steps {
		parts[i] = s.Describe()
	}
	return "appendpipe [" + strings.Join(parts, " | ") + "]"
}

func (a *AppendPipe) Apply(t *Table) (*Table, error) {
	in := &Table{Columns: append([]string(nil), t.Columns...), Rows: make([]Row, len(t.Rows))}
	for i, r := range t.Rows {
		in.Rows[i] = copyRow(r)
	}
	sub, err := Run(in, a.Steps)
	if err != nil {
		return nil, err
	}
	return (&Append{Right: sub}).Apply(t)
}

// Union puts the datasets' rows after the results. ByTime orders all of
// them newest first by _time, as when every dataset is events
// (multisearch, or union over searches of events).
type Union struct {
	Name     string // union or multisearch, for Describe
	Datasets []*Table
	ByTime   bool
}

func (u *Union) Describe() string {
	parts := []string{u.Name}
	for _, d := range u.Datasets {
		parts = append(parts, fmt.Sprintf("[%d rows]", len(d.Rows)))
	}
	if u.ByTime {
		parts = append(parts, "newest first")
	}
	return strings.Join(parts, " ")
}

func (u *Union) Apply(t *Table) (*Table, error) {
	out := &Table{Columns: append([]string(nil), t.Columns...), Rows: append([]Row(nil), t.Rows...)}
	for _, d := range u.Datasets {
		for _, c := range d.Columns {
			out.Columns = addColumn(out.Columns, c)
		}
		out.Rows = append(out.Rows, d.Rows...)
	}
	if u.ByTime {
		sort.SliceStable(out.Rows, func(i, j int) bool {
			a, _ := toFloat(out.Rows[i]["_time"])
			b, _ := toFloat(out.Rows[j]["_time"])
			return a > b
		})
	}
	return out, nil
}

// SelfJoin joins each row with the rows after it that have the same
// values in the fields: at most Max of them (0 every one), each pair a
// row of its own, the later row's values replacing the earlier's unless
// Overwrite is off. A row with no later row to join is dropped, unless
// KeepSingle is on and the row is alone in its group; a row without
// every field is alone in a group of its own.
type SelfJoin struct {
	Overwrite  bool
	Max        int
	KeepSingle bool
	Fields     []string
}

func (s *SelfJoin) Describe() string {
	return spl.FormatCommand(&spl.SelfjoinCmd{Overwrite: s.Overwrite, Max: s.Max, KeepSingle: s.KeepSingle, Fields: s.Fields})
}

func (s *SelfJoin) Apply(t *Table) (*Table, error) {
	groups := map[string][]int{}
	keys := make([]string, len(t.Rows))
	for i, r := range t.Rows {
		whole := true
		for _, f := range s.Fields {
			if stringOf(r[f]) == "" {
				whole = false
			}
		}
		if !whole {
			keys[i] = fmt.Sprintf("\x00alone%d", i)
		} else {
			keys[i] = joinKey(r, s.Fields)
		}
		groups[keys[i]] = append(groups[keys[i]], i)
	}
	out := &Table{Columns: append([]string(nil), t.Columns...)}
	for i, r := range t.Rows {
		g := groups[keys[i]]
		if len(g) == 1 {
			if s.KeepSingle {
				out.Rows = append(out.Rows, r)
			}
			continue
		}
		pos := sort.SearchInts(g, i)
		joined := 0
		for _, j := range g[pos+1:] {
			row := copyRow(r)
			for k, v := range t.Rows[j] {
				if v == nil {
					continue
				}
				if !s.Overwrite && stringOf(row[k]) != "" {
					continue
				}
				row[k] = v
			}
			out.Rows = append(out.Rows, row)
			joined++
			if s.Max > 0 && joined >= s.Max {
				break
			}
		}
	}
	return out, nil
}

func copyRow(r Row) Row {
	out := make(Row, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}
