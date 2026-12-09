// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import "fmt"

// MvExpand turns each row into one row per value of a multivalue Field,
// the first Limit values when Limit is above 0, keeping the rest of the
// row. A multivalue field with no values keeps its row with the field
// null, and a single value stays as it is, as in the SQL form.
type MvExpand struct {
	Field string
	Limit int
}

func (m *MvExpand) Describe() string {
	if m.Limit > 0 {
		return fmt.Sprintf("mvexpand %s limit=%d", m.Field, m.Limit)
	}
	return "mvexpand " + m.Field
}

func (m *MvExpand) Apply(t *Table) (*Table, error) {
	var rows []Row
	for _, r := range t.Rows {
		vals, ok := r[m.Field].([]any)
		if !ok {
			rows = append(rows, r)
			continue
		}
		if m.Limit > 0 && len(vals) > m.Limit {
			vals = vals[:m.Limit]
		}
		if len(vals) == 0 {
			r[m.Field] = nil
			rows = append(rows, r)
			continue
		}
		for _, v := range vals {
			nr := make(Row, len(r))
			for k, x := range r {
				nr[k] = x
			}
			nr[m.Field] = v
			rows = append(rows, nr)
		}
	}
	return &Table{Columns: t.Columns, Rows: rows}, nil
}
