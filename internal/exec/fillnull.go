// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// FillNull sets the listed fields, or with none every column, to Value
// where they are null, creating listed fields that do not exist. A value
// that reads as a number is filled in as one. An empty multivalue field
// counts as null.
type FillNull struct {
	Value  string
	Fields []string
}

func (f *FillNull) Describe() string {
	s := fmt.Sprintf("fillnull value=%q", f.Value)
	if len(f.Fields) > 0 {
		s += " " + strings.Join(f.Fields, ", ")
	}
	return s
}

var numericValue = regexp.MustCompile(`^-?\d+(\.\d+)?$`)

// fillValue is the Go value a fill string stands for.
func fillValue(s string) any {
	if !numericValue.MatchString(s) {
		return s
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i
	}
	f, _ := strconv.ParseFloat(s, 64) // best effort: numericValue matched; a value too wide even for a float is Inf
	return f
}

func (f *FillNull) Apply(t *Table) (*Table, error) {
	names := f.Fields
	if len(names) == 0 {
		names = t.Columns
	}
	have := map[string]bool{}
	for _, c := range t.Columns {
		have[c] = true
	}
	cols := append([]string(nil), t.Columns...)
	for _, n := range names {
		if !have[n] {
			have[n] = true
			cols = append(cols, n)
		}
	}
	v := fillValue(f.Value)
	for _, r := range t.Rows {
		for _, n := range names {
			switch x := r[n].(type) {
			case nil:
				r[n] = v
			case []any:
				if len(x) == 0 {
					r[n] = []any{v}
				}
			}
		}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}
