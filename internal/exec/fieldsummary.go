// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"encoding/json"
	"math"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Fieldsummary is fieldsummary in the engine, with the SQL form's
// meaning (chsql/fieldsummary.go): one row per field the rows have that
// the command covers, in name order.
type Fieldsummary struct{ Cmd *spl.FieldsummaryCmd }

func (f *Fieldsummary) Describe() string { return spl.FormatCommand(f.Cmd) }

type fieldStats struct {
	events int64
	counts map[string]int64
}

func (f *Fieldsummary) Apply(t *Table) (*Table, error) {
	stats := map[string]*fieldStats{}
	for _, name := range t.Columns {
		if f.Cmd.Covers(name) {
			stats[name] = &fieldStats{counts: map[string]int64{}}
		}
	}
	for _, r := range t.Rows {
		for name, st := range stats {
			vals := fieldValues(r[name])
			if len(vals) == 0 {
				continue
			}
			st.events++
			for _, v := range vals {
				st.counts[v]++
			}
		}
	}
	names := make([]string, 0, len(stats))
	for name, st := range stats {
		if st.events > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := &Table{Columns: append([]string(nil), spl.FieldsummaryColumns...)}
	for _, name := range names {
		out.Rows = append(out.Rows, f.row(name, stats[name]))
	}
	return out, nil
}

// fieldValues is a value as fieldsummary counts it: a multivalue's
// values, or the one value, as strings.
func fieldValues(v any) []string {
	if mv, ok := v.([]any); ok {
		var out []string
		for _, e := range mv {
			if s, ok := ToString(e); ok {
				out = append(out, s)
			}
		}
		return out
	}
	if s, ok := ToString(v); ok {
		return []string{s}
	}
	return nil
}

func (f *Fieldsummary) row(name string, st *fieldStats) Row {
	type valueCount struct {
		value string
		count int64
	}
	var all []valueCount
	var n, sum float64
	var lo, hi float64
	for v, c := range st.counts {
		all = append(all, valueCount{v, c})
		x, ok := ToNumber(v)
		if !ok {
			continue
		}
		if n == 0 || x < lo {
			lo = x
		}
		if n == 0 || x > hi {
			hi = x
		}
		n += float64(c)
		sum += float64(c) * x
	}
	r := Row{"field": name, "count": st.events, "distinct_count": int64(len(all)), "is_exact": int64(1),
		"numeric_count": int64(n), "max": nil, "mean": nil, "min": nil, "stdev": nil}
	if n > 0 {
		mean := sum / n
		r["max"], r["mean"], r["min"] = hi, mean, lo
		if n >= 2 {
			ss := 0.0
			for v, c := range st.counts {
				if x, ok := ToNumber(v); ok {
					ss += float64(c) * (x - mean) * (x - mean)
				}
			}
			r["stdev"] = math.Sqrt(ss / (n - 1))
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].count != all[j].count {
			return all[i].count > all[j].count
		}
		return all[i].value < all[j].value
	})
	if f.Cmd.MaxVals > 0 && len(all) > f.Cmd.MaxVals {
		all = all[:f.Cmd.MaxVals]
	}
	parts := make([]string, len(all))
	for i, vc := range all {
		v, _ := json.Marshal(vc.value) // cannot fail: a string
		parts[i] = `{"value":` + string(v) + `,"count":` + jsonInt(vc.count) + `}`
	}
	r["values"] = "[" + strings.Join(parts, ",") + "]"
	return r
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n) // cannot fail: an integer
	return string(b)
}
