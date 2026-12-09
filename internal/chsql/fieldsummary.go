// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// fieldsummary compiles `fieldsummary` (D276-1 to D276-3) to two groupings
// over every row, so it is exact however many events the search reads:
//
//  1. each row's fields become (field, value) rows with ARRAY JOIN, one
//     per value of a multivalue field, and are grouped by field and
//     value, counting the rows (c) and the results the field is in (e,
//     the first value of each); on a cluster each shard groups its own
//     rows and sends its counts, as stats does;
//  2. the per-value counts are grouped by field: count is the sum of e,
//     distinct_count the number of values, the numeric statistics over
//     the values that are numbers weighted by c (the mean first, by a
//     window over the field's values, so the deviation is taken from it
//     rather than from a difference of large sums), and values the
//     maxvals values with the most rows, as JSON text.
//
// The fields are the columns the search has and, on events, the
// search-time fields a probe finds (wildcardPaths), as `table *` reads
// them; with no list, every one but _raw.
func (b *Builder) fieldsummary(cmd *spl.FieldsummaryCmd) error {
	b.dropHidden()
	names, err := b.fieldsummaryNames(cmd)
	if err != nil {
		return fmt.Errorf("fieldsummary: %w", err)
	}
	pairs := make([]string, 0, len(names))
	for _, name := range names {
		expr, kind, _ := b.ref(name)
		pairs = append(pairs, "("+lit(name)+", "+valuesOf(expr, kind)+")")
	}
	list := "CAST([], 'Array(Tuple(String, Array(String)))')"
	if len(pairs) > 0 {
		list = "[" + strings.Join(pairs, ", ") + "]"
	}
	join := "ARRAY JOIN " + list + " AS __fs\nARRAY JOIN __fs.2 AS __fs_v, arrayEnumerate(__fs.2) AS __fs_i"
	keys := []string{"__fs.1 AS `field`", "__fs_v AS `value`"}
	aggs := []string{b.shardAgg("count()") + " AS `__fs_c`", b.shardAgg("countIf(__fs_i = 1)") + " AS `__fs_e`"}
	b.commit(b.aggregate(keys, []string{"`field`", "`value`"}, aggs, join), &Schema{})

	// The mean of each field's numeric values, beside each value.
	b.begin()
	in := b.in + "."
	x := "toFloat64OrNull(" + in + "`value`)"
	c := in + "`__fs_c`"
	mean := "sum(" + c + " * " + x + ") OVER (PARTITION BY " + in + "`field`) / nullIf(sum(if(" + x + " IS NULL, 0, " + c + ")) OVER (PARTITION BY " + in + "`field`), 0)"
	b.commit(b.wrap("*, "+x+" AS `__fs_x`, "+mean+" AS `__fs_mean`"), &Schema{})

	b.begin()
	in = b.in + "."
	x, c = in+"`__fs_x`", in+"`__fs_c`"
	n := "sum(if(" + x + " IS NULL, 0, " + c + "))"
	top := "groupArray((-toInt64(" + c + "), " + in + "`value`))"
	if cmd.MaxVals > 0 {
		top = fmt.Sprintf("groupArraySorted(%d)((-toInt64(%s), %s`value`))", cmd.MaxVals, c, in)
	}
	values := "concat('[', arrayStringConcat(arrayMap(__t -> concat('{\"value\":', replaceAll(toJSONString(__t.2), '\\\\/', '/'), ',\"count\":', toString(-__t.1), '}'), arraySort(" + top + ")), ','), ']')"
	sel := []string{
		in + "`field` AS `field`",
		"sum(" + in + "`__fs_e`) AS `count`",
		"count() AS `distinct_count`",
		"1 AS `is_exact`",
		"max(" + x + ") AS `max`",
		"any(" + in + "`__fs_mean`) AS `mean`",
		"min(" + x + ") AS `min`",
		n + " AS `numeric_count`",
		"if(" + n + " < 2, NULL, sqrt(sum(if(" + x + " IS NULL, 0, " + c + " * pow(" + x + " - " + in + "`__fs_mean`, 2))) / (" + n + " - 1))) AS `stdev`",
		values + " AS `values`",
	}
	out := &Schema{}
	for _, col := range spl.FieldsummaryColumns {
		kind := KNumber
		if col == "field" || col == "values" {
			kind = KString
		}
		out.Fields = append(out.Fields, Field{Name: col, Kind: kind})
	}
	b.commit(b.wrap(strings.Join(sel, ", "), "GROUP BY "+in+"`field`", "ORDER BY `field`"), out)
	b.events = false
	b.order = nil
	return nil
}

// fieldsummaryNames lists the fields fieldsummary reports on: the
// columns the search has that its list covers, then on events the
// search-time fields it names, a wildcard (or no list at all) through
// the probe.
func (b *Builder) fieldsummaryNames(cmd *spl.FieldsummaryCmd) ([]string, error) {
	var names []string
	have := map[string]bool{}
	add := func(n string) {
		if !have[n] && cmd.Covers(n) {
			have[n] = true
			names = append(names, n)
		}
	}
	for _, n := range b.schema.Names() {
		add(n)
	}
	patterns := cmd.Fields
	if len(patterns) == 0 {
		patterns = []string{"*"}
	}
	for _, pat := range patterns {
		if !strings.Contains(pat, "*") {
			if _, kind, ok := b.ref(pat); ok && kind == KDynamic {
				add(pat)
			}
			continue
		}
		paths, err := b.wildcardPaths(pat)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			add(p)
		}
	}
	return names, nil
}

// valuesOf is a field's values in a row as an Array(String): a
// multivalue field's values, a search-time field's (the elements of a
// JSON array), or the one value as a string; none when it is missing.
func valuesOf(expr string, kind Kind) string {
	switch kind {
	case KArray:
		return "arrayMap(__v -> toString(__v), " + expr + ")"
	case KDynamic:
		return jsonValues("ifNull(toJSONString(" + expr + "), '')")
	}
	return "if(" + expr + " IS NULL, CAST([], 'Array(String)'), [" + strOf(expr, kind) + "])"
}
