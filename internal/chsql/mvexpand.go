// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"

	"github.com/Wimanaconda/logline/internal/spl"
)

// mvexpand compiles `mvexpand` to an ARRAY JOIN: one row per value, in
// the array's order. A multivalue field with no values (how a missing one
// looks here) keeps its row, with the field null; I take Splunk to pass
// such a result through. A single-valued column has nothing to expand. A
// search-time field may hold a JSON array, so its JSON text is read: an
// array gives its elements, anything else the one value.
//
// The expanded rows of one result share their sort keys (all of an
// event's rows have its _time), and ClickHouse's sort is not stable, so a
// hidden column carries each value's position in its array, as the last
// sort key, until the final layer strips it. With no explicit order (a
// results table in the order its command produced) ARRAY JOIN keeps the
// rows where they were and no key is needed.
func (b *Builder) mvexpand(cmd *spl.MvexpandCmd) error {
	expr, kind, ok := b.ref(cmd.Field)
	if !ok {
		b.in = ""
		return nil
	}
	var arr string
	switch kind {
	case KArray:
		arr = expr
	case KDynamic:
		arr = jsonValues("ifNull(toJSONString(" + expr + "), '')")
	default:
		b.in = "" // one value: nothing to expand
		return nil
	}
	if cmd.Limit > 0 {
		arr = fmt.Sprintf("arraySlice(%s, 1, %d)", arr, cmd.Limit)
	}
	arr = "if(empty(" + arr + "), [NULL], " + arr + ")"
	sel := "*, __mv.1 AS " + q(cmd.Field)
	if _, exists := b.schema.Lookup(cmd.Field); exists {
		sel = "* REPLACE (__mv.1 AS " + q(cmd.Field) + ")"
	}
	prev := b.order
	if prev == nil && b.events {
		prev = []orderKey{{Name: "_time", Desc: true}}
	}
	join := "ARRAY JOIN arrayZip(__mv_values, arrayEnumerate(__mv_values)) AS __mv"
	if prev != nil {
		pos := fmt.Sprintf("__mvexpand_pos%d", b.n)
		sel += ", __mv.2 AS " + q(pos)
		b.order = append(append([]orderKey(nil), prev...), orderKey{Name: pos, Hidden: true})
		b.hidden = append(b.hidden, pos)
	}
	schema := b.schema.clone()
	schema.set(cmd.Field, KString)
	b.commit("WITH "+arr+" AS __mv_values\n"+b.wrap(sel, join), schema)
	return nil
}

// dynamicValues is the values of a search-time field: a JSON array's
// elements (spath's JSON arrays, repeated XML elements), or the one value.
func dynamicValues(expr string) string {
	return jsonValues("ifNull(toJSONString(" + expr + "), '')")
}

// jsonValues is the values of the JSON text src: the elements of an array
// or the one value, strings unquoted, nulls dropped.
func jsonValues(src string) string {
	elems := "if(JSONType(" + src + ") = 'Array', JSONExtractArrayRaw(" + src + "), [" + src + "])"
	return "arrayMap(__j -> if(JSONType(__j) = 'String', JSONExtractString(__j), __j), arrayFilter(__j -> JSONType(__j) != 'Null', " + elems + "))"
}
