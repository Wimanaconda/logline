// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import "fmt"

// Search-time multivalue fields. Once spath without a path has merged an
// input into the search-time fields (Schema.Multi), a field there may hold
// a JSON array: a JSON array under its key, or an XML element met more than
// once. Its readers then take its values: a search or where comparison
// matches when one value does, stats BY counts the event in a group per
// value, and table and fields give a column whose value in a row is the
// multivalue (Array(String)) when the field has several values there, the
// value itself when it has one, and null when none (decision D345-1).
// Before a spath, and for the multivalue columns the compiler makes itself
// (rex, split, makemv, `a{}`), nothing here changes how a field reads,
// except stats BY over a multivalue column, which splits by value too.

// multiType is the type of a column table or fields makes of a
// search-time field that may hold several values.
const multiType = "'Variant(Array(String), String)'"

// multi reports whether a field of this kind may hold several values in a
// row: a multivalue column, or a search-time field once Schema.Multi is
// set.
func (b *Builder) multi(kind Kind) bool {
	return kind == KArray || kind == KDynamic && b.schema.Multi
}

// valuesOfMulti is the values of a field b.multi says may hold several, as
// an Array(String): a search-time field's JSON array elements or its one
// value, none when it is missing.
func valuesOfMulti(expr string, kind Kind) string {
	if kind == KArray {
		return expr
	}
	return dynamicValues(expr)
}

// keepValue is the value a search-time field's column gets when table,
// fields or rename makes one of it. With Schema.Multi set it keeps the
// field's values (multiColumn); otherwise it is the field's text, null when
// it is missing. vals names the field's values when the layer computes them
// once in its WITH clause, or is "" to compute them here.
func (b *Builder) keepValue(expr string, kind Kind, vals string) (string, Kind) {
	if kind != KDynamic {
		return expr, kind
	}
	if !b.schema.Multi {
		return strKeepNull(expr, kind), KString
	}
	if vals == "" {
		vals = valuesOfMulti(expr, kind)
	}
	return multiColumn(vals), KDynamic
}

// multiColumn is the column value of the values vals: the multivalue when
// there are several, the value when there is one, null when none. A column
// has one type, so it is a Variant of the two; the results show each row's
// as it is, a value or an array of them, as the events' own fields do.
func multiColumn(vals string) string {
	return "if(length(" + vals + ") > 1, CAST(" + vals + ", " + multiType + "), CAST(arrayElementOrNull(" + vals + ", 1), " + multiType + "))"
}

// multiValues collects the WITH clause a table or fields layer computes
// its search-time fields' values in, so each field's are computed once.
type multiValues struct {
	b    *Builder
	with []string
}

// keep is b.keepValue with the values, when needed, in the WITH clause.
func (m *multiValues) keep(expr string, kind Kind) (string, Kind) {
	if kind != KDynamic || !m.b.schema.Multi {
		return m.b.keepValue(expr, kind, "")
	}
	alias := fmt.Sprintf("__values%d_%d", m.b.n, len(m.with))
	m.with = append(m.with, valuesOfMulti(expr, kind)+" AS "+alias)
	return m.b.keepValue(expr, kind, alias)
}

// prefix is the layer's WITH clause, "" without one.
func (m *multiValues) prefix() string {
	if len(m.with) == 0 {
		return ""
	}
	s := "WITH "
	for i, w := range m.with {
		if i > 0 {
			s += ",\n     "
		}
		s += w
	}
	return s + "\n"
}

// anyValue is a comparison of a field that may hold several values: true
// when one of its values compares true (a value being a string), and for
// != when it has values and none is equal, as for a multivalue field in
// search. cmp compiles the comparison of one value, the SQL of a value
// being the lambda parameter v.
func anyValue(vals, op, v string, cmp func(op, v string) (string, error)) (string, error) {
	if op == "!=" {
		eq, err := cmp("=", v)
		if err != nil {
			return "", err
		}
		return "(notEmpty(" + vals + ") AND NOT arrayExists(" + v + " -> " + eq + ", " + vals + "))", nil
	}
	c, err := cmp(op, v)
	if err != nil {
		return "", err
	}
	return "arrayExists(" + v + " -> " + c + ", " + vals + ")", nil
}
