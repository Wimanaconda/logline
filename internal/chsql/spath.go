// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// spath compiles `spath`. Each event's input is read as XML when its
// text is an element (spathxml.go), and as JSON otherwise.
//
// With a path, the value at the path becomes a column: a JSON string
// unquoted, any other value as its JSON text (numbers, true, an object or
// array, compacted), and a missing value or JSON null as null. A path with
// {} gives a multivalue field of every element it reaches.
//
// Without a path, the input's JSON object is merged into the search-time
// field column, so its keys are fields like the ones extracted at index
// time: nested keys read as a.b.c, and later commands, SQL included, see
// them, a JSON array (or a repeated XML element) as a multivalue field
// (multivalue.go). Input that is not a JSON object changes nothing. This
// needs that column; once it is gone (after table, fields or a
// transforming command) spath without a path runs in-process instead.
func (b *Builder) spath(cmd *spl.SpathCmd) error {
	if cmd.Path == "" {
		return b.spathAll(cmd)
	}
	expr, kind, ok := b.ref(cmd.Input)
	if !ok {
		b.in = "" // nothing to read from: the output field is left alone
		return nil
	}
	src := strOf(expr, kind)
	value, outKind := jsonPath(src, cmd.Steps)
	xml, _ := xmlPath(src, cmd.Steps)
	value = "if(" + isXML(src) + ", " + xml + ", " + value + ")"
	out := cmd.OutputField()
	sel := "*, " + value + " AS " + q(out)
	if _, exists := b.schema.Lookup(out); exists {
		sel = "* REPLACE (" + value + " AS " + q(out) + ")"
	}
	schema := b.schema.clone()
	schema.set(out, outKind)
	b.commit(b.wrap(sel), schema)
	return nil
}

// jsonSettings stop ClickHouse from turning strings that look like dates
// into DateTime64 when it parses JSON text into the JSON type.
const jsonSettings = "SETTINGS input_format_try_infer_dates = 0, input_format_try_infer_datetimes = 0"

func (b *Builder) spathAll(cmd *spl.SpathCmd) error {
	if !b.schema.Dynamic {
		return b.stayInProcess(cmd, "spath without a path after the events' fields are gone",
			"its fields can only become columns in-process here")
	}
	expr, kind, ok := b.ref(cmd.Input)
	if !ok {
		b.in = ""
		return nil
	}
	src := strOf(expr, kind)
	fields := b.in + ".`fields`"
	obj := "multiIf(" + isXML(src) + ", " + xmlObject(xmlPairsAlias) + ", JSONType(" + src + ") = 'Object', " + src + ", '{}')"
	merged := "CAST(JSONMergePatch(toJSONString(" + fields + "), " + obj + "), 'JSON')"
	// The merge keeps a JSON array, and a repeated XML element, as an
	// array under its key: from here a search-time field may hold several
	// values (multivalue.go).
	schema := b.schema.clone()
	schema.Multi = true
	b.commit("WITH "+xmlPairs(src)+" AS "+xmlPairsAlias+"\n"+b.wrap("* REPLACE ("+merged+" AS `fields`)", jsonSettings), schema)
	return nil
}

// jsonPath compiles an spath path over the JSON text src. An XML
// attribute step reads nothing from JSON.
func jsonPath(src string, steps []spl.PathStep) (string, Kind) {
	for _, st := range steps {
		if st.Attr == "" {
			continue
		}
		for _, st := range steps {
			if st.Each {
				return "CAST([], 'Array(String)')", KArray
			}
		}
		return "CAST(NULL, 'Nullable(String)')", KString
	}
	var keys []string
	args := func(json string) string {
		parts := []string{json}
		for _, k := range keys {
			parts = append(parts, lit(k))
		}
		return strings.Join(parts, ", ")
	}
	// element is the array element at index of the JSON text json, or
	// JSON null past the end, so a missing element reads as no value.
	element := func(json string, index int) string {
		arr := "JSONExtractArrayRaw(" + args(json) + ")"
		return fmt.Sprintf("if(length(%s) > %d, %s[%d], 'null')", arr, index, arr, index+1)
	}
	cur, multi := src, false
	for _, st := range steps {
		switch {
		case st.Indexed && !multi:
			cur = element(cur, st.Index)
		case st.Indexed:
			cur = "arrayMap(__j -> " + element("__j", st.Index) + ", " + cur + ")"
		case st.Each && !multi:
			cur = "JSONExtractArrayRaw(" + args(cur) + ")"
		case st.Each:
			cur = "arrayFlatten(arrayMap(__j -> JSONExtractArrayRaw(" + args("__j") + "), " + cur + "))"
		default:
			keys = append(keys, st.Key)
			continue
		}
		keys = nil
		if st.Each {
			multi = true
		}
	}
	if !multi {
		a := args(cur)
		return "multiIf(JSONType(" + a + ") = 'String', JSONExtractString(" + a + "), JSONType(" + a + ") = 'Null', NULL, JSONExtractRaw(" + a + "))", KString
	}
	if len(keys) > 0 {
		cur = "arrayMap(__j -> JSONExtractRaw(" + args("__j") + "), " + cur + ")"
	}
	return "arrayMap(__j -> if(JSONType(__j) = 'String', JSONExtractString(__j), __j), arrayFilter(__j -> JSONType(__j) != 'Null', " + cur + "))", KArray
}
