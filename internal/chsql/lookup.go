// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// LookupDef is what the compiler needs of a lookup table: its fields and
// the ClickHouse table that holds it (unqualified, in the search's
// database). An empty Table means the lookup has no table and the
// command runs in-process instead.
type LookupDef struct {
	Name   string
	Fields []string
	Table  string
	// From the lookup's definition: keys compared without regard to
	// case, a value for the outputs when no row matches (nil: null), and
	// why `lookup` must run in-process instead ("" when it need not).
	CaseInsensitive bool
	Default         *string
	InProcess       string
}

// RowColumn is the column of a lookup's table with each row's place in
// the file (lookup.RowColumn).
const RowColumn = "__row"

func (d *LookupDef) has(field string) bool {
	for _, f := range d.Fields {
		if f == field {
			return true
		}
	}
	return false
}

// BaseLookup starts the query from a lookup table (`| inputlookup
// <table>`): its rows are the results, every field a string, in the
// file's order, from row start (0 the first) and at most max of them (0
// every one).
func (b *Builder) BaseLookup(def *LookupDef, start, max int) error {
	if def.Table == "" {
		return errors.New("inputlookup: the lookup has no ClickHouse table")
	}
	b.earliest, b.latest = b.opts.Earliest, b.opts.Latest
	b.in = ""
	schema := &Schema{}
	cols := make([]string, len(def.Fields))
	for i, f := range def.Fields {
		cols[i] = q(f)
		schema.set(f, KString)
	}
	b.sql = fmt.Sprintf("SELECT %s\nFROM %s.%s\nORDER BY %s", strings.Join(cols, ", "), q(b.opts.Database), q(def.Table), q(RowColumn))
	switch {
	case max > 0:
		b.sql += fmt.Sprintf("\nLIMIT %d OFFSET %d", max, start)
	case start > 0:
		b.sql += fmt.Sprintf("\nLIMIT 4294967295 OFFSET %d", start)
	}
	b.schema = schema
	b.events = false
	b.n = 1
	return nil
}

// GuardedLookup is a lookup the planner adds for a sourcetype's automatic
// lookups: only that sourcetype's rows take the outputs, the others keep
// what they had. Not SPL syntax.
type GuardedLookup struct {
	*spl.LookupCmd
	Sourcetype string
}

func (*GuardedLookup) Name() string { return "lookup" }

// lookup compiles `lookup <table> key [AS local]... [OUTPUT|OUTPUTNEW
// field [AS local]...]` as a left join with the lookup's table on the
// key fields as strings, taking the first matching row (LEFT ANY JOIN).
// An output field becomes a string column, null where nothing matched;
// OUTPUTNEW keeps the value the row had unless it was empty.
//
// With a guard (an automatic lookup's sourcetype), only rows of that
// sourcetype take the outputs. orig is the command as the pipeline has
// it, what moves to the engine when the join cannot do it.
func (b *Builder) lookup(orig spl.Command, cmd *spl.LookupCmd, guard string) error {
	if b.opts.Lookup == nil {
		return fmt.Errorf("lookup: no lookups are available here")
	}
	def, err := b.opts.Lookup(cmd.Table)
	if err != nil {
		return fmt.Errorf("lookup: %w", err)
	}
	if def.Table == "" {
		return b.stayInProcess(orig, "an in-process lookup", "the lookup has no ClickHouse table")
	}
	if def.InProcess != "" {
		return b.stayInProcess(orig, "an in-process lookup", def.InProcess)
	}
	// guarded wraps an output's value so other sourcetypes keep theirs.
	guarded := func(value, local string) string {
		if guard == "" {
			return value
		}
		keep := "NULL"
		if prev, kind, ok := b.ref(local); ok {
			keep = strKeepNull(prev, kind)
		}
		return "if(" + b.column("sourcetype") + " = " + lit(guard) + ", " + value + ", " + keep + ")"
	}
	fold := func(s string) string {
		if def.CaseInsensitive {
			return "lower(" + s + ")"
		}
		return s
	}
	none := "NULL"
	if def.Default != nil {
		none = lit(*def.Default)
	}
	for _, k := range cmd.Keys {
		if !def.has(k.Lookup) {
			return fmt.Errorf("lookup %s has no field %s", cmd.Table, k.Lookup)
		}
	}
	outputs := cmd.Outputs
	if len(outputs) == 0 {
		for _, f := range def.Fields {
			isKey := false
			for _, k := range cmd.Keys {
				if k.Lookup == f {
					isKey = true
				}
			}
			if !isKey {
				outputs = append(outputs, spl.LookupField{Lookup: f, Local: f})
			}
		}
	}
	for _, o := range outputs {
		if !def.has(o.Lookup) {
			return fmt.Errorf("lookup %s has no field %s", cmd.Table, o.Lookup)
		}
	}
	// The inner layer adds the key as a string column; a key field the
	// results do not have cannot match, so the join is skipped and the
	// outputs are null.
	var keyCols, rightCols, using []string
	joinable := true
	for i, k := range cmd.Keys {
		name := fmt.Sprintf("__lk%d", i)
		expr, kind, ok := b.ref(k.Local)
		if !ok {
			joinable = false
			break
		}
		keyCols = append(keyCols, fold("coalesce("+strOf(expr, kind)+", '')")+" AS "+q(name))
		rightCols = append(rightCols, fold(q(k.Lookup))+" AS "+q(name))
		using = append(using, q(name))
	}
	schema := b.schema.clone()
	if !joinable {
		var sel []string
		for _, o := range outputs {
			if cmd.OutputNew {
				if prev, kind, ok := b.ref(o.Local); ok {
					p := strKeepNull(prev, kind)
					if def.Default != nil {
						p = "if(ifNull(" + p + ", '') = '', " + none + ", " + p + ")"
					}
					sel = append(sel, guarded(p, o.Local)+" AS "+q(o.Local))
					schema.set(o.Local, KString)
					continue
				}
			}
			sel = append(sel, guarded("CAST("+none+", 'Nullable(String)')", o.Local)+" AS "+q(o.Local))
			schema.set(o.Local, KString)
		}
		sql := b.wrap(b.exceptMaterialized(outputs) + ", " + strings.Join(sel, ", "))
		b.commit(sql, schema)
		return nil
	}
	inner := b.wrap("*, " + strings.Join(keyCols, ", "))
	j := fmt.Sprintf("j%d", b.n)
	rightCols = append(rightCols, "1 AS `__m`")
	except := []string{"`__m`"}
	except = append(except, using...)
	var sel []string
	b.in = j
	for i, o := range outputs {
		alias := fmt.Sprintf("__o%d", i)
		rightCols = append(rightCols, q(o.Lookup)+" AS "+q(alias))
		except = append(except, q(alias))
		value := "if(`__m` = 1, " + q(alias) + ", " + none + ")"
		if cmd.OutputNew {
			if prev, kind, ok := b.ref(o.Local); ok {
				p := strKeepNull(prev, kind)
				if def.Default != nil {
					value = "if(ifNull(" + p + ", '') = '', if(`__m` = 1, " + q(alias) + ", " + none + "), " + p + ")"
				} else {
					value = "if(`__m` = 1 AND ifNull(" + p + ", '') = '', " + q(alias) + ", " + p + ")"
				}
			}
		}
		sel = append(sel, guarded(value, o.Local)+" AS "+q(o.Local))
	}
	for _, o := range outputs {
		if _, exists := b.schema.Lookup(o.Local); exists {
			except = append(except, q(o.Local))
		}
		schema.set(o.Local, KString)
	}
	right := fmt.Sprintf("SELECT %s\nFROM %s.%s", strings.Join(rightCols, ", "), q(b.opts.Database), q(def.Table))
	sql := "SELECT * EXCEPT (" + strings.Join(except, ", ") + "), " + strings.Join(sel, ", ") +
		"\nFROM (\n" + indent(inner) + "\n) AS " + j +
		"\nLEFT ANY JOIN (\n" + indent(right) + "\n) AS l" + fmt.Sprint(b.n) + " USING (" + strings.Join(using, ", ") + ")"
	b.commit(sql, schema)
	return nil
}

// exceptMaterialized is `*` without the materialized columns the
// outputs replace.
func (b *Builder) exceptMaterialized(outputs []spl.LookupField) string {
	var names []string
	for _, o := range outputs {
		if _, exists := b.schema.Lookup(o.Local); exists {
			names = append(names, q(o.Local))
		}
	}
	if len(names) == 0 {
		return "*"
	}
	return "* EXCEPT (" + strings.Join(names, ", ") + ")"
}
