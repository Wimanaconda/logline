// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// window is a compiled BY clause for eventstats and streamstats: the
// PARTITION BY list, and the condition under which a row belongs to no
// group.
type window struct {
	partition []string
	none      string // "" when every row belongs to one
}

// byWindow compiles BY fields for a window. As in stats, a result without
// one of the fields belongs to no group: it gets no values. A missing
// search-time field must not share a partition with an empty string, which
// is what toString makes of it, so the key keeps it null.
func (b *Builder) byWindow(by []string) window {
	var w window
	var none []string
	for _, f := range by {
		expr, kind, ok := b.ref(f)
		if !ok {
			none = append(none, "1")
			continue
		}
		none = append(none, expr+" IS NULL")
		if kind == KDynamic {
			expr = strKeepNull(expr, kind)
		}
		w.partition = append(w.partition, expr)
	}
	w.none = strings.Join(none, " OR ")
	return w
}

// windowAggs compiles the aggregations over the window in over, nulled
// (an empty multivalue for a multivalue) where none holds, and returns the
// select items and the new schema.
func (b *Builder) windowAggs(cmdName string, aggs []spl.Agg, over, none string, allNum bool) (replace, added []string, schema *Schema, err error) {
	schema = b.schema.clone()
	seen := map[string]bool{}
	for _, a := range aggs {
		expr, kind, name, err := b.aggOver(a, over)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", cmdName, err)
		}
		if seen[name] {
			return nil, nil, nil, fmt.Errorf("%s: the output field %s is produced twice; use AS to name one of them", cmdName, name)
		}
		seen[name] = true
		if allNum && spl.NumericAgg(a.Func) && a.Field != "" {
			// allnum=true: nothing where a value in the window is not a
			// number.
			if arg, argKind, ok := b.ref(a.Field); ok && argKind != KNumber && argKind != KTime && argKind != KBool {
				expr = "if(countIf(" + arg + " IS NOT NULL AND " + numOf(arg, argKind) + " IS NULL) " + over + " = 0, " + expr + ", NULL)"
			}
		}
		if none != "" {
			empty := "NULL"
			if kind == KArray {
				empty = "[]"
			}
			expr = "if(" + none + ", " + empty + ", " + expr + ")"
		}
		item := expr + " AS " + q(name)
		if _, exists := b.schema.Lookup(name); exists {
			replace = append(replace, item)
		} else {
			added = append(added, item)
		}
		schema.set(name, kind)
	}
	return replace, added, schema, nil
}

func selectList(replace, added []string) string {
	sel := "*"
	if len(replace) > 0 {
		sel += " REPLACE (" + strings.Join(replace, ", ") + ")"
	}
	if len(added) > 0 {
		sel += ", " + strings.Join(added, ", ")
	}
	return sel
}

// rowNumber numbers the rows of the current query in its current order
// into a hidden column, which becomes the last key of the pending order so
// that the rows can be put back in that order after a window has moved
// them. With no explicit order (a results table in the order its command
// produced), the window reads the rows in the order they come, as head
// (expr) relies on too. It opens the next layer.
func (b *Builder) rowNumber(prefix string) string {
	pos := fmt.Sprintf("__%s_pos%d", prefix, b.n)
	over := "OVER ()"
	if o := b.orderSQL(); o != "" {
		over = "OVER (ORDER BY " + o + ")"
	}
	prev := b.order
	if prev == nil && b.events {
		prev = []orderKey{{Name: "_time", Desc: true}}
	}
	b.commit(b.wrap("*, row_number() "+over+" AS "+q(pos)), b.schema.clone())
	b.hidden = append(b.hidden, pos)
	b.order = append(append([]orderKey(nil), prev...), orderKey{Name: pos, Hidden: true})
	b.begin()
	return pos
}

// eventstats compiles `eventstats` to window aggregates over the whole
// result, or partitioned by the BY fields; a result without a BY field
// gets no values, as Splunk leaves it out of every group. Each output
// field replaces one of the same name. A window moves rows, so a results
// table is numbered first and put back in order; events are ordered at
// the end anyway.
func (b *Builder) eventstats(cmd *spl.EventstatsCmd) error {
	b.gatherFirst()
	if !b.events {
		b.rowNumber("eventstats")
	}
	w := b.byWindow(cmd.By)
	over, clauses := "OVER ()", []string{}
	if len(w.partition) > 0 {
		over = "OVER w"
		clauses = append(clauses, "WINDOW w AS (PARTITION BY "+strings.Join(w.partition, ", ")+")")
	}
	replace, added, schema, err := b.windowAggs("eventstats", cmd.Aggs, over, w.none, false)
	if err != nil {
		return err
	}
	if !b.events {
		clauses = append(clauses, "ORDER BY "+b.orderSQL())
	}
	b.commit(b.wrap(selectList(replace, added), clauses...), schema)
	return nil
}
