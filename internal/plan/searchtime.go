// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"regexp"
	"strings"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/spl"
)

// SearchTimeDef is one sourcetype's search-time half (ingest.SearchTime):
// regex extractions over _raw, field aliases and calculated fields,
// applied to the events of that sourcetype when they are searched.
type SearchTimeDef struct {
	Sourcetype string
	Extract    []string
	Aliases    map[string]string
	Calculated map[string]string
	// Lookups are the automatic lookups, applied after the fields above
	// to the sourcetype's events only.
	Lookups []*spl.LookupCmd
	// Fields are the names the definition produces (ingest.SearchTime.Fields).
	Fields []string
}

// SearchTimeDefOf is a sourcetype's search-time half as the planner takes
// it.
func SearchTimeDefOf(sourcetype string, st *ingest.SearchTime) SearchTimeDef {
	def := SearchTimeDef{
		Sourcetype: sourcetype,
		Extract:    st.Extract,
		Aliases:    st.Aliases,
		Calculated: st.Calculated,
		Fields:     st.Fields(),
	}
	for _, text := range st.Lookups {
		if lc, err := ingest.ParseAutoLookup(text); err == nil { // Validate parsed it when it was saved
			def.Lookups = append(def.Lookups, lc)
		}
	}
	return def
}

// searchTime applies the definitions to the query right after the base
// search, as SQL layers: a guarded rex per extraction, an eval per alias
// and per calculated field, each touching the rows of its sourcetype
// only and leaving the others' values alone. Then the leading search's
// own terms on those fields, which the base could not answer (the
// fields did not exist yet), are applied as a search over the layers.
//
// A definition is applied when the result shows events (every field
// shows) or when one of its fields is named anywhere in the pipeline;
// one whose sourcetype the leading search rules out (sourcetype=other)
// is skipped, so a search pinned to one sourcetype pays for that one.
//
// The automatic lookups come after every definition's other layers, a
// lookup whose table cannot be resolved (it was deleted) left out.
func searchTime(b *chsql.Builder, p *spl.Pipeline, first *spl.SearchCmd, defs []SearchTimeDef, resolvable func(string) bool) (base *spl.SearchCmd, after []spl.Command, err error) {
	base = first
	if len(defs) == 0 {
		return base, nil, nil
	}
	text := spl.Format(p)
	events := !transformsAST(p)
	pinned := pinnedSourcetypes(first.Expr)
	var used []SearchTimeDef
	var names []string
	for _, d := range defs {
		if len(pinned) > 0 && !pinned[strings.ToLower(d.Sourcetype)] {
			continue
		}
		if !events && !mentionsAny(text, d.Fields) {
			continue
		}
		used = append(used, d)
		names = append(names, d.Fields...)
	}
	if len(used) == 0 {
		return base, nil, nil
	}
	for _, d := range used {
		for _, re := range d.Extract {
			after = append(after, &chsql.GuardedRex{RexCmd: &spl.RexCmd{Field: "_raw", Regex: re, MaxMatch: 1}, Sourcetype: d.Sourcetype})
		}
		for _, alias := range sortedKeys(d.Aliases) {
			a, err := parseAssign(alias, d.Aliases[alias])
			if err != nil {
				return nil, nil, err
			}
			after = append(after, &chsql.GuardedEval{Assign: a, Sourcetype: d.Sourcetype})
		}
		for _, field := range sortedKeys(d.Calculated) {
			a, err := parseAssign(field, "("+d.Calculated[field]+")")
			if err != nil {
				return nil, nil, err
			}
			after = append(after, &chsql.GuardedEval{Assign: a, Sourcetype: d.Sourcetype})
		}
	}
	for _, d := range used {
		for _, lc := range d.Lookups {
			if resolvable != nil && !resolvable(lc.Table) {
				continue
			}
			after = append(after, &chsql.GuardedLookup{LookupCmd: lc, Sourcetype: d.Sourcetype})
		}
	}
	// The leading search's terms on a search-time field: out of the
	// base, back after the layers, with the whole expression so that
	// an OR across fields keeps its meaning.
	if first.Expr != nil && mentionsAnyField(first.Expr, names) {
		pruned := pruneFields(first.Expr, names)
		base = &spl.SearchCmd{Expr: pruned, Earliest: first.Earliest, Latest: first.Latest}
		after = append(after, &spl.SearchCmd{Expr: first.Expr})
	}
	return base, after, nil
}

// parseAssign parses `field=expr` as eval reads it; the sourcetype's
// Validate parsed the same text, so a failure here is a bug.
func parseAssign(field, expr string) (spl.Assign, error) {
	pl, err := spl.Parse("index=x | eval " + field + "=" + expr)
	if err != nil {
		return spl.Assign{}, err
	}
	return pl.Commands[1].(*spl.EvalCmd).Assigns[0], nil
}

// transformsAST says whether a command turns the events into results,
// so that only the named fields matter.
func transformsAST(p *spl.Pipeline) bool {
	for _, c := range p.Commands[1:] {
		switch c.(type) {
		case *spl.StatsCmd, *spl.TimechartCmd, *spl.ChartCmd, *spl.TopCmd, *spl.TableCmd, *spl.FieldsCmd:
			return true
		}
	}
	return false
}

// pinnedSourcetypes are the sourcetypes the leading search's AND chain
// equates (sourcetype=a, or sourcetype IN (a, b)); none when it does
// not pin one, or pins with a wildcard.
func pinnedSourcetypes(e spl.SearchExpr) map[string]bool {
	out := map[string]bool{}
	var walk func(e spl.SearchExpr) bool
	walk = func(e spl.SearchExpr) bool {
		switch x := e.(type) {
		case *spl.AndExpr:
			for _, t := range x.Terms {
				if !walk(t) {
					return false
				}
			}
			return true
		case *spl.CmpExpr:
			if strings.EqualFold(x.Field, "sourcetype") && x.Op == "=" {
				if strings.Contains(x.Value, "*") {
					return false
				}
				out[strings.ToLower(x.Value)] = true
			}
			return true
		case *spl.InExpr:
			if strings.EqualFold(x.Field, "sourcetype") {
				for _, v := range x.Values {
					if strings.Contains(v, "*") {
						return false
					}
					out[strings.ToLower(v)] = true
				}
			}
			return true
		case *spl.OrExpr:
			// sourcetype=a OR sourcetype=b pins both; anything else in
			// the OR pins nothing.
			sub := map[string]bool{}
			for _, t := range x.Terms {
				c, ok := t.(*spl.CmpExpr)
				if !ok || !strings.EqualFold(c.Field, "sourcetype") || c.Op != "=" || strings.Contains(c.Value, "*") {
					return true
				}
				sub[strings.ToLower(c.Value)] = true
			}
			for k := range sub {
				out[k] = true
			}
			return true
		}
		return true
	}
	if e == nil || !walk(e) {
		return nil
	}
	return out
}

// mentionsAny says whether any of the names stands as a word in the text.
func mentionsAny(text string, names []string) bool {
	for _, n := range names {
		if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(n) + `\b`).MatchString(text) {
			return true
		}
	}
	return false
}

func mentionsAnyField(e spl.SearchExpr, names []string) bool {
	switch x := e.(type) {
	case *spl.AndExpr:
		for _, t := range x.Terms {
			if mentionsAnyField(t, names) {
				return true
			}
		}
	case *spl.OrExpr:
		for _, t := range x.Terms {
			if mentionsAnyField(t, names) {
				return true
			}
		}
	case *spl.NotExpr:
		return mentionsAnyField(x.X, names)
	case *spl.CmpExpr:
		return hasName(names, x.Field)
	case *spl.InExpr:
		return hasName(names, x.Field)
	}
	return false
}

func hasName(names []string, name string) bool {
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// pruneFields drops the terms on the named fields from the expression,
// widening it: an AND loses the term, an OR or a NOT that holds one is
// dropped whole (it can only be answered once the fields exist). nil is
// "everything".
func pruneFields(e spl.SearchExpr, names []string) spl.SearchExpr {
	switch x := e.(type) {
	case *spl.AndExpr:
		var kept []spl.SearchExpr
		for _, t := range x.Terms {
			if p := pruneFields(t, names); p != nil {
				kept = append(kept, p)
			}
		}
		switch len(kept) {
		case 0:
			return nil
		case 1:
			return kept[0]
		}
		return &spl.AndExpr{Terms: kept}
	case *spl.OrExpr, *spl.NotExpr:
		if mentionsAnyField(e, names) {
			return nil
		}
		return e
	case *spl.CmpExpr:
		if hasName(names, x.Field) {
			return nil
		}
	case *spl.InExpr:
		if hasName(names, x.Field) {
			return nil
		}
	}
	return e
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// sort.Strings without importing sort twice over: insertion sort is
	// fine for a handful of fields.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
