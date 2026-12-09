// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// SearchTime is the half of a sourcetype the engine applies when its
// events are searched, as Splunk applies props at search time: nothing
// is written at index time, so a change applies to the events already
// stored, and the raw event stays as it arrived. The planner turns it
// into SQL over the events of this sourcetype only (docs/SEARCH.md,
// "Search-time fields").
type SearchTime struct {
	// Extract are regexes with named groups run against _raw; every
	// group is a field. A field the event already has (from index time)
	// keeps its value where a regex does not match.
	Extract []string `json:"extract,omitempty"`
	// Aliases gives a field a second name: alias -> field. Both names
	// hold the value.
	Aliases map[string]string `json:"aliases,omitempty"`
	// Calculated are fields computed by an eval expression over the
	// event's fields, the extracted and aliased ones included:
	// field -> expression, in SPL's eval syntax.
	Calculated map[string]string `json:"calculated,omitempty"`
	// Lookups are automatic lookups: each the text of a `lookup` command
	// without the word (`hosts host OUTPUT team AS owner`), applied to
	// the sourcetype's events after the fields above, so the outputs show
	// without a `| lookup` (docs/LOOKUPS.md, "Automatic lookups").
	Lookups []string `json:"lookups,omitempty"`
}

// Empty says the search-time half has nothing in it.
func (s *SearchTime) Empty() bool {
	return s == nil || (len(s.Extract) == 0 && len(s.Aliases) == 0 && len(s.Calculated) == 0 && len(s.Lookups) == 0)
}

// Validate checks the regexes compile with a named group, the names are
// field names, and every calculated expression parses as eval would
// take it.
func (s *SearchTime) Validate(sourcetype string) error {
	if s == nil {
		return nil
	}
	for _, re := range s.Extract {
		if err := checkRegex(re); err != nil {
			return fmt.Errorf("sourcetype %s: search-time extraction %v", sourcetype, err)
		}
	}
	for alias, field := range s.Aliases {
		if !fieldRe.MatchString(alias) || !fieldRe.MatchString(field) {
			return fmt.Errorf("sourcetype %s: bad search-time alias %q -> %q", sourcetype, alias, field)
		}
		if alias == field {
			return fmt.Errorf("sourcetype %s: the alias %s names itself", sourcetype, alias)
		}
	}
	for field, expr := range s.Calculated {
		if !fieldRe.MatchString(field) {
			return fmt.Errorf("sourcetype %s: bad calculated field name %q", sourcetype, field)
		}
		if strings.TrimSpace(expr) == "" {
			return fmt.Errorf("sourcetype %s: the calculated field %s has no expression", sourcetype, field)
		}
		if _, err := ParseCalculated(field, expr); err != nil {
			return fmt.Errorf("sourcetype %s: calculated field %s: %v", sourcetype, field, err)
		}
	}
	for _, text := range s.Lookups {
		if _, err := ParseAutoLookup(text); err != nil {
			return fmt.Errorf("sourcetype %s: automatic lookup %q: %v", sourcetype, text, err)
		}
	}
	return nil
}

// ParseAutoLookup parses an automatic lookup as the `lookup` command
// reads it, without the word. It must name its outputs (OUTPUT or
// OUTPUTNEW), so the planner knows which fields it gives.
func ParseAutoLookup(text string) (*spl.LookupCmd, error) {
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("it is empty")
	}
	pl, err := spl.Parse("index=x | lookup " + text)
	if err != nil {
		return nil, fmt.Errorf("does not parse as a lookup command: %v", err)
	}
	if len(pl.Commands) != 2 {
		return nil, fmt.Errorf("it must be one lookup, with no pipe")
	}
	lc, ok := pl.Commands[1].(*spl.LookupCmd)
	if !ok {
		return nil, fmt.Errorf("it must be one lookup")
	}
	if len(lc.Outputs) == 0 {
		return nil, fmt.Errorf("it must name its outputs with OUTPUT or OUTPUTNEW")
	}
	if !lookupNameRe.MatchString(strings.ToLower(lc.Table)) {
		return nil, fmt.Errorf("%q is not a lookup's name", lc.Table)
	}
	return lc, nil
}

// ParseCalculated parses a calculated field's expression as eval would:
// the assignment `field=expr`.
func ParseCalculated(field, expr string) (spl.Assign, error) {
	pl, err := spl.Parse("index=x | eval " + field + "=" + expr)
	if err != nil {
		return spl.Assign{}, fmt.Errorf("does not parse as an eval expression: %v", err)
	}
	if len(pl.Commands) != 2 {
		return spl.Assign{}, fmt.Errorf("the expression must be one eval expression, with no pipe")
	}
	ev, ok := pl.Commands[1].(*spl.EvalCmd)
	if !ok || len(ev.Assigns) != 1 {
		return spl.Assign{}, fmt.Errorf("the expression must be one eval expression")
	}
	return ev.Assigns[0], nil
}

// Fields are the names the search-time half produces, sorted: the
// groups of every extraction, the aliases, the calculated fields.
func (s *SearchTime) Fields() []string {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, re := range s.Extract {
		c, err := regexp.Compile(namedGroupSyntax.ReplaceAllString(re, "(?P<$1>"))
		if err != nil {
			continue
		}
		for _, n := range c.SubexpNames() {
			if n != "" {
				seen[n] = true
			}
		}
	}
	for alias := range s.Aliases {
		seen[alias] = true
	}
	for f := range s.Calculated {
		seen[f] = true
	}
	for _, text := range s.Lookups {
		if lc, err := ParseAutoLookup(text); err == nil {
			for _, o := range lc.Outputs {
				seen[o.Local] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// lookupNameRe is what a lookup may be called (lookup.CleanName).
var lookupNameRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,62}$`)

// namedGroupSyntax is Splunk's (?<name>...) that Go's RE2 spells
// (?P<name>...); the planner and Vector accept both.
var namedGroupSyntax = regexp.MustCompile(`\(\?<([A-Za-z_][A-Za-z0-9_]*)>`)

// Extracted runs the extractions and the aliases over one raw event in
// Go, for the workbench's preview; the planner does the same in SQL.
// The calculated fields need the eval engine and are the caller's.
func (s *SearchTime) Extracted(raw string, have map[string]any) map[string]any {
	if s == nil {
		return nil
	}
	out := map[string]any{}
	for _, re := range s.Extract {
		c, err := regexp.Compile(namedGroupSyntax.ReplaceAllString(re, "(?P<$1>"))
		if err != nil {
			continue
		}
		m := c.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		for i, n := range c.SubexpNames() {
			if i > 0 && n != "" {
				out[n] = m[i]
			}
		}
	}
	for alias, field := range s.Aliases {
		if v, ok := out[field]; ok {
			out[alias] = v
		} else if v, ok := have[field]; ok {
			out[alias] = v
		}
	}
	return out
}
