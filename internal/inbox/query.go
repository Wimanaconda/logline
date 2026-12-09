// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package inbox

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Filter narrows the inbox. Each list is "any of"; an empty one is no
// condition.
type Filter struct {
	// Status holds statuses; "open" and "closed" stand for theirs.
	Status   []string
	Severity []string
	// Assignee holds accounts and role:<name> teams; "" is unassigned.
	Assignee []string
	Source   []string
	Rule     []string
	Tag      []string
	// Case is "any" (in a case), "none", or a case's number.
	Case string
	// Entity is field=value: items whose entity has it.
	Entity string
	// Snoozed is "hide" (the default), "only" or "show".
	Snoozed string
	// Seen keeps the items seen within this long.
	Seen time.Duration
	// Q is text matched against the number, title, entity, rule,
	// message, tags and assignee.
	Q string
}

// FacetValue is one value of a facet with its count.
type FacetValue struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
	Count int    `json:"count"`
}

// Page is a query's answer: one page of items, how many match, and
// the facets' counts under the other conditions.
type Page struct {
	Items  []Item                  `json:"items"`
	Total  int                     `json:"total"`
	Facets map[string][]FacetValue `json:"facets"`
	// Open, Snoozed and Unassigned count the whole inbox's open items,
	// for the page's header.
	Open       int `json:"open"`
	Snoozed    int `json:"snoozed"`
	Unassigned int `json:"unassigned"`
}

// Sorts the list takes.
var Sorts = []string{"priority", "last_seen", "first_seen", "count", "severity", "oldest"}

func statusMatch(want []string, status string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		switch w {
		case "all":
			return true
		case "open":
			if !Closed(status) {
				return true
			}
		case "closed":
			if Closed(status) {
				return true
			}
		default:
			if w == status {
				return true
			}
		}
	}
	return false
}

func anyOf(want []string, v string) bool { return len(want) == 0 || slices.Contains(want, v) }

// match checks it against f, leaving out one dimension (for its facet).
func (f Filter) match(it *Item, now time.Time, skip string) bool {
	if skip != "status" && !statusMatch(f.Status, it.Status) {
		return false
	}
	if skip != "severity" && !anyOf(f.Severity, it.Severity) {
		return false
	}
	if skip != "assignee" && !anyOf(f.Assignee, it.Assignee) {
		return false
	}
	if skip != "source" && !anyOf(f.Source, it.Source) {
		return false
	}
	if skip != "rule" && !anyOf(f.Rule, it.Rule) {
		return false
	}
	if skip != "tag" && len(f.Tag) > 0 && !slices.ContainsFunc(f.Tag, func(t string) bool { return slices.Contains(it.Tags, t) }) {
		return false
	}
	if skip != "snoozed" {
		sn := it.SnoozedAt(now)
		switch f.Snoozed {
		case "only":
			if !sn {
				return false
			}
		case "show", "all":
		default:
			if sn {
				return false
			}
		}
	}
	switch f.Case {
	case "", "all":
	case "any":
		if it.Case == 0 {
			return false
		}
	case "none":
		if it.Case != 0 {
			return false
		}
	default:
		n, _ := strconv.ParseInt(strings.TrimPrefix(strings.ToUpper(f.Case), "C-"), 10, 64) // best effort: not a number matches no case
		if it.Case != n {
			return false
		}
	}
	if f.Entity != "" {
		k, v, _ := strings.Cut(f.Entity, "=")
		if it.Entity[k] != v {
			return false
		}
	}
	if f.Seen > 0 && now.Sub(it.LastSeen) > f.Seen {
		return false
	}
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		if n, err := strconv.ParseInt(strings.TrimPrefix(q, "#"), 10, 64); err == nil && n == it.ID {
			return true
		}
		hay := strings.ToLower(strings.Join([]string{it.RuleTitle, it.Rule, it.EntityLabel, it.Message, it.Assignee, it.Detection,
			strings.Join(it.Tags, " "), strings.Join(it.Attack, " "), StatusText(it.Status), it.Severity}, " "))
		for _, w := range strings.Fields(q) {
			if !strings.Contains(hay, w) {
				return false
			}
		}
	}
	return true
}

// Query filters, sorts and pages the items, and counts the facets.
func Query(all []Item, f Filter, sortBy string, offset, limit int, now time.Time) Page {
	p := Page{Facets: map[string][]FacetValue{}}
	var rows []Item
	for i := range all {
		it := &all[i]
		if it.Open() {
			p.Open++
			if it.SnoozedAt(now) {
				p.Snoozed++
			}
			if it.Assignee == "" {
				p.Unassigned++
			}
		}
		if f.match(it, now, "") {
			rows = append(rows, *it)
		}
	}
	sortItems(rows, sortBy)
	p.Total = len(rows)
	if offset > len(rows) {
		offset = len(rows)
	}
	end := len(rows)
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	p.Items = make([]Item, 0, end-offset)
	for _, it := range rows[offset:end] {
		p.Items = append(p.Items, it.Summary())
	}
	// Each facet counts under every condition but its own, so picking a
	// second value shows what it would add.
	count := func(dim string, key func(it *Item) []string) map[string]int {
		m := map[string]int{}
		for i := range all {
			if f.match(&all[i], now, dim) {
				for _, k := range key(&all[i]) {
					m[k]++
				}
			}
		}
		return m
	}
	ordered := func(m map[string]int, order []string, limit int) []FacetValue {
		out := []FacetValue{}
		for _, v := range order {
			out = append(out, FacetValue{Value: v, Count: m[v]})
			delete(m, v)
		}
		rest := make([]FacetValue, 0, len(m))
		for v, n := range m {
			rest = append(rest, FacetValue{Value: v, Count: n})
		}
		sort.Slice(rest, func(i, j int) bool {
			if rest[i].Count != rest[j].Count {
				return rest[i].Count > rest[j].Count
			}
			return rest[i].Value < rest[j].Value
		})
		if limit > 0 && len(rest) > limit {
			rest = rest[:limit]
		}
		return append(out, rest...)
	}
	sm := count("status", func(it *Item) []string { return []string{it.Status} })
	for _, s := range Statuses {
		if !Closed(s) {
			sm["open"] += sm[s]
		} else {
			sm["closed"] += sm[s]
		}
	}
	p.Facets["status"] = ordered(sm, append([]string{"open"}, append(slices.Clone(Statuses), "closed")...), 0)
	sev := slices.Clone(Severities)
	slices.Reverse(sev)
	p.Facets["severity"] = ordered(count("severity", func(it *Item) []string { return []string{it.Severity} }), sev, 0)
	p.Facets["assignee"] = ordered(count("assignee", func(it *Item) []string { return []string{it.Assignee} }), []string{""}, 30)
	p.Facets["source"] = ordered(count("source", func(it *Item) []string { return []string{it.Source} }), nil, 0)
	titles := map[string]string{}
	for i := range all {
		titles[all[i].Rule] = all[i].RuleTitle
	}
	rules := ordered(count("rule", func(it *Item) []string { return []string{it.Rule} }), nil, 20)
	for i := range rules {
		rules[i].Label = titles[rules[i].Value]
	}
	p.Facets["rule"] = rules
	p.Facets["tag"] = ordered(count("tag", func(it *Item) []string { return it.Tags }), nil, 20)
	snz := count("snoozed", func(it *Item) []string {
		if it.SnoozedAt(now) {
			return []string{"only"}
		}
		return []string{"hide"}
	})
	p.Facets["snoozed"] = []FacetValue{{Value: "only", Count: snz["only"]}}
	return p
}

func sortItems(rows []Item, by string) {
	less := func(a, b *Item) bool { return a.LastSeen.After(b.LastSeen) }
	switch by {
	case "first_seen":
		less = func(a, b *Item) bool { return a.FirstSeen.After(b.FirstSeen) }
	case "oldest":
		less = func(a, b *Item) bool { return a.FirstSeen.Before(b.FirstSeen) }
	case "count":
		less = func(a, b *Item) bool { return a.Count > b.Count }
	case "severity":
		less = func(a, b *Item) bool { return SeverityRank(a.Severity) > SeverityRank(b.Severity) }
	case "priority", "":
		// Open first, then severity, then new before in progress, then
		// the latest firing.
		less = func(a, b *Item) bool {
			if a.Open() != b.Open() {
				return a.Open()
			}
			if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
				return ra > rb
			}
			if (a.Status == StatusNew) != (b.Status == StatusNew) {
				return a.Status == StatusNew
			}
			return a.LastSeen.After(b.LastSeen)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if less(&rows[i], &rows[j]) {
			return true
		}
		if less(&rows[j], &rows[i]) {
			return false
		}
		return rows[i].ID > rows[j].ID
	})
}

// ParseSeen reads a "seen within" such as 24h, 7d or 30m.
func ParseSeen(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 3650 {
			return 0, fmt.Errorf("seen %q: a number of days, hours or minutes such as 7d, 24h, 30m", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("seen %q: a number of days, hours or minutes such as 7d, 24h, 30m", s)
	}
	return d, nil
}
