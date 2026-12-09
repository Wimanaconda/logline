// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// ---- lookup definitions (docs/LOOKUPS.md, "Definitions") ----------------------

// Match types a field of a definition may have.
const (
	MatchWildcard = "WILDCARD" // the table's values hold * wildcards
	MatchCIDR     = "CIDR"     // the table's values are networks (10.0.0.0/8) or addresses
)

// MaxMatchesLimit is the most max_matches may be.
const MaxMatchesLimit = 1000

// Definition is how `lookup` matches a table: what Splunk keeps in a
// lookup definition, kept here with the table. The zero value is the
// plain lookup: exact, case-sensitive keys, the first matching row.
type Definition struct {
	// CaseInsensitive compares the key fields without regard to case.
	CaseInsensitive bool `json:"case_insensitive,omitempty"`
	// Match gives some fields a match type other than exact: WILDCARD or
	// CIDR, by field name.
	Match map[string]string `json:"match_type,omitempty"`
	// MaxMatches is how many matching rows give values, 1 (the default,
	// as 0) to MaxMatchesLimit; with more than one, an output field takes
	// every matching row's value, a multivalue field.
	MaxMatches int `json:"max_matches,omitempty"`
	// MinMatches and DefaultMatch: when fewer than MinMatches rows match,
	// the outputs take DefaultMatch for each one missing.
	MinMatches   int    `json:"min_matches,omitempty"`
	DefaultMatch string `json:"default_match,omitempty"`
	// TimeField makes the lookup time-based: a row matches an event only
	// when the row's time (TimeField read with TimeFormat, a strptime
	// format; epoch seconds when empty) is at or before the event's _time,
	// by at least MinOffsetSecs and at most MaxOffsetSecs (0: no bound);
	// the closest rows first.
	TimeField     string `json:"time_field,omitempty"`
	TimeFormat    string `json:"time_format,omitempty"`
	MinOffsetSecs int64  `json:"min_offset_secs,omitempty"`
	MaxOffsetSecs int64  `json:"max_offset_secs,omitempty"`
}

// IsZero says whether the definition is the plain lookup.
func (d *Definition) IsZero() bool {
	return d == nil || (!d.CaseInsensitive && len(d.Match) == 0 && d.MaxMatches <= 1 && d.MinMatches == 0 &&
		d.DefaultMatch == "" && d.TimeField == "" && d.TimeFormat == "" && d.MinOffsetSecs == 0 && d.MaxOffsetSecs == 0)
}

// Max is the matches that give values: MaxMatches, or 1.
func (d *Definition) Max() int {
	if d == nil || d.MaxMatches < 1 {
		return 1
	}
	return d.MaxMatches
}

// SQLable says whether `lookup` with this definition compiles to the
// ClickHouse join: exact keys (in any case), one match, and a default
// for none. The others run in the engine; the reason says why.
func (d *Definition) SQLable() (bool, string) {
	switch {
	case d == nil:
		return true, ""
	case len(d.Match) > 0:
		return false, "the lookup has wildcard or CIDR fields"
	case d.Max() > 1:
		return false, "the lookup gives more than one match"
	case d.TimeField != "":
		return false, "the lookup is time-based"
	case d.MinMatches > 1:
		return false, "the lookup's min_matches is above 1"
	}
	return true, ""
}

// Normalize checks a definition against the table's fields and puts it
// in canonical form: match types upper-case, nil when it is the plain
// lookup.
func (d *Definition) Normalize(fields []string) (*Definition, error) {
	if d == nil {
		return nil, nil
	}
	if d.MaxMatches < 0 || d.MaxMatches > MaxMatchesLimit {
		return nil, invalid("max_matches is 1 to %d", MaxMatchesLimit)
	}
	if d.IsZero() {
		return nil, nil
	}
	has := map[string]bool{}
	for _, f := range fields {
		has[f] = true
	}
	out := *d
	if len(d.Match) > 0 {
		out.Match = map[string]string{}
		for f, typ := range d.Match {
			if !has[f] {
				return nil, invalid("match_type names %s, which the lookup does not have", f)
			}
			typ = strings.ToUpper(strings.TrimSpace(typ))
			switch typ {
			case MatchWildcard, MatchCIDR:
			case "", "EXACT":
				continue
			default:
				return nil, invalid("the match type of %s is WILDCARD or CIDR, not %s", f, typ)
			}
			out.Match[f] = typ
		}
		if len(out.Match) == 0 {
			out.Match = nil
		}
	}
	if d.MaxMatches == 1 {
		out.MaxMatches = 0
	}
	if d.MinMatches < 0 || d.MinMatches > MaxMatchesLimit {
		return nil, invalid("min_matches is 0 to %d", MaxMatchesLimit)
	}
	if d.MinMatches > out.Max() {
		return nil, invalid("min_matches (%d) is more than max_matches (%d)", d.MinMatches, out.Max())
	}
	if len(d.DefaultMatch) > 1000 {
		return nil, invalid("default_match is at most 1000 characters")
	}
	if d.TimeField != "" && !has[d.TimeField] {
		return nil, invalid("time_field names %s, which the lookup does not have", d.TimeField)
	}
	if d.TimeField == "" && (d.TimeFormat != "" || d.MinOffsetSecs != 0 || d.MaxOffsetSecs != 0) {
		return nil, invalid("time_format, min_offset_secs and max_offset_secs need a time_field")
	}
	if d.MinOffsetSecs < 0 || d.MaxOffsetSecs < 0 {
		return nil, invalid("the offsets are seconds, 0 or more")
	}
	if d.MaxOffsetSecs > 0 && d.MinOffsetSecs > d.MaxOffsetSecs {
		return nil, invalid("min_offset_secs is more than max_offset_secs")
	}
	if out.IsZero() {
		return nil, nil
	}
	return &out, nil
}

// Matcher finds the rows of a table that match an event's key values
// under a definition.
type Matcher struct {
	t     *Table
	def   *Definition
	keys  []int    // the key fields' columns
	kinds []string // "", WILDCARD or CIDR per key
	exact []int    // the keys matched exactly, by position in keys
	index map[string][]int
	nets  map[int][]netip.Prefix // per row, the CIDR keys' networks
	times []float64              // per row, the time; NaN-like -1 when unreadable
	timed bool
}

// NewMatcher prepares a table for matching on the key fields. parseTime
// reads the time field of a time-based definition (value, format) into
// epoch seconds.
func NewMatcher(t *Table, def *Definition, keys []string, parseTime func(string, string) (float64, bool)) (*Matcher, error) {
	m := &Matcher{t: t, def: def, index: map[string][]int{}}
	for i, k := range keys {
		pos := t.Col(k)
		if pos < 0 {
			return nil, fmt.Errorf("lookup %s has no field %s", t.Name, k)
		}
		m.keys = append(m.keys, pos)
		kind := ""
		if def != nil {
			kind = def.Match[k]
		}
		m.kinds = append(m.kinds, kind)
		if kind == "" {
			m.exact = append(m.exact, i)
		}
	}
	if def != nil && def.TimeField != "" {
		pos := t.Col(def.TimeField)
		if pos < 0 {
			return nil, fmt.Errorf("lookup %s has no field %s", t.Name, def.TimeField)
		}
		m.timed = true
		m.times = make([]float64, len(t.Rows))
		for i, r := range t.Rows {
			m.times[i] = -1
			if parseTime != nil {
				if v, ok := parseTime(r[pos], def.TimeFormat); ok {
					m.times[i] = v
				}
			}
		}
	}
	for i, r := range t.Rows {
		parts := make([]string, len(m.exact))
		for j, ki := range m.exact {
			parts[j] = m.fold(r[m.keys[ki]])
		}
		k := Key(parts)
		m.index[k] = append(m.index[k], i)
		for ki, kind := range m.kinds {
			if kind != MatchCIDR {
				continue
			}
			if m.nets == nil {
				m.nets = map[int][]netip.Prefix{}
			}
			if len(m.nets[i]) == 0 {
				m.nets[i] = make([]netip.Prefix, len(m.keys))
			}
			m.nets[i][ki] = parseNet(r[m.keys[ki]])
		}
	}
	return m, nil
}

func (m *Matcher) fold(s string) string {
	if m.def != nil && m.def.CaseInsensitive {
		return strings.ToLower(s)
	}
	return s
}

func parseNet(s string) netip.Prefix {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen())
	}
	return netip.Prefix{}
}

// Match returns the rows that match the event's key values (in the key
// fields' order) at the event's time (epoch seconds; used only by a
// time-based definition), at most the definition's Max, in the table's
// order, or the closest in time first.
func (m *Matcher) Match(vals []string, at float64) [][]string {
	parts := make([]string, len(m.exact))
	for j, ki := range m.exact {
		parts[j] = m.fold(vals[ki])
	}
	cands := m.index[Key(parts)]
	var hits []int
	for _, i := range cands {
		if m.others(i, vals) && m.inTime(i, at) {
			hits = append(hits, i)
		}
	}
	if m.timed {
		sort.SliceStable(hits, func(a, b int) bool { return m.times[hits[a]] > m.times[hits[b]] })
	}
	if max := m.def.Max(); len(hits) > max {
		hits = hits[:max]
	}
	out := make([][]string, len(hits))
	for i, h := range hits {
		out[i] = m.t.Rows[h]
	}
	return out
}

// others checks the wildcard and CIDR keys of row i.
func (m *Matcher) others(i int, vals []string) bool {
	for ki, kind := range m.kinds {
		switch kind {
		case MatchWildcard:
			pat := m.fold(m.t.Rows[i][m.keys[ki]])
			if !wildcard(pat, m.fold(vals[ki])) {
				return false
			}
		case MatchCIDR:
			p := m.nets[i][ki]
			a, err := netip.ParseAddr(strings.TrimSpace(vals[ki]))
			if !p.IsValid() || err != nil || !p.Contains(a.Unmap()) {
				return false
			}
		}
	}
	return true
}

func (m *Matcher) inTime(i int, at float64) bool {
	if !m.timed {
		return true
	}
	rt := m.times[i]
	if rt < 0 {
		return false
	}
	off := at - rt
	if off < float64(m.def.MinOffsetSecs) {
		return false
	}
	return m.def.MaxOffsetSecs == 0 || off <= float64(m.def.MaxOffsetSecs)
}

// wildcard matches s against a pattern whose * stands for any run of
// characters; nothing else is special.
func wildcard(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && p[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
