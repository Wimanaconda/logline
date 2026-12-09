// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"regexp"
	"strings"
	"sync"

	"github.com/Wimanaconda/logline/internal/spl"
)

// The detection becomes search terms where search terms can say it,
// since the planner pushes them to ClickHouse in the forms the events
// table's indexes serve; the rest goes to a where clause. At the top,
// an and of parts splits: the parts search terms can say stay in the
// search, the others go to where. Anything else that holds a part
// search terms cannot say goes to where whole (D317-3).

// split renders the expression as search terms and a where expression.
func (c *converter) split(e expr) (search, where string) {
	if searchable(e) {
		return renderSearch(e, true), ""
	}
	if a, ok := e.(andE); ok {
		var s, w []string
		for _, x := range a.xs {
			if searchable(x) {
				s = append(s, renderSearch(x, true))
			} else {
				w = append(w, renderWhere(x, false, len(a.xs) > 1))
			}
		}
		return strings.Join(s, " "), strings.Join(w, " AND ")
	}
	return "", renderWhere(e, false, false)
}

// searchable says search terms can say the expression exactly.
func searchable(e expr) bool {
	switch x := e.(type) {
	case andE:
		for _, y := range x.xs {
			if !searchable(y) {
				return false
			}
		}
		return true
	case orE:
		for _, y := range x.xs {
			if !searchable(y) {
				return false
			}
		}
		return true
	case notE:
		return searchable(x.x)
	case leaf:
		if x.field != "" && !searchField(x.field) {
			return false
		}
		switch x.kind {
		case kExists, kCmp:
			return x.field != ""
		case kMatch:
			if x.cased || hasWild(x.pat, '?') {
				return false
			}
			for _, s := range x.pat {
				if s.wild == 0 && strings.Contains(s.lit, "*") {
					return false // a literal * would read as a wildcard
				}
			}
			return true
		}
	}
	return false
}

var (
	searchFieldMu    sync.Mutex
	searchFieldCache = map[string]bool{}
)

// searchField says a field name reads back as itself in search terms
// (`name="x"`), which a name with characters the search language takes
// for something else does not.
func searchField(name string) bool {
	searchFieldMu.Lock()
	defer searchFieldMu.Unlock()
	if ok, seen := searchFieldCache[name]; seen {
		return ok
	}
	ok := false
	if p, err := spl.Parse(name + `="x"`); err == nil && len(p.Commands) == 1 {
		if sc, isSearch := p.Commands[0].(*spl.SearchCmd); isSearch {
			if cmp, isCmp := sc.Expr.(*spl.CmpExpr); isCmp && cmp.Field == name && cmp.Op == "=" && cmp.Value == "x" {
				ok = true
			}
		}
	}
	if len(searchFieldCache) < 10000 {
		searchFieldCache[name] = ok
	}
	return ok
}

// renderSearch writes search terms. top says the expression is the
// search's own and terms, which need no parentheses.
func renderSearch(e expr, top bool) string {
	switch x := e.(type) {
	case andE:
		parts := make([]string, len(x.xs))
		for i, y := range x.xs {
			parts[i] = renderSearch(y, false)
		}
		s := strings.Join(parts, " ")
		if top {
			return s
		}
		return "(" + s + ")"
	case orE:
		if in, ok := inList(x); ok {
			return in
		}
		parts := make([]string, len(x.xs))
		for i, y := range x.xs {
			parts[i] = renderSearch(y, false)
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	case notE:
		return "NOT " + renderSearch(x.x, false)
	case leaf:
		switch x.kind {
		case kExists:
			if x.exists {
				return x.field + "=*"
			}
			return "NOT " + x.field + "=*"
		case kCmp:
			return x.field + x.op + x.num
		}
		v := searchValue(x)
		if x.field == "" {
			return v
		}
		return x.field + "=" + v
	}
	return ""
}

// searchValue is a match leaf's value as a search literal.
func searchValue(x leaf) string {
	if x.numeric != "" {
		return x.numeric
	}
	var b strings.Builder
	for _, s := range x.pat {
		if s.wild != 0 {
			b.WriteByte('*')
		} else {
			b.WriteString(s.lit)
		}
	}
	return spl.QuoteValue(b.String())
}

// inList writes an or of three or more values of one field as IN.
func inList(o orE) (string, bool) {
	if len(o.xs) < 3 {
		return "", false
	}
	field := ""
	vals := make([]string, 0, len(o.xs))
	for _, y := range o.xs {
		l, ok := y.(leaf)
		if !ok || l.kind != kMatch || l.field == "" || (field != "" && l.field != field) {
			return "", false
		}
		field = l.field
		vals = append(vals, searchValue(l))
	}
	return field + " IN (" + strings.Join(vals, ", ") + ")", true
}

var evalIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// evalField is a field as an eval expression names it.
func evalField(f string) string {
	if f == "" {
		return "_raw"
	}
	if evalIdentRe.MatchString(f) {
		return f
	}
	return "'" + f + "'"
}

// renderWhere writes an eval expression. negated says the expression
// sits under a not, where a leaf on a missing field must read as false
// rather than null; paren says a compound result needs parentheses.
func renderWhere(e expr, negated, paren bool) string {
	wrap := func(s string, compound bool) string {
		if paren && compound {
			return "(" + s + ")"
		}
		return s
	}
	switch x := e.(type) {
	case andE:
		parts := make([]string, len(x.xs))
		for i, y := range x.xs {
			parts[i] = renderWhere(y, negated, true)
		}
		return wrap(strings.Join(parts, " AND "), true)
	case orE:
		parts := make([]string, len(x.xs))
		for i, y := range x.xs {
			parts[i] = renderWhere(y, negated, true)
		}
		return wrap(strings.Join(parts, " OR "), true)
	case notE:
		return "NOT " + renderWhere(x.x, !negated, true)
	case leaf:
		f := evalField(x.field)
		guard := func(s string) string {
			if negated && x.field != "" {
				return wrap("isnotnull("+f+") AND "+s, true)
			}
			return s
		}
		switch x.kind {
		case kExists:
			if x.exists {
				return "isnotnull(" + f + ")"
			}
			return "isnull(" + f + ")"
		case kCmp:
			return guard("tonumber(" + f + ")" + x.op + x.num)
		case kRegex:
			return guard("match(" + f + ", " + spl.QuoteValue(x.re) + ")")
		case kCIDR:
			return guard("cidrmatch(" + spl.QuoteValue(x.cidr) + ", " + f + ")")
		case kRef:
			r := evalField(x.ref)
			s := "lower(" + f + ")==lower(" + r + ")"
			if negated {
				return wrap("isnotnull("+f+") AND isnotnull("+r+") AND "+s, true)
			}
			return s
		}
		// A match: equality where there is no wildcard, else a regular
		// expression anchored at both ends (a keyword is found anywhere).
		if text, plain := plainText(x.pat); plain && x.field != "" {
			if x.cased {
				return guard(f + "==" + spl.QuoteValue(text))
			}
			if x.numeric != "" {
				return guard(f + "==" + x.numeric)
			}
			return guard("lower(" + f + ")==" + spl.QuoteValue(strings.ToLower(text)))
		}
		return guard("match(" + f + ", " + spl.QuoteValue(patternRegex(x)) + ")")
	}
	return ""
}

// patternRegex is a match leaf's value as an RE2 expression.
func patternRegex(x leaf) string {
	var b strings.Builder
	b.WriteString("(?s")
	if !x.cased {
		b.WriteString("i")
	}
	b.WriteString(")")
	if x.field != "" {
		b.WriteByte('^')
	}
	for _, s := range x.pat {
		switch s.wild {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(s.lit))
		}
	}
	if x.field != "" {
		b.WriteByte('$')
	}
	return b.String()
}
