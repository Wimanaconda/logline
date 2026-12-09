// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- eval / where ---------------------------------------------------------------

// Eval assigns each expression to its field, in order, each seeing the
// earlier ones. A comparison stores 1 or 0, as the SQL form does.
type Eval struct {
	Assigns []spl.Assign
	Env     *Env
}

func (e *Eval) Describe() string {
	parts := make([]string, len(e.Assigns))
	for i, a := range e.Assigns {
		parts[i] = a.Field + " = " + spl.FormatExpr(a.Expr)
	}
	return "eval " + strings.Join(parts, ", ")
}

func (e *Eval) Apply(t *Table) (*Table, error) {
	cols := append([]string(nil), t.Columns...)
	for _, a := range e.Assigns {
		if !hasColumn(t, a.Field) {
			cols = append(cols, a.Field)
		}
		for _, r := range t.Rows {
			v, err := e.Env.Eval(a.Expr, r)
			if err != nil {
				return nil, err
			}
			r[a.Field] = Normalize(v)
		}
		t = &Table{Columns: cols, Rows: t.Rows}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

// Where keeps the rows the expression holds for.
type Where struct {
	Expr spl.Expr
	Env  *Env
}

func (w *Where) Describe() string { return "where " + spl.FormatExpr(w.Expr) }

func (w *Where) Apply(t *Table) (*Table, error) {
	var rows []Row
	for _, r := range t.Rows {
		v, err := w.Env.Eval(w.Expr, r)
		if err != nil {
			return nil, err
		}
		if b, ok := Truth(v); ok && b {
			rows = append(rows, r)
		}
	}
	return &Table{Columns: t.Columns, Rows: rows}, nil
}

// ---- search ----------------------------------------------------------------------

// Search filters rows by a search expression: terms against _raw, field
// comparisons as the SQL form reads them (values compared without regard
// to case, wildcards, numbers as numbers when the value is one).
type Search struct{ Expr spl.SearchExpr }

func (s *Search) Describe() string {
	if s.Expr == nil {
		return "search *"
	}
	return "search " + spl.FormatSearch(s.Expr)
}

func (s *Search) Apply(t *Table) (*Table, error) {
	if s.Expr == nil {
		return t, nil
	}
	var rows []Row
	for _, r := range t.Rows {
		ok, err := searchMatch(s.Expr, r, t)
		if err != nil {
			return nil, err
		}
		if ok {
			rows = append(rows, r)
		}
	}
	return &Table{Columns: t.Columns, Rows: rows}, nil
}

func searchMatch(e spl.SearchExpr, r Row, t *Table) (bool, error) {
	switch x := e.(type) {
	case *spl.AndExpr:
		for _, term := range x.Terms {
			ok, err := searchMatch(term, r, t)
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	case *spl.OrExpr:
		for _, term := range x.Terms {
			ok, err := searchMatch(term, r, t)
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	case *spl.NotExpr:
		ok, err := searchMatch(x.X, r, t)
		return !ok, err
	case *spl.TermExpr:
		return termMatch(x, r, t)
	case *spl.CmpExpr:
		return cmpMatch(x.Field, x.Op, x.Value, r)
	case *spl.InExpr:
		for _, v := range x.Values {
			if ok, err := cmpMatch(x.Field, "=", v, r); err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	case *spl.SubsearchExpr:
		return false, errors.New("a subsearch must be resolved before the search runs")
	}
	return false, fmt.Errorf("unknown search expression %T", e)
}

func termMatch(x *spl.TermExpr, r Row, t *Table) (bool, error) {
	if !x.Quoted && x.Value == "*" {
		return true, nil
	}
	if !hasColumn(t, "_raw") {
		return false, fmt.Errorf("the term %q needs _raw, which is no longer in the results", x.Value)
	}
	raw, ok := ToString(r["_raw"])
	if !ok {
		return false, nil
	}
	raw = strings.ToLower(raw)
	value := strings.ToLower(x.Value)
	if strings.Contains(value, "*") {
		return wildcardMatch("*"+value+"*", raw), nil
	}
	if !x.Quoted && isToken(value) {
		return hasToken(raw, value), nil
	}
	return strings.Contains(raw, value), nil
}

// cmpMatch compares a field with a literal as the SQL form does: a
// missing field matches nothing; = and != without regard to case, with
// wildcards; the other comparisons numerically when the literal is a
// number, as strings otherwise.
func cmpMatch(field, op, value string, r Row) (bool, error) {
	v, ok := r[field]
	if !ok || v == nil {
		return false, nil
	}
	if mv, multi := v.([]any); multi {
		// A multivalue field matches when one of its values does; != when
		// it has values and none is equal.
		if op == "!=" {
			for _, e := range mv {
				if eq, err := cmpValue(field, "=", value, e); err != nil || eq {
					return false, err
				}
			}
			return len(mv) > 0, nil
		}
		for _, e := range mv {
			if ok, err := cmpValue(field, op, value, e); err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	}
	return cmpValue(field, op, value, v)
}

// cmpValue compares one value, the field's or one of a multivalue
// field's.
func cmpValue(field, op, value string, v any) (bool, error) {
	if v == nil {
		return false, nil
	}
	switch op {
	case "=", "!=":
		eq := false
		s, _ := ToString(v)
		switch {
		case strings.Contains(value, "*"):
			eq = wildcardMatch(strings.ToLower(value), strings.ToLower(s))
		case isNumeric(v):
			if n, err := strconv.ParseFloat(value, 64); err == nil {
				f, _ := ToNumber(v)
				eq = f == n
			} else {
				eq = s == value
			}
		default:
			eq = strings.EqualFold(s, value)
		}
		return eq == (op == "="), nil
	case "<", "<=", ">", ">=":
		if _, isTime := v.(time.Time); isTime {
			return false, fmt.Errorf("comparing %s in search is not supported; use earliest= and latest=", field)
		}
		var c int
		if n, err := strconv.ParseFloat(value, 64); err == nil {
			f, ok := ToNumber(v)
			if !ok {
				return false, nil
			}
			c = compareFloats(f, n)
		} else {
			s, _ := ToString(v)
			c = strings.Compare(s, value)
		}
		switch op {
		case "<":
			return c < 0, nil
		case "<=":
			return c <= 0, nil
		case ">":
			return c > 0, nil
		}
		return c >= 0, nil
	}
	return false, fmt.Errorf("unknown comparison %s", op)
}

func compareFloats(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// isToken reports whether a term is one token, as the SQL form decides
// it (chsql.isToken): ASCII letters and digits only, since ClickHouse
// breaks tokens at everything else, an underscore included.
func isToken(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// hasToken reports whether s contains token delimited by characters that
// are not ASCII letters or digits, as ClickHouse's hasToken reads it.
func hasToken(s, token string) bool {
	alnum := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
	}
	for from := 0; ; {
		i := strings.Index(s[from:], token)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(token)
		if (i == 0 || !alnum(s[i-1])) && (end == len(s) || !alnum(s[end])) {
			return true
		}
		from = i + 1
	}
}

// wildcardMatch matches a pattern with * wildcards against s.
func wildcardMatch(pattern, s string) bool { return globMatch(pattern, s) }

// ---- head -----------------------------------------------------------------------

// Head keeps the first N rows (N below 0: no count), and with Expr only
// those up to the first row the expression is false for (or null, unless
// Null), that row too with KeepLast.
type Head struct {
	N        int
	Expr     spl.Expr
	KeepLast bool
	Null     bool
	Env      *Env
}

func (h *Head) Describe() string {
	if h.Expr == nil {
		return fmt.Sprintf("head %d", h.N)
	}
	d := "head " + spl.FormatExpr(h.Expr)
	if h.N >= 0 {
		d = fmt.Sprintf("head %d %s", h.N, spl.FormatExpr(h.Expr))
	}
	if h.KeepLast {
		d += " keeplast"
	}
	if h.Null {
		d += " null"
	}
	return d
}

func (h *Head) Apply(t *Table) (*Table, error) {
	rows := t.Rows
	if h.Expr != nil {
		var kept []Row
		for _, r := range rows {
			v, err := h.Env.Eval(h.Expr, r)
			if err != nil {
				return nil, err
			}
			cond, ok := Truth(v)
			if !ok {
				cond = h.Null
			}
			if !cond {
				if h.KeepLast {
					kept = append(kept, r)
				}
				break
			}
			kept = append(kept, r)
		}
		rows = kept
	}
	if h.N >= 0 && len(rows) > h.N {
		rows = rows[:h.N]
	}
	return &Table{Columns: t.Columns, Rows: rows}, nil
}

// ---- dedup ----------------------------------------------------------------------

// Dedup keeps the first Count rows of each combination of the fields, in
// SortBy order when given; a row without one of the fields is left out,
// and a field no row has leaves nothing, as Splunk does.
type Dedup struct {
	Count  int
	Fields []string
	SortBy []spl.SortKey
	// KeepEmpty keeps the rows without one of the fields; KeepEvents
	// keeps every row, the duplicates with the fields emptied;
	// Consecutive only counts a row as a duplicate of the run of rows
	// with the same values before it (rows without a field do not end a
	// run), as the SQL form does.
	KeepEvents  bool
	KeepEmpty   bool
	Consecutive bool
}

func (d *Dedup) Describe() string {
	s := fmt.Sprintf("dedup %d %s", d.Count, strings.Join(d.Fields, ", "))
	for _, o := range []struct {
		on   bool
		name string
	}{{d.KeepEvents, "keepevents"}, {d.KeepEmpty, "keepempty"}, {d.Consecutive, "consecutive"}} {
		if o.on {
			s += " " + o.name + "=true"
		}
	}
	if len(d.SortBy) > 0 {
		parts := make([]string, len(d.SortBy))
		for i, k := range d.SortBy {
			sign := "+"
			if k.Desc {
				sign = "-"
			}
			parts[i] = sign + k.Field
		}
		s += " sortby " + strings.Join(parts, ", ")
	}
	return s
}

func (d *Dedup) Apply(t *Table) (*Table, error) {
	for _, f := range d.Fields {
		if !hasColumn(t, f) && !d.KeepEmpty && !d.KeepEvents {
			return &Table{Columns: t.Columns}, nil
		}
	}
	rows := t.Rows
	if len(d.SortBy) > 0 {
		rows = append([]Row(nil), rows...)
		sort.SliceStable(rows, func(i, j int) bool {
			for _, k := range d.SortBy {
				c := compareTyped(rows[i][k.Field], rows[j][k.Field])
				if c == 0 {
					continue
				}
				if k.Desc {
					return c > 0
				}
				return c < 0
			}
			return false
		})
	}
	seen := map[string]int{}
	var out []Row
	if d.KeepEvents || d.KeepEmpty || d.Consecutive {
		prev, run := "", 0
		for _, r := range rows {
			key, ok := groupKey(r, d.Fields)
			if !ok {
				if d.KeepEmpty || d.KeepEvents {
					out = append(out, r)
				}
				continue
			}
			dup := false
			if d.Consecutive {
				if run == 0 || key != prev {
					prev, run = key, 0
				}
				run++
				dup = run > d.Count
			} else {
				seen[key]++
				dup = seen[key] > d.Count
			}
			if dup && d.KeepEvents {
				for _, f := range d.Fields {
					r[f] = nil
				}
				out = append(out, r)
				continue
			}
			if !dup {
				out = append(out, r)
			}
		}
		return &Table{Columns: t.Columns, Rows: out, Events: t.Events}, nil
	}
	for _, r := range rows {
		key, ok := groupKey(r, d.Fields)
		if !ok {
			continue
		}
		if seen[key] < d.Count {
			seen[key]++
			out = append(out, r)
		}
	}
	return &Table{Columns: t.Columns, Rows: out}, nil
}

// ---- bin ------------------------------------------------------------------------

// Bin buckets a field: a number span floors numbers to a multiple of it,
// a time span truncates times to the span in UTC, as the SQL form does.
type Bin struct {
	Field string
	Span  string
	As    string
	// Env gives the search's time zone, which spans of a day or longer
	// follow.
	Env *Env
}

func (b *Bin) Describe() string {
	d := "bin " + b.Field + " span=" + b.Span
	if b.As != "" {
		d += " as " + b.As
	}
	return d
}

func (b *Bin) Apply(t *Table) (*Table, error) {
	if !hasColumn(t, b.Field) {
		return nil, fmt.Errorf("bin: field %s does not exist", b.Field)
	}
	target := b.Field
	if b.As != "" {
		target = b.As
	}
	cols := t.Columns
	if !hasColumn(t, target) {
		cols = append(append([]string{}, cols...), target)
	}
	isTime := false
	for _, r := range t.Rows {
		if _, ok := r[b.Field].(time.Time); ok {
			isTime = true
			break
		}
	}
	if n, err := strconv.ParseFloat(b.Span, 64); err == nil && !isTime {
		for _, r := range t.Rows {
			f, ok := ToNumber(r[b.Field])
			if !ok {
				r[target] = nil
				continue
			}
			r[target] = math.Floor(f/n) * n
		}
		return &Table{Columns: cols, Rows: t.Rows}, nil
	}
	sp, err := parseSpan(b.Span)
	if err != nil {
		return nil, fmt.Errorf("bin: %w", err)
	}
	if !isTime {
		return nil, fmt.Errorf("bin: a time span needs a time field, and %s is not one", b.Field)
	}
	for _, r := range t.Rows {
		ts, ok := r[b.Field].(time.Time)
		if !ok {
			r[target] = nil
			continue
		}
		r[target] = sp.bucketIn(ts, b.Env.Location())
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

// ---- rex ------------------------------------------------------------------------

var namedGroup = regexp.MustCompile(`\(\?<([A-Za-z_][A-Za-z0-9_]*)>`)

// Rex extracts the named groups of the regular expression from the field
// into fields of their names: the first match's with MaxMatch 1, else a
// multivalue of each match's (the first MaxMatch of them when above 1).
// With Sed it rewrites the field in place instead.
type Rex struct {
	Field    string
	Regex    string
	MaxMatch int
	Sed      *spl.SedExpr
}

func (x *Rex) Describe() string {
	if x.Sed != nil {
		return "rex mode=sed field=" + x.Field
	}
	return fmt.Sprintf("rex field=%s max_match=%d %q", x.Field, x.MaxMatch, x.Regex)
}

func (x *Rex) Apply(t *Table) (*Table, error) {
	if x.Sed != nil {
		return x.sed(t)
	}
	if !hasColumn(t, x.Field) {
		return nil, fmt.Errorf("rex: field %s does not exist", x.Field)
	}
	re, err := regexp.Compile(namedGroup.ReplaceAllString(x.Regex, "(?P<$1>"))
	if err != nil {
		return nil, fmt.Errorf("rex: %v", err)
	}
	var names []string
	var idx []int
	for i, name := range re.SubexpNames() {
		if i > 0 && name != "" {
			names = append(names, name)
			idx = append(idx, i)
		}
	}
	if len(names) == 0 {
		return nil, errors.New("rex: the regular expression has no named groups")
	}
	cols := append([]string(nil), t.Columns...)
	for _, n := range names {
		if !hasColumn(t, n) {
			cols = append(cols, n)
		}
	}
	for _, r := range t.Rows {
		s, _ := ToString(r[x.Field])
		if x.MaxMatch == 1 {
			m := re.FindStringSubmatch(s)
			for k, n := range names {
				if m == nil {
					r[n] = nil
				} else {
					r[n] = m[idx[k]]
				}
			}
			continue
		}
		limit := -1
		if x.MaxMatch > 1 {
			limit = x.MaxMatch
		}
		all := re.FindAllStringSubmatch(s, limit)
		for k, n := range names {
			vals := make([]any, 0, len(all))
			for _, m := range all {
				vals = append(vals, m[idx[k]])
			}
			r[n] = vals
		}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

// sed rewrites the field: s/// substitutes the first match, or every one
// with g, with \1 to \9 standing for groups; y/// transliterates. A
// missing value stays missing.
func (x *Rex) sed(t *Table) (*Table, error) {
	if !hasColumn(t, x.Field) {
		return t, nil
	}
	sed := x.Sed
	var re *regexp.Regexp
	var repl string
	if sed.Op == 's' {
		pattern := namedGroup.ReplaceAllString(sed.Regex, "(?P<$1>")
		if sed.Fold {
			pattern = "(?i)" + pattern
		}
		var err error
		if re, err = regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("rex mode=sed: %v", err)
		}
		repl = sedReplacement(sed.Replacement)
	}
	from, to := []rune(sed.Regex), []rune(sed.Replacement)
	for _, r := range t.Rows {
		if r[x.Field] == nil {
			continue
		}
		s, _ := ToString(r[x.Field])
		if sed.Op == 'y' {
			s = strings.Map(func(c rune) rune {
				for i, f := range from {
					if f == c {
						return to[i]
					}
				}
				return c
			}, s)
		} else if sed.Global {
			s = re.ReplaceAllString(s, repl)
		} else if m := re.FindStringSubmatchIndex(s); m != nil {
			s = s[:m[0]] + string(re.ExpandString(nil, repl, s, m)) + s[m[1]:]
		}
		r[x.Field] = s
	}
	return t, nil
}

// sedReplacement turns a sed replacement, where \N is a group and & is
// literal, into Go's form, where ${N} is a group and $ must be doubled.
func sedReplacement(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '$':
			out.WriteString("$$")
		case c == '\\' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			out.WriteString("${" + string(s[i+1]) + "}")
			i++
		case c == '\\' && i+1 < len(s):
			out.WriteByte(s[i+1])
			i++
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}
