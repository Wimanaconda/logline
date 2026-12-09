// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Options are what a conversion reads besides the rule.
type Options struct {
	// Table maps logsources to events and field names.
	Table Table
	// Fields are the rule's own field renames, applied before the
	// table row's.
	Fields map[string]string
	// Index is the index scope: index names or patterns separated by
	// commas; empty is every ordinary index (index=*).
	Index string
}

// Result is a rule's search, or why there is none.
type Result struct {
	// Query is the whole search: the index scope, the logsource's
	// terms, the detection's terms, and a where clause when the
	// detection needs one. Empty when the rule is refused.
	Query string `json:"query,omitempty"`
	// Mapping is the logsource row the search used, in words.
	Mapping string `json:"mapping,omitempty"`
	// Problems say, in words, why the rule cannot run here. A rule with
	// a problem is never converted in part.
	Problems []string `json:"problems,omitempty"`
	// Fields are the event fields the search reads.
	Fields []string `json:"fields,omitempty"`

	// For a correlation rule (correlation.go): Events is the search for
	// the events the rules it names match, which a firing links to;
	// Test is Query without the schedule's slice, every window over the
	// range searched, for a test against recent data; GroupBy are the
	// fields a firing is grouped by, and Metric the field holding the
	// count that crossed the threshold.
	Events  string   `json:"events,omitempty"`
	Test    string   `json:"test,omitempty"`
	GroupBy []string `json:"group_by,omitempty"`
	Metric  string   `json:"metric,omitempty"`
}

// MaxQuery is the longest search a rule converts to (a saved search's
// limit).
const MaxQuery = 20000

// compiled is a rule's detection made one expression, with the
// converter that read its fields and the index scope's search terms.
type compiled struct {
	c     *converter
	root  expr
	scope string
	res   Result
}

// compile reads a rule's logsource, index scope, identifiers and
// condition into one expression; the result's Problems say why it
// cannot be, and Mapping which logsource row it reads.
func compile(r *Rule, o Options) compiled {
	c := &converter{o: o, fields: map[string]bool{}}
	res := Result{}
	if r.Correlation != nil || r.Detection == nil {
		res.Problems = append(res.Problems, "a correlation rule has no detection of its own")
		return compiled{c: c, res: res}
	}
	row, ok := o.Table.Find(r.Logsource)
	if !ok {
		res.Problems = append(res.Problems, fmt.Sprintf("no row of the logsource table maps %s to events; add one under Logsources on the Detections page", r.Logsource))
	} else {
		res.Mapping = row.Describe()
		c.row = row
	}
	scope, err := IndexClause(o.Index)
	if err != nil {
		res.Problems = append(res.Problems, err.Error())
	}
	idents := map[string]expr{}
	var names []string
	for _, k := range r.Detection.Keys {
		if k == "condition" || k == "timeframe" {
			continue
		}
		e, err := c.identifier(k, r.Detection.Values[k])
		if err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: %v", k, err))
			// Kept as a placeholder, so the condition still reads and
			// does not report the identifier a second time.
			e = badE{}
		}
		idents[k] = e
		names = append(names, k)
	}
	if _, ok := r.Detection.Get("timeframe"); ok {
		res.Problems = append(res.Problems, "timeframe: a time window for an aggregation in the condition; write the count as a correlation rule (type event_count) over this rule instead")
	}
	var conds []expr
	for _, text := range r.Conditions {
		e, err := parseCondition(text, idents, names)
		if err != nil {
			res.Problems = append(res.Problems, "condition: "+err.Error())
			continue
		}
		conds = append(conds, e)
	}
	if len(res.Problems) > 0 {
		return compiled{c: c, res: res}
	}
	var root expr
	if len(conds) == 1 {
		root = conds[0]
	} else {
		root = orE{conds}
	}
	return compiled{c: c, root: simplify(root), scope: scope, res: res}
}

// Convert converts a rule's detection to a search.
func Convert(r *Rule, o Options) Result {
	cp := compile(r, o)
	res := cp.res
	if len(res.Problems) > 0 {
		return res
	}
	search, where := cp.terms()
	q := search
	if where != "" {
		q += " | where " + where
	}
	if len(q) > MaxQuery {
		res.Problems = append(res.Problems, fmt.Sprintf("the search would be %d characters, more than the %d a saved search holds", len(q), MaxQuery))
		return res
	}
	if _, err := spl.Parse(q); err != nil {
		res.Problems = append(res.Problems, fmt.Sprintf("the converted search does not parse (%v); this is a converter bug, please report the rule", err))
		return res
	}
	res.Query = q
	res.Fields = cp.fieldsRead()
	return res
}

// terms is the compiled rule's search terms (the index scope, the
// logsource row's terms and what of the detection search terms can say)
// and the where expression for the rest, "" when there is none.
func (cp compiled) terms() (search, where string) {
	s, where := cp.c.split(cp.root)
	parts := []string{cp.scope}
	if row := strings.TrimSpace(cp.c.row.Search); row != "" {
		if strings.Contains(row, " OR ") {
			row = "(" + row + ")"
		}
		parts = append(parts, row)
	}
	if s != "" {
		parts = append(parts, s)
	}
	return strings.Join(parts, " "), where
}

// fieldsRead is the event fields the compiled rule reads, sorted.
func (cp compiled) fieldsRead() []string {
	var out []string
	for f := range cp.c.fields {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

var indexNameRe = regexp.MustCompile(`^[a-z0-9_*][a-z0-9_*.-]{0,63}$`)

// indexNames is an index scope's names and patterns, lower-cased, each
// once; none is every ordinary index.
func indexNames(scope string) ([]string, error) {
	var names []string
	for _, n := range strings.Split(scope, ",") {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if !indexNameRe.MatchString(n) {
			return nil, fmt.Errorf("index scope %q: index names or patterns (web, app-*), separated by commas", n)
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if len(names) > 20 {
		return nil, fmt.Errorf("index scope: at most 20 names")
	}
	return names, nil
}

// IndexClause is the search terms of an index scope: "" is index=*,
// "web, app-*" is (index=web OR index=app-*).
func IndexClause(scope string) (string, error) {
	names, err := indexNames(scope)
	if err != nil {
		return "", err
	}
	switch len(names) {
	case 0:
		return "index=*", nil
	case 1:
		return "index=" + names[0], nil
	}
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = "index=" + n
	}
	return "(" + strings.Join(parts, " OR ") + ")", nil
}

// ---- the expression ---------------------------------------------------------

type expr interface{}

type andE struct{ xs []expr }
type orE struct{ xs []expr }
type notE struct{ x expr }

// badE stands for a search identifier that did not convert.
type badE struct{}

type leafKind int

const (
	kMatch  leafKind = iota // a value, perhaps with wildcards
	kRegex                  // a regular expression
	kCIDR                   // an address in a network
	kExists                 // the field is there, or not
	kCmp                    // a numeric comparison
	kRef                    // equal to another field
)

type leaf struct {
	kind    leafKind
	field   string // the event field; "" is the whole event (_raw), a keyword
	pat     []seg
	cased   bool
	numeric string // a plain number, written as is
	re      string
	cidr    string
	exists  bool
	op, num string
	ref     string
}

// seg is a piece of a value: literal text, or a wildcard (* or ?).
type seg struct {
	lit  string
	wild byte
}

// parseValue reads a Sigma string: * and ? are wildcards, \* \? and \\
// are the characters themselves, and any other backslash is a backslash.
func parseValue(s string) []seg {
	var out []seg
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			out = append(out, seg{lit: b.String()})
			b.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			b.WriteByte(s[i+1])
			i++
		case c == '*' || c == '?':
			flush()
			out = append(out, seg{wild: c})
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return out
}

func plainText(p []seg) (string, bool) {
	var b strings.Builder
	for _, s := range p {
		if s.wild != 0 {
			return "", false
		}
		b.WriteString(s.lit)
	}
	return b.String(), true
}

func hasWild(p []seg, w byte) bool {
	for _, s := range p {
		if s.wild == w {
			return true
		}
	}
	return false
}

// ---- the detection's identifiers ----------------------------------------------

type converter struct {
	o      Options
	row    Mapping
	fields map[string]bool
}

func (c *converter) field(name string) (string, error) {
	f := name
	if v, ok := c.o.Fields[name]; ok && v != "" {
		f = v
	} else if v, ok := c.row.Fields[name]; ok && v != "" {
		f = v
	}
	if !FieldNameRe.MatchString(f) {
		return "", fmt.Errorf("field %q: not a field name this engine reads", f)
	}
	c.fields[f] = true
	return f, nil
}

// identifier converts one search identifier: a map is all of its
// entries, a list of maps any of them, a list of values any keyword.
func (c *converter) identifier(name string, v any) (expr, error) {
	switch x := v.(type) {
	case *Map:
		return c.selection(x)
	case []any:
		if len(x) == 0 {
			return nil, fmt.Errorf("an empty list")
		}
		maps, scalars := 0, 0
		for _, e := range x {
			if _, ok := e.(*Map); ok {
				maps++
			} else if _, ok := e.([]any); !ok {
				scalars++
			}
		}
		switch {
		case maps == len(x):
			var or []expr
			for _, e := range x {
				s, err := c.selection(e.(*Map))
				if err != nil {
					return nil, err
				}
				or = append(or, s)
			}
			return orE{or}, nil
		case scalars == len(x):
			return c.values("", nil, x)
		}
		return nil, fmt.Errorf("a list that mixes values and mappings")
	case nil:
		return nil, fmt.Errorf("empty")
	default:
		return c.values("", nil, []any{x})
	}
}

// selection is a map: every field condition holds.
func (c *converter) selection(m *Map) (expr, error) {
	if len(m.Keys) == 0 {
		return nil, fmt.Errorf("an empty selection")
	}
	var and []expr
	for _, k := range m.Keys {
		parts := strings.Split(k, "|")
		name := strings.TrimSpace(parts[0])
		mods := parts[1:]
		v := m.Values[k]
		var vals []any
		switch x := v.(type) {
		case []any:
			if len(x) == 0 {
				return nil, fmt.Errorf("%s: an empty list of values", k)
			}
			for _, e := range x {
				switch e.(type) {
				case *Map, []any:
					return nil, fmt.Errorf("%s: a nested list or mapping as a value", k)
				}
			}
			vals = x
		case *Map:
			return nil, fmt.Errorf("%s: a mapping as a value", k)
		default:
			vals = []any{x}
		}
		e, err := c.values(name, mods, vals)
		if err != nil {
			if name == "" {
				return nil, err
			}
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		and = append(and, e)
	}
	if len(and) == 1 {
		return and[0], nil
	}
	return andE{and}, nil
}

var knownMods = []string{"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "base64", "base64offset",
	"wide", "utf16le", "utf16be", "utf16", "windash", "exists", "gt", "gte", "lt", "lte", "fieldref", "cased"}

// values converts one field's values with its modifiers; name "" is a
// keyword search over the whole event.
func (c *converter) values(name string, mods []string, vals []any) (expr, error) {
	for i, m := range mods {
		mods[i] = strings.ToLower(strings.TrimSpace(m))
		switch mods[i] {
		case "expand":
			return nil, fmt.Errorf("the expand modifier needs placeholder values this engine does not have")
		case "":
			return nil, fmt.Errorf("an empty modifier")
		}
		if !slices.Contains(knownMods, mods[i]) {
			return nil, fmt.Errorf("the modifier %q is not supported", mods[i])
		}
	}
	has := func(m string) bool { return slices.Contains(mods, m) }
	field := ""
	if name != "" {
		f, err := c.field(name)
		if err != nil {
			return nil, err
		}
		field = f
	}
	kinds := 0
	for _, m := range []string{"re", "cidr", "exists", "gt", "gte", "lt", "lte", "fieldref"} {
		if has(m) {
			kinds++
		}
	}
	if kinds > 1 {
		return nil, fmt.Errorf("modifiers that cannot go together: %s", strings.Join(mods, ", "))
	}
	all := has("all")
	combine := func(xs []expr) expr {
		if len(xs) == 1 {
			return xs[0]
		}
		if all {
			return andE{xs}
		}
		return orE{xs}
	}
	onlyWith := func(main string, allowed ...string) error {
		for _, m := range mods {
			if m != main && !slices.Contains(allowed, m) {
				return fmt.Errorf("the %s modifier does not go with %s", main, m)
			}
		}
		return nil
	}
	var out []expr
	switch {
	case has("re"):
		if err := onlyWith("re", "i", "m", "s", "all"); err != nil {
			return nil, err
		}
		flags := ""
		for _, f := range []string{"i", "m", "s"} {
			if has(f) {
				flags += f
			}
		}
		for _, v := range vals {
			s, ok := v.(string)
			if !ok {
				if n, isNum := v.(Num); isNum {
					s = string(n)
				} else {
					return nil, fmt.Errorf("a regular expression is text")
				}
			}
			if _, err := regexp.Compile(s); err != nil {
				return nil, fmt.Errorf("the regular expression %q is not RE2 syntax (lookarounds and backreferences are not available): %v", s, err)
			}
			if flags != "" {
				s = "(?" + flags + ")" + s
			}
			out = append(out, leaf{kind: kRegex, field: field, re: s})
		}
		return combine(out), nil
	case has("i") || has("m") || has("s"):
		return nil, fmt.Errorf("the i, m and s modifiers go with re")
	case has("cidr"):
		if err := onlyWith("cidr", "all"); err != nil {
			return nil, err
		}
		if field == "" {
			return nil, fmt.Errorf("cidr needs a field")
		}
		for _, v := range vals {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("a network (10.0.0.0/8) is text")
			}
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				a, aerr := netip.ParseAddr(strings.TrimSpace(s))
				if aerr != nil {
					return nil, fmt.Errorf("%q is not a network such as 10.0.0.0/8", s)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			out = append(out, leaf{kind: kCIDR, field: field, cidr: p.Masked().String()})
		}
		return combine(out), nil
	case has("exists"):
		if err := onlyWith("exists"); err != nil {
			return nil, err
		}
		if field == "" || len(vals) != 1 {
			return nil, fmt.Errorf("exists takes a field and true or false")
		}
		b, ok := vals[0].(bool)
		if !ok {
			return nil, fmt.Errorf("exists takes true or false")
		}
		return leaf{kind: kExists, field: field, exists: b}, nil
	case has("gt") || has("gte") || has("lt") || has("lte"):
		op, opMod := "", ""
		for m, o := range map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="} {
			if has(m) {
				op, opMod = o, m
			}
		}
		if err := onlyWith(opMod, "all"); err != nil {
			return nil, err
		}
		if field == "" {
			return nil, fmt.Errorf("%s needs a field", opMod)
		}
		for _, v := range vals {
			n, ok := v.(Num)
			if !ok {
				return nil, fmt.Errorf("%s compares with a number", opMod)
			}
			out = append(out, leaf{kind: kCmp, field: field, op: op, num: string(n)})
		}
		return combine(out), nil
	case has("fieldref"):
		if err := onlyWith("fieldref", "all"); err != nil {
			return nil, fmt.Errorf("%v (fieldref is supported for equality only)", err)
		}
		if field == "" {
			return nil, fmt.Errorf("fieldref needs a field")
		}
		for _, v := range vals {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("fieldref names a field")
			}
			ref, err := c.field(strings.TrimSpace(s))
			if err != nil {
				return nil, err
			}
			out = append(out, leaf{kind: kRef, field: field, ref: ref})
		}
		return combine(out), nil
	}
	// A value match, through the transforms in the order written.
	cased := has("cased")
	for _, v := range vals {
		if v == nil {
			if len(mods) > 0 {
				return nil, fmt.Errorf("null with a modifier")
			}
			if field == "" {
				return nil, fmt.Errorf("a keyword cannot be null")
			}
			out = append(out, leaf{kind: kExists, field: field, exists: false})
			continue
		}
		var text string
		numeric := ""
		switch x := v.(type) {
		case string:
			text = x
		case Num:
			text, numeric = string(x), string(x)
		case bool:
			text = fmt.Sprint(x)
		default:
			return nil, fmt.Errorf("a value of an unexpected kind")
		}
		variants := [][]seg{parseValue(text)}
		var encode func(string) []byte
		for _, m := range mods {
			switch m {
			case "all", "cased":
				continue
			}
			numeric = ""
			switch m {
			case "wide", "utf16le":
				encode = utf16le
			case "utf16be":
				encode = utf16be
			case "utf16":
				encode = func(s string) []byte { return append([]byte{0xff, 0xfe}, utf16le(s)...) }
			case "base64", "base64offset":
				var next [][]seg
				for _, p := range variants {
					s, ok := plainText(p)
					if !ok {
						return nil, fmt.Errorf("%s of a value with wildcards", m)
					}
					b := []byte(s)
					if encode != nil {
						b = encode(s)
					}
					if m == "base64" {
						next = append(next, []seg{{lit: base64.StdEncoding.EncodeToString(b)}})
						continue
					}
					if !has("contains") {
						return nil, fmt.Errorf("base64offset finds a value inside another; it goes with contains")
					}
					for _, frag := range base64Offsets(b) {
						next = append(next, []seg{{lit: frag}})
					}
				}
				variants, encode = next, nil
			case "windash":
				var next [][]seg
				for _, p := range variants {
					next = append(next, windash(p)...)
				}
				variants = next
			case "contains", "startswith", "endswith":
				for i, p := range variants {
					if (m == "contains" || m == "endswith") && (len(p) == 0 || p[0].wild != '*') {
						p = append([]seg{{wild: '*'}}, p...)
					}
					if (m == "contains" || m == "startswith") && (len(p) == 0 || p[len(p)-1].wild != '*') {
						p = append(p, seg{wild: '*'})
					}
					variants[i] = p
				}
			}
		}
		if encode != nil {
			return nil, fmt.Errorf("an encoding modifier (wide, utf16) goes before base64 or base64offset")
		}
		var alts []expr
		seen := map[string]bool{}
		for _, p := range variants {
			key := fmt.Sprint(p)
			if seen[key] {
				continue
			}
			seen[key] = true
			if field == "" && len(p) == 0 {
				return nil, fmt.Errorf("an empty keyword")
			}
			alts = append(alts, leaf{kind: kMatch, field: field, pat: p, cased: cased, numeric: numeric})
		}
		if len(alts) == 1 {
			out = append(out, alts[0])
		} else {
			out = append(out, orE{alts})
		}
	}
	return combine(out), nil
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, x := range u {
		binary.LittleEndian.PutUint16(b[2*i:], x)
	}
	return b
}

func utf16be(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, x := range u {
		binary.BigEndian.PutUint16(b[2*i:], x)
	}
	return b
}

// base64Offsets are the three forms a value takes inside base64 text,
// for the three positions it can start at in a group of three bytes:
// the encoding of the value behind 0, 1 and 2 bytes, less the characters
// that depend on the bytes around it.
func base64Offsets(b []byte) []string {
	starts := []int{0, 2, 3}
	var out []string
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, i), b...))
		end := len(enc)
		switch (len(b) + i) % 3 {
		case 1:
			end -= 3
		case 2:
			end -= 2
		}
		if starts[i] < end {
			out = append(out, enc[starts[i]:end])
		}
	}
	return out
}

// dashes are what windash puts in place of a dash or slash that starts
// a word: the forms a Windows command line accepts for an option.
var dashes = []string{"-", "/", "–", "—", "―"}

// windash gives the value with each option character (a - or / at the
// start of a word) written each of the ways Windows reads it.
func windash(p []seg) [][]seg {
	at := func(s string, i int, prevSpace bool) bool {
		return (s[i] == '-' || s[i] == '/') && (prevSpace || (i > 0 && (s[i-1] == ' ' || s[i-1] == '\t')))
	}
	found := false
	for k, s := range p {
		if s.wild != 0 {
			continue
		}
		start := k == 0 || p[k-1].wild != 0
		for i := 0; i < len(s.lit); i++ {
			if at(s.lit, i, i == 0 && start) {
				found = true
			}
		}
	}
	if !found {
		return [][]seg{p}
	}
	var out [][]seg
	for _, d := range dashes {
		var q []seg
		for k, s := range p {
			if s.wild != 0 {
				q = append(q, s)
				continue
			}
			start := k == 0 || p[k-1].wild != 0
			var b strings.Builder
			for i := 0; i < len(s.lit); i++ {
				if at(s.lit, i, i == 0 && start) {
					b.WriteString(d)
				} else {
					b.WriteByte(s.lit[i])
				}
			}
			q = append(q, seg{lit: b.String()})
		}
		out = append(out, q)
	}
	return out
}

// ---- the condition -------------------------------------------------------------

type condParser struct {
	toks   []string
	i      int
	idents map[string]expr
	names  []string
}

func tokenize(s string) ([]string, error) {
	var out []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')':
			out = append(out, string(c))
			i++
		case c == '|':
			return nil, fmt.Errorf("an aggregation after | (count, min, max, near), the old form; write it as a correlation rule over this one")
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '(' && s[j] != ')' && s[j] != '|' {
				j++
			}
			out = append(out, s[i:j])
			i = j
		}
	}
	return out, nil
}

var identRe = regexp.MustCompile(`^[A-Za-z0-9_*.-]+$`)

func parseCondition(text string, idents map[string]expr, names []string) (expr, error) {
	if text == "" {
		return nil, fmt.Errorf("empty")
	}
	toks, err := tokenize(text)
	if err != nil {
		return nil, err
	}
	p := &condParser{toks: toks, idents: idents, names: names}
	e, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.toks) {
		return nil, fmt.Errorf("unexpected %q", p.toks[p.i])
	}
	return e, nil
}

func (p *condParser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *condParser) or() (expr, error) {
	x, err := p.and()
	if err != nil {
		return nil, err
	}
	xs := []expr{x}
	for strings.EqualFold(p.peek(), "or") {
		p.i++
		y, err := p.and()
		if err != nil {
			return nil, err
		}
		xs = append(xs, y)
	}
	if len(xs) == 1 {
		return x, nil
	}
	return orE{xs}, nil
}

func (p *condParser) and() (expr, error) {
	x, err := p.not()
	if err != nil {
		return nil, err
	}
	xs := []expr{x}
	for strings.EqualFold(p.peek(), "and") {
		p.i++
		y, err := p.not()
		if err != nil {
			return nil, err
		}
		xs = append(xs, y)
	}
	if len(xs) == 1 {
		return x, nil
	}
	return andE{xs}, nil
}

func (p *condParser) not() (expr, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.i++
		x, err := p.not()
		if err != nil {
			return nil, err
		}
		return notE{x}, nil
	}
	return p.primary()
}

func (p *condParser) primary() (expr, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, fmt.Errorf("it ends where a search identifier was expected")
	case t == "(":
		p.i++
		x, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("a ( without its )")
		}
		p.i++
		return x, nil
	case t == ")":
		return nil, fmt.Errorf("a ) without its (")
	case strings.EqualFold(t, "near"):
		return nil, fmt.Errorf("near is a correlation; it is not supported")
	}
	if p.i+1 < len(p.toks) && strings.EqualFold(p.toks[p.i+1], "of") {
		q := strings.ToLower(t)
		if q != "1" && q != "all" && q != "any" {
			return nil, fmt.Errorf("%q of: only 1 of, any of and all of are Sigma", t)
		}
		p.i += 2
		target := p.peek()
		if target == "" || target == "(" || target == ")" {
			return nil, fmt.Errorf("%s of what?", t)
		}
		p.i++
		var matched []string
		if strings.EqualFold(target, "them") {
			for _, n := range p.names {
				if !strings.HasPrefix(n, "_") {
					matched = append(matched, n)
				}
			}
		} else {
			if !identRe.MatchString(target) {
				return nil, fmt.Errorf("%q is not a search identifier pattern", target)
			}
			for _, n := range p.names {
				if wildMatch(target, n) {
					matched = append(matched, n)
				}
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("%s of %s matches no search identifier", t, target)
		}
		var xs []expr
		for _, n := range matched {
			xs = append(xs, p.idents[n])
		}
		if len(xs) == 1 {
			return xs[0], nil
		}
		if q == "all" {
			return andE{xs}, nil
		}
		return orE{xs}, nil
	}
	switch strings.ToLower(t) {
	case "and", "or", "of", "them":
		return nil, fmt.Errorf("%q where a search identifier was expected", t)
	}
	x, ok := p.idents[t]
	if !ok {
		if strings.Contains(t, "*") {
			return nil, fmt.Errorf("%q: a pattern goes after 1 of or all of", t)
		}
		return nil, fmt.Errorf("%q is not a search identifier of this detection", t)
	}
	p.i++
	return x, nil
}

// wildMatch matches a name against a pattern whose * is any run.
func wildMatch(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	rest := name[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(rest, part) && len(rest) >= len(part)
		}
		j := strings.Index(rest, part)
		if j < 0 {
			return false
		}
		rest = rest[j+len(part):]
	}
	return true
}

// simplify flattens nested ands and ors and drops double negations.
func simplify(e expr) expr {
	switch x := e.(type) {
	case andE:
		var out []expr
		for _, y := range x.xs {
			y = simplify(y)
			if a, ok := y.(andE); ok {
				out = append(out, a.xs...)
			} else {
				out = append(out, y)
			}
		}
		if len(out) == 1 {
			return out[0]
		}
		return andE{out}
	case orE:
		var out []expr
		for _, y := range x.xs {
			y = simplify(y)
			if o, ok := y.(orE); ok {
				out = append(out, o.xs...)
			} else {
				out = append(out, y)
			}
		}
		if len(out) == 1 {
			return out[0]
		}
		return orE{out}
	case notE:
		y := simplify(x.x)
		if n, ok := y.(notE); ok {
			return n.x
		}
		if l, ok := y.(leaf); ok && l.kind == kExists {
			l.exists = !l.exists
			return l
		}
		return notE{y}
	}
	return e
}
