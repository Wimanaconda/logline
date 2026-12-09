// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---- the third round of commands (#276; docs/COMPATIBILITY.md) -------------
//
// Most of these are small, and several are another command in disguise:
// regex is a where, strcat, rangemap, nomv, addinfo, convert and foreach
// are evals. Those carry a method that writes the command they stand
// for, so the SQL compiler and the in-process engine run one form of
// each rather than two.

// TailCmd keeps the last N results, last first.
type TailCmd struct{ N int }

func (*TailCmd) Name() string { return "tail" }

// ReverseCmd puts the results in the opposite order.
type ReverseCmd struct{}

func (*ReverseCmd) Name() string { return "reverse" }

// RegexCmd keeps the results whose Field matches Regex (RE2), or with
// Negate the ones whose Field does not (a result without the field
// included).
type RegexCmd struct {
	Field  string
	Negate bool
	Regex  string
}

func (*RegexCmd) Name() string { return "regex" }

// Where is the filter regex stands for.
func (c *RegexCmd) Where() *WhereCmd {
	m := &Call{Func: "match", Args: []Expr{&FieldRef{Name: c.Field}, &StrLit{Value: c.Regex}}}
	if !c.Negate {
		return &WhereCmd{Expr: m}
	}
	missing := &Call{Func: "isnull", Args: []Expr{&FieldRef{Name: c.Field}}}
	return &WhereCmd{Expr: &Binary{Op: "OR", L: missing, R: &Unary{Op: "NOT", X: m}}}
}

// MakeresultsCmd generates Count results, each with the search's time as
// _time; with Annotate the default fields too (_raw, host, source,
// sourcetype), empty.
type MakeresultsCmd struct {
	Count    int
	Annotate bool
}

func (*MakeresultsCmd) Name() string { return "makeresults" }

// EventcountCmd counts the events of the indexes Indexes names (index
// patterns; none means the indexes a search without index= reads),
// whatever their time: with Summarize one count, without one per index.
type EventcountCmd struct {
	Indexes   []string
	Summarize bool
}

func (*EventcountCmd) Name() string { return "eventcount" }

// Search is the search eventcount counts the events of: its indexes,
// ORed.
func (c *EventcountCmd) Search() *SearchCmd {
	var terms []SearchExpr
	for _, ix := range c.Indexes {
		terms = append(terms, &CmpExpr{Field: "index", Op: "=", Value: ix})
	}
	switch len(terms) {
	case 0:
		return &SearchCmd{}
	case 1:
		return &SearchCmd{Expr: terms[0]}
	}
	return &SearchCmd{Expr: &OrExpr{Terms: terms}}
}

// AddtotalsCmd adds, with Row, a field FieldName to each result holding
// the sum of its numeric fields (those Fields names, wildcards allowed,
// or every one not starting with an underscore), and with Col a result
// after the others holding each numeric field's sum, with Label in
// LabelField when that is set.
type AddtotalsCmd struct {
	Row        bool
	Col        bool
	LabelField string
	Label      string
	FieldName  string
	Fields     []string
}

func (*AddtotalsCmd) Name() string { return "addtotals" }

// AddcoltotalsCmd adds a result after the others holding the sum of each
// numeric field (those Fields names, or every one), with Label in
// LabelField when that is set.
type AddcoltotalsCmd struct {
	LabelField string
	Label      string
	Fields     []string
}

func (*AddcoltotalsCmd) Name() string { return "addcoltotals" }

// Conversion is one `func(field) [AS name]` of convert; Field may hold
// wildcards, and As as many of them.
type Conversion struct {
	Func  string
	Field string
	As    string
}

// ConvertCmd converts field values: ctime and mktime between epoch
// seconds and TimeFormat text, dur2sec ([D+]HH:MM:SS) and mstime
// ([MM:]SS.SSS) to seconds, memk to kilobytes, rmcomma and rmunit strip
// commas and a trailing unit, num and auto read numbers; none() keeps the
// fields it names from the others.
type ConvertCmd struct {
	TimeFormat  string
	Conversions []Conversion
}

func (*ConvertCmd) Name() string { return "convert" }

// convertFuncs are the conversions convert knows.
var convertFuncs = map[string]bool{
	"auto": true, "ctime": true, "dur2sec": true, "memk": true, "mktime": true, "mstime": true,
	"none": true, "num": true, "rmcomma": true, "rmunit": true,
}

// DefaultTimeFormat is convert's timeformat when none is given.
const DefaultTimeFormat = "%m/%d/%Y %H:%M:%S"

// MakemvCmd splits Field into a multivalue field: at each Delim, or into
// the matches of Tokenizer (its first group when it has one). Empty
// values are dropped unless AllowEmpty.
type MakemvCmd struct {
	Field      string
	Delim      string
	Tokenizer  string
	AllowEmpty bool
}

func (*MakemvCmd) Name() string { return "makemv" }

// NomvCmd makes the multivalue Field one value, its values a line each.
type NomvCmd struct{ Field string }

func (*NomvCmd) Name() string { return "nomv" }

// Eval is the eval nomv stands for.
func (c *NomvCmd) Eval() *EvalCmd {
	return &EvalCmd{Assigns: []Assign{{Field: c.Field, Expr: &Call{Func: "mvjoin", Args: []Expr{&FieldRef{Name: c.Field}, &StrLit{Value: "\n"}}}}}}
}

// StrcatPart is one source of strcat: a field, or a quoted literal.
type StrcatPart struct {
	Value   string
	Literal bool
}

// StrcatCmd joins its sources into Dest, a missing field reading as
// nothing; with AllRequired Dest is only written when every source field
// is there.
type StrcatCmd struct {
	AllRequired bool
	Sources     []StrcatPart
	Dest        string
}

func (*StrcatCmd) Name() string { return "strcat" }

// Eval is the eval strcat stands for.
func (c *StrcatCmd) Eval() *EvalCmd {
	var joined Expr = &StrLit{}
	var present Expr
	for _, s := range c.Sources {
		var part Expr = &FieldRef{Name: s.Value}
		if s.Literal {
			part = &StrLit{Value: s.Value}
		} else {
			has := &Call{Func: "isnotnull", Args: []Expr{&FieldRef{Name: s.Value}}}
			if present == nil {
				present = has
			} else {
				present = &Binary{Op: "AND", L: present, R: has}
			}
		}
		joined = &Binary{Op: ".", L: joined, R: part}
	}
	if c.AllRequired && present != nil {
		// coalesce keeps a missing destination missing in SQL, where
		// if() would read a missing search-time field as empty text.
		keep := &Call{Func: "coalesce", Args: []Expr{&FieldRef{Name: c.Dest}}}
		joined = &Call{Func: "if", Args: []Expr{present, joined, keep}}
	}
	return &EvalCmd{Assigns: []Assign{{Field: c.Dest, Expr: joined}}}
}

// AddinfoCmd adds the search's range and clock to each result:
// info_min_time, info_max_time and info_search_time, in epoch seconds.
type AddinfoCmd struct{}

func (*AddinfoCmd) Name() string { return "addinfo" }

// Eval is the eval addinfo stands for, for a search over [earliest,
// latest) run at now.
func (*AddinfoCmd) Eval(earliest, latest, now time.Time) *EvalCmd {
	epoch := func(t time.Time) Expr {
		s := strconv.FormatFloat(float64(t.UnixMilli())/1000, 'f', 3, 64)
		v, _ := strconv.ParseFloat(s, 64) // cannot fail: formatted above
		return &NumLit{Text: s, Value: v}
	}
	return &EvalCmd{Assigns: []Assign{
		{Field: "info_min_time", Expr: epoch(earliest)},
		{Field: "info_max_time", Expr: epoch(latest)},
		{Field: "info_search_time", Expr: epoch(now)},
	}}
}

// Range is one named range of rangemap, its bounds included.
type Range struct {
	Name   string
	Lo, Hi float64
	Text   string // as written
}

// RangemapCmd sets the field range to the name of the first range
// Field's value falls in, or Default.
type RangemapCmd struct {
	Field   string
	Ranges  []Range
	Default string
}

func (*RangemapCmd) Name() string { return "rangemap" }

// Eval is the eval rangemap stands for.
func (c *RangemapCmd) Eval() *EvalCmd {
	num := func(f float64) Expr {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		return &NumLit{Text: s, Value: f}
	}
	var args []Expr
	for _, r := range c.Ranges {
		x := &FieldRef{Name: c.Field}
		in := &Binary{Op: "AND", L: &Binary{Op: ">=", L: x, R: num(r.Lo)}, R: &Binary{Op: "<=", L: x, R: num(r.Hi)}}
		args = append(args, in, &StrLit{Value: r.Name})
	}
	args = append(args, &Call{Func: "true"}, &StrLit{Value: c.Default})
	return &EvalCmd{Assigns: []Assign{{Field: "range", Expr: &Call{Func: "case", Args: args}}}}
}

// DeltaCmd sets As to the difference between Field and its value P
// results before, counting the results where Field is a number.
type DeltaCmd struct {
	Field string
	As    string
	P     int
}

func (*DeltaCmd) Name() string { return "delta" }

// Output is the field delta writes.
func (c *DeltaCmd) Output() string {
	if c.As != "" {
		return c.As
	}
	return "delta(" + c.Field + ")"
}

// AccumCmd sets As (Field itself without AS) to the running total of
// Field over the results where it is a number.
type AccumCmd struct {
	Field string
	As    string
}

func (*AccumCmd) Name() string { return "accum" }

// Output is the field accum writes.
func (c *AccumCmd) Output() string {
	if c.As != "" {
		return c.As
	}
	return c.Field
}

// ForeachCmd runs Body, an eval with templates, once per field the
// Fields patterns name: <<FIELD>> is the field's name, <<MATCHSTR>> what
// its wildcards matched, <<MATCHSEG1>> to <<MATCHSEG3>> what each did.
// The template words can be renamed with fieldstr=, matchstr= and
// matchseg1= to matchseg3=.
type ForeachCmd struct {
	Fields    []string
	Body      string
	Templates [5]string // FIELD, MATCHSTR, MATCHSEG1..3
	// parsed is Body parsed once, its templates as holes (holeText);
	// Eval fills them in per field in the tree. The parser sets it; a
	// command built by hand is parsed when Eval first needs it.
	parsed *EvalCmd
}

func (*ForeachCmd) Name() string { return "foreach" }

var foreachDefaults = [5]string{"<<FIELD>>", "<<MATCHSTR>>", "<<MATCHSEG1>>", "<<MATCHSEG2>>", "<<MATCHSEG3>>"}

// TimewrapCmd lays a time series out by period: each Span-long period of
// a timechart's rows becomes a column of its own per series, the rows
// the times within one period. Align is end (the search's latest time)
// or now; Series names the columns relative to the latest period
// (relative), by the period's start (exact, in TimeFormat), or by its
// distance alone (short).
type TimewrapCmd struct {
	Span       string
	Align      string
	Series     string
	TimeFormat string
}

func (*TimewrapCmd) Name() string { return "timewrap" }

// NumericAgg reports whether an aggregation reads its values as numbers,
// which is what allnum=true asks of every value.
func NumericAgg(fn string) bool {
	switch fn {
	case "sum", "avg", "mean", "min", "max", "median", "stdev", "stdevp", "var", "varp", "range", "sumsq", "rate":
		return true
	}
	return percAgg.MatchString(fn)
}

var percAgg = regexp.MustCompile(`^(exact|upper)?(perc|p)\d+(\.\d+)?$`)

// ---- wildcard expansion for convert and foreach ------------------------------

// ExpandFields lists the names of have that pattern matches, in have's
// order; a pattern without a wildcard is itself. A wildcard does not
// reach the internal fields (an underscore first) unless the pattern
// starts with one.
func ExpandFields(pattern string, have []string) []string {
	if !strings.Contains(pattern, "*") {
		return []string{pattern}
	}
	var out []string
	for _, n := range have {
		if strings.HasPrefix(n, "_") && !strings.HasPrefix(pattern, "_") {
			continue
		}
		if WildcardMatch(pattern, n) {
			out = append(out, n)
		}
	}
	return out
}

// HasWildcards reports whether any of convert's or foreach's field
// patterns holds a wildcard, so the fields it reaches are only known from
// the results.
func (c *ConvertCmd) HasWildcards() bool {
	for _, cv := range c.Conversions {
		if strings.Contains(cv.Field, "*") {
			return true
		}
	}
	return false
}

func (c *ForeachCmd) HasWildcards() bool {
	for _, f := range c.Fields {
		if strings.Contains(f, "*") {
			return true
		}
	}
	return false
}

// Patterns are the field patterns convert reads.
func (c *ConvertCmd) Patterns() []string {
	var out []string
	for _, cv := range c.Conversions {
		out = append(out, cv.Field)
	}
	return out
}

// Eval is the eval convert stands for over the fields the results have
// (have lists them; it is only read for wildcards).
func (c *ConvertCmd) Eval(have []string) *EvalCmd {
	excluded := map[string]bool{}
	for _, cv := range c.Conversions {
		if cv.Func == "none" {
			for _, n := range ExpandFields(cv.Field, have) {
				excluded[n] = true
			}
		}
	}
	format := c.TimeFormat
	if format == "" {
		format = DefaultTimeFormat
	}
	cmd := &EvalCmd{}
	done := map[string]bool{}
	for _, cv := range c.Conversions {
		if cv.Func == "none" {
			continue
		}
		for _, n := range ExpandFields(cv.Field, have) {
			if excluded[n] {
				continue
			}
			target := n
			if cv.As != "" {
				target = cv.As
				if strings.Contains(cv.Field, "*") {
					if t, ok := WildcardRename(cv.Field, cv.As, n); ok {
						target = t
					}
				}
			}
			if done[target] {
				continue
			}
			done[target] = true
			cmd.Assigns = append(cmd.Assigns, Assign{Field: target, Expr: conversion(cv.Func, n, format)})
		}
	}
	return cmd
}

// conversion is the expression one convert function stands for. A value
// a function cannot convert stays as it is, except for num, which drops
// it.
func conversion(fn, field, format string) Expr {
	x := func() Expr { return &FieldRef{Name: field} }
	str := func(s string) Expr { return &StrLit{Value: s} }
	num := func(f float64) Expr { return &NumLit{Text: strconv.FormatFloat(f, 'f', -1, 64), Value: f} }
	call := func(f string, args ...Expr) Expr { return &Call{Func: f, Args: args} }
	matches := func(re string) Expr { return call("match", x(), str(re)) }
	part := func(of Expr, sep string, i int) Expr {
		return call("tonumber", call("mvindex", call("split", of, str(sep)), num(float64(i))))
	}
	mul := func(a, b Expr) Expr { return &Binary{Op: "*", L: a, R: b} }
	add := func(a, b Expr) Expr { return &Binary{Op: "+", L: a, R: b} }
	orAsIs := func(guard, v Expr) Expr { return call("if", guard, v, x()) }
	var v Expr
	switch fn {
	case "ctime":
		v = call("strftime", x(), str(format))
		return call("coalesce", v, x())
	case "mktime":
		v = call("strptime", x(), str(format))
		return call("coalesce", v, x())
	case "dur2sec":
		days := call("if", matches(`\+`), part(x(), "+", 0), num(0))
		hms := call("mvindex", call("split", x(), str("+")), num(-1))
		secs := add(add(mul(part(hms, ":", 0), num(3600)), mul(part(hms, ":", 1), num(60))), part(hms, ":", 2))
		return orAsIs(matches(`^\s*(\d+\+)?\d+:\d+:\d+(\.\d+)?\s*$`), add(mul(days, num(86400)), secs))
	case "mstime":
		secs := call("if", matches(":"), add(mul(part(x(), ":", 0), num(60)), part(x(), ":", 1)), call("tonumber", x()))
		return orAsIs(matches(`^\s*(\d+:)?\d+(\.\d+)?\s*$`), secs)
	case "memk":
		n := call("tonumber", call("replace", x(), str(`^\s*([0-9.]+)\s*[kKmMgG]?\s*$`), str(`\1`)))
		unit := call("case", matches(`[mM]\s*$`), num(1024), matches(`[gG]\s*$`), num(1048576), call("true"), num(1))
		return orAsIs(matches(`^\s*(\d+\.?\d*|\.\d+)\s*[kKmMgG]?\s*$`), mul(n, unit))
	case "rmcomma":
		return call("replace", x(), str(","), str(""))
	case "rmunit":
		n := call("tonumber", call("replace", x(), str(`^\s*([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?).*$`), str(`\1`)))
		return orAsIs(matches(`^\s*[-+]?(\d+\.?\d*|\.\d+)`), n)
	case "num":
		return call("tonumber", x())
	}
	// auto
	return call("coalesce", call("tonumber", x()), x())
}

// Eval is the eval foreach stands for over the fields the results have
// (have lists them; it is only read for wildcards): the body once per
// field, its templates filled in, the assignments in order.
func (c *ForeachCmd) Eval(have []string) (*EvalCmd, error) {
	out := &EvalCmd{}
	seen := map[string]bool{}
	body := c.parsed
	for _, pat := range c.Fields {
		for _, name := range ExpandFields(pat, have) {
			if seen[name] {
				continue
			}
			seen[name] = true
			var caps []string
			if strings.Contains(pat, "*") {
				if all := wildcardCaptures(pat, name, 1); len(all) > 0 {
					caps = all[0]
				}
			}
			vals := [5]string{name, strings.Join(caps, "")}
			for i := 0; i < 3 && i < len(caps); i++ {
				vals[2+i] = caps[i] // #nosec G602 -- i < 3 and vals has 5 entries
			}
			if body == nil {
				var err error
				if body, err = c.parseBody(0); err != nil {
					return nil, err
				}
			}
			for _, a := range body.Assigns {
				out.Assigns = append(out.Assigns, Assign{Field: fillHoles(a.Field, vals), Expr: fillExpr(a.Expr, vals)})
			}
		}
	}
	return out, nil
}

// A template in foreach's body stands in the parsed body as a hole: a
// name the field's name, or what its wildcards matched, is put in place
// of in the tree, never in the text, so a field name taken from the data
// (a JSON key a sender chose) is always one field's name or one string,
// never search text of its own. Bare holes stand where a template is
// written outside quotes; quoted ones inside '...' or "...".
func foreachHole(i int, quoted bool) string {
	if quoted {
		return "__ll_foreach_q" + strconv.Itoa(i) + "__"
	}
	return "__ll_foreach_" + strconv.Itoa(i) + "__"
}

// holeText is the body with each template written as its hole.
func (c *ForeachCmd) holeText() string {
	var b strings.Builder
	src := c.Body
	quote := byte(0)
	for i := 0; i < len(src); {
		ch := src[i]
		if quote == 0 && (ch == '"' || ch == '\'') {
			quote = ch
		} else if quote != 0 && ch == quote {
			quote = 0
		} else if quote == '"' && ch == '\\' && i+1 < len(src) {
			b.WriteString(src[i : i+2])
			i += 2
			continue
		}
		matched := false
		for t, tpl := range c.Templates {
			if tpl != "" && strings.HasPrefix(src[i:], tpl) {
				b.WriteString(foreachHole(t, quote != 0))
				i += len(tpl)
				matched = true
				break
			}
		}
		if !matched {
			b.WriteByte(ch)
			i++
		}
	}
	return b.String()
}

// parseBody parses the body once, its templates as holes, at the given
// nesting depth: eval commands only.
func (c *ForeachCmd) parseBody(depth int) (out *EvalCmd, err error) {
	text := c.holeText()
	if !strings.HasPrefix(strings.TrimSpace(text), "|") {
		text = "| " + text // the commands of the body, not search terms
	}
	p := &parser{lx: &lexer{src: text}, src: text, depth: depth}
	defer func() {
		if r := recover(); r != nil {
			pe, ok := r.(*ParseError)
			if !ok {
				panic(r)
			}
			out, err = nil, fmt.Errorf("foreach: %s", pe.Msg)
		}
	}()
	pl := p.pipeline(false)
	if p.lx.err != nil {
		return nil, fmt.Errorf("foreach: %s", p.lx.err.(*ParseError).Msg)
	}
	out = &EvalCmd{}
	for _, cmd := range pl.Commands {
		e, ok := cmd.(*EvalCmd)
		if !ok {
			if s, isSearch := cmd.(*SearchCmd); isSearch && s.Expr == nil {
				continue
			}
			return nil, fmt.Errorf("foreach runs eval only, not %s", cmd.Name())
		}
		out.Assigns = append(out.Assigns, e.Assigns...)
	}
	return out, nil
}

// numberToken is a number as eval's lexer reads one.
var numberToken = regexp.MustCompile(`^(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)

// fillHoles puts the values in place of the holes in s.
func fillHoles(s string, vals [5]string) string {
	if !strings.Contains(s, "__ll_foreach_") {
		return s
	}
	for i, v := range vals {
		s = strings.ReplaceAll(s, foreachHole(i, false), v)
		s = strings.ReplaceAll(s, foreachHole(i, true), v)
	}
	return s
}

// fillExpr is e with the values in place of the holes, a copy where it
// changes. A bare hole that is a whole name and whose value reads as a
// number is that number, as the template written there would be;
// anything else filled in is one field's name, quoted wherever it is
// used, whatever characters it holds.
func fillExpr(e Expr, vals [5]string) Expr {
	switch x := e.(type) {
	case *FieldRef:
		name := fillHoles(x.Name, vals)
		if name == x.Name {
			return x
		}
		for i, v := range vals {
			if x.Name == foreachHole(i, false) {
				if numberToken.MatchString(v) {
					if f, err := strconv.ParseFloat(v, 64); err == nil {
						return &NumLit{Text: v, Value: f}
					}
				}
			}
		}
		return &FieldRef{Name: name}
	case *StrLit:
		return &StrLit{Value: fillHoles(x.Value, vals)}
	case *Binary:
		return &Binary{Op: x.Op, L: fillExpr(x.L, vals), R: fillExpr(x.R, vals)}
	case *Unary:
		return &Unary{Op: x.Op, X: fillExpr(x.X, vals)}
	case *Call:
		args := make([]Expr, len(x.Args))
		for i, a := range x.Args {
			args[i] = fillExpr(a, vals)
		}
		return &Call{Func: x.Func, Args: args}
	}
	return e
}

// ---- parsing ---------------------------------------------------------------------

func (p *parser) noArgs(cmd string, sub bool) {
	if t := p.lx.peek(ModeSearch); !atEnd(t, sub) {
		p.fail(t.Pos, "%s takes no arguments, found %s", cmd, t)
	}
}

// oneField reads a command's single field argument.
func (p *parser) oneField(cmd string, sub bool, pos int) string {
	field := ""
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		p.lx.next(ModeSearch)
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in %s", t, cmd)
		}
		if field != "" {
			p.fail(t.Pos, "%s takes a single field, found a second: %s", cmd, t.Text)
		}
		field = t.Text
	}
	if field == "" {
		p.fail(pos, "%s needs a field", cmd)
	}
	return field
}

// fieldAs reads `field [AS name]` and the options opt accepts.
func (p *parser) fieldAs(cmd string, sub bool, pos int, opt func(name, value string, pos int)) (field, as string) {
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			if opt == nil {
				p.fail(t.Pos, "unknown %s option %s", cmd, name)
			}
			opt(name, value, t.Pos)
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind == Word && strings.EqualFold(t.Text, "as") {
			n := p.lx.next(ModeSearch)
			if n.Kind != Word && n.Kind != String {
				p.fail(n.Pos, "expected a field name after AS, found %s", n)
			}
			as = n.Text
			continue
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in %s", t, cmd)
		}
		if field != "" {
			p.fail(t.Pos, "%s takes a single field, found a second: %s", cmd, t.Text)
		}
		field = t.Text
	}
	if field == "" {
		p.fail(pos, "%s needs a field", cmd)
	}
	return field, as
}

// tailCmd parses `tail [N]`.
func (p *parser) tailCmd(sub bool) *TailCmd {
	cmd := &TailCmd{N: 10}
	t := p.lx.peek(ModeSearch)
	if atEnd(t, sub) {
		return cmd
	}
	p.lx.next(ModeSearch)
	n, err := strconv.Atoi(t.Text)
	if t.Kind != Word || err != nil || n < 0 {
		p.fail(t.Pos, "tail expects a count of zero or more, found %s", t)
	}
	cmd.N = n
	p.noArgs("tail", sub)
	return cmd
}

// regexCmd parses `regex [<field>=|<field>!=]<regex>`; the field is _raw
// when none is named.
func (p *parser) regexCmd(sub bool, pos int) *RegexCmd {
	cmd := &RegexCmd{Field: "_raw"}
	t := p.lx.next(ModeSearch)
	if atEnd(t, sub) {
		p.fail(pos, "regex needs a regular expression")
	}
	if t.Kind != Word && t.Kind != String {
		p.fail(t.Pos, "unexpected %s in regex", t)
	}
	if op := p.lx.peek(ModeSearch); t.Kind == Word && op.Kind == Op && (op.Text == "=" || op.Text == "!=") {
		p.lx.next(ModeSearch)
		v := p.lx.next(ModeSearch)
		if v.Kind != Word && v.Kind != String {
			p.fail(v.Pos, "expected a regular expression after %s%s, found %s", t.Text, op.Text, v)
		}
		cmd.Field, cmd.Negate, cmd.Regex = t.Text, op.Text == "!=", v.Text
	} else {
		cmd.Regex = t.Text
	}
	if _, err := regexp.Compile(cmd.Regex); err != nil {
		p.fail(t.Pos, "regex: %v", err)
	}
	p.noArgs("regex", sub)
	return cmd
}

// makeresultsCmd parses `makeresults [count=N] [annotate=bool]`.
func (p *parser) makeresultsCmd(sub bool) *MakeresultsCmd {
	cmd := &MakeresultsCmd{Count: 1}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return cmd
		}
		name, value, ok := p.option()
		if !ok {
			p.fail(t.Pos, "makeresults takes options only, found %s", t)
		}
		switch name {
		case "count":
			cmd.Count = p.intOption(name, value, t.Pos)
			if cmd.Count < 1 {
				p.fail(t.Pos, "makeresults count needs one or more")
			}
		case "annotate":
			cmd.Annotate = parseBool(value)
		case "format", "data":
			p.fail(t.Pos, "makeresults option %s is not supported yet", name)
		default:
			p.fail(t.Pos, "unknown makeresults option %s", name)
		}
	}
}

// eventcountCmd parses `eventcount [index=<pattern>]... [summarize=bool]`.
func (p *parser) eventcountCmd(sub bool) *EventcountCmd {
	cmd := &EventcountCmd{Summarize: true}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return cmd
		}
		name, value, ok := p.option()
		if !ok {
			p.fail(t.Pos, "eventcount takes options only, found %s", t)
		}
		switch name {
		case "index":
			cmd.Indexes = append(cmd.Indexes, value)
		case "summarize":
			cmd.Summarize = parseBool(value)
		case "report_size", "list_vix":
			p.fail(t.Pos, "eventcount option %s is not supported yet", name)
		default:
			p.fail(t.Pos, "unknown eventcount option %s", name)
		}
	}
}

// totalsFields reads a field list with the options set accepts.
func (p *parser) totalsFields(cmd string, sub bool, set func(name, value string, pos int)) []string {
	var fields []string
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return fields
		}
		if name, value, ok := p.option(); ok {
			set(name, value, t.Pos)
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case Word, String:
			fields = append(fields, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in %s", t, cmd)
		}
	}
}

// addtotalsCmd parses `addtotals [row=bool] [col=bool] [labelfield=f]
// [label=s] [fieldname=f] [field...]`.
func (p *parser) addtotalsCmd(sub bool) *AddtotalsCmd {
	cmd := &AddtotalsCmd{Row: true, Label: "Total", FieldName: "Total"}
	cmd.Fields = p.totalsFields("addtotals", sub, func(name, value string, pos int) {
		switch name {
		case "row":
			cmd.Row = parseBool(value)
		case "col":
			cmd.Col = parseBool(value)
		case "labelfield":
			cmd.LabelField = value
		case "label":
			cmd.Label = value
		case "fieldname":
			cmd.FieldName = value
		default:
			p.fail(pos, "unknown addtotals option %s", name)
		}
	})
	return cmd
}

// addcoltotalsCmd parses `addcoltotals [labelfield=f] [label=s] [field...]`.
func (p *parser) addcoltotalsCmd(sub bool) *AddcoltotalsCmd {
	cmd := &AddcoltotalsCmd{Label: "Total"}
	cmd.Fields = p.totalsFields("addcoltotals", sub, func(name, value string, pos int) {
		switch name {
		case "labelfield":
			cmd.LabelField = value
		case "label":
			cmd.Label = value
		default:
			p.fail(pos, "unknown addcoltotals option %s", name)
		}
	})
	return cmd
}

// convertCmd parses `convert [timeformat=s] func(field) [AS name]...`.
func (p *parser) convertCmd(sub bool, pos int) *ConvertCmd {
	cmd := &ConvertCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if t.Kind == Comma {
			p.lx.next(ModeSearch)
			continue
		}
		if name, value, ok := p.option(); ok {
			if name != "timeformat" {
				p.fail(t.Pos, "unknown convert option %s", name)
			}
			cmd.TimeFormat = value
			continue
		}
		fn := p.lx.next(ModeSearch)
		if fn.Kind != Word || !convertFuncs[strings.ToLower(fn.Text)] {
			p.fail(fn.Pos, "convert expects a conversion such as auto(field) or ctime(field), found %s", fn)
		}
		p.expect(LParen, ModeSearch)
		f := p.lx.next(ModeSearch)
		if f.Kind != Word && f.Kind != String {
			p.fail(f.Pos, "expected a field in %s(), found %s", fn.Text, f)
		}
		p.expect(RParen, ModeSearch)
		cv := Conversion{Func: strings.ToLower(fn.Text), Field: f.Text}
		if as := p.lx.peek(ModeSearch); as.Kind == Word && strings.EqualFold(as.Text, "as") {
			p.lx.next(ModeSearch)
			n := p.lx.next(ModeSearch)
			if n.Kind != Word && n.Kind != String {
				p.fail(n.Pos, "expected a field name after AS, found %s", n)
			}
			if WildcardCount(cv.Field) != WildcardCount(n.Text) && WildcardCount(n.Text) > 0 {
				p.fail(n.Pos, "convert wildcard mismatch: %q AS %q", cv.Field, n.Text)
			}
			if cv.Func == "none" {
				p.fail(n.Pos, "none() takes no AS")
			}
			cv.As = n.Text
		}
		cmd.Conversions = append(cmd.Conversions, cv)
	}
	if len(cmd.Conversions) == 0 {
		p.fail(pos, "convert needs at least one conversion")
	}
	return cmd
}

// makemvCmd parses `makemv [delim=s | tokenizer=re] [allowempty=bool] field`.
func (p *parser) makemvCmd(sub bool, pos int) *MakemvCmd {
	cmd := &MakemvCmd{Delim: " "}
	delim, tok := false, false
	cmd.Field, _ = p.fieldAs("makemv", sub, pos, func(name, value string, at int) {
		switch name {
		case "delim":
			cmd.Delim, delim = value, true
		case "tokenizer":
			if _, err := regexp.Compile(value); err != nil {
				p.fail(at, "makemv tokenizer: %v", err)
			}
			cmd.Tokenizer, tok = value, true
		case "allowempty":
			cmd.AllowEmpty = parseBool(value)
		case "setsv":
			p.fail(at, "makemv option setsv is not supported yet")
		default:
			p.fail(at, "unknown makemv option %s", name)
		}
	})
	if delim && tok {
		p.fail(pos, "makemv takes delim= or tokenizer=, not both")
	}
	if cmd.Delim == "" && !tok {
		p.fail(pos, "makemv delim needs at least one character")
	}
	if tok {
		cmd.Delim = ""
	}
	return cmd
}

// strcatCmd parses `strcat [allrequired=bool] source... dest`: fields and
// "quoted" literals, the last a field.
func (p *parser) strcatCmd(sub bool, pos int) *StrcatCmd {
	cmd := &StrcatCmd{}
	var parts []StrcatPart
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			if name != "allrequired" {
				p.fail(t.Pos, "unknown strcat option %s", name)
			}
			cmd.AllRequired = parseBool(value)
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Word:
			parts = append(parts, StrcatPart{Value: t.Text})
		case String:
			parts = append(parts, StrcatPart{Value: t.Text, Literal: true})
		default:
			p.fail(t.Pos, "unexpected %s in strcat", t)
		}
	}
	if len(parts) < 2 {
		p.fail(pos, "strcat needs at least one source and a destination field")
	}
	last := parts[len(parts)-1]
	if last.Literal {
		p.fail(pos, "strcat's last argument is the destination field, not a quoted string")
	}
	cmd.Sources, cmd.Dest = parts[:len(parts)-1], last.Value
	return cmd
}

var rangeRe = regexp.MustCompile(`^(-?\d+(?:\.\d+)?)(?:-(-?\d+(?:\.\d+)?))?$`)

// rangemapCmd parses `rangemap field=f name=lo-hi... [default=name]`.
// Range names keep their case.
func (p *parser) rangemapCmd(sub bool, pos int) *RangemapCmd {
	cmd := &RangemapCmd{Default: "None"}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		name := p.lx.next(ModeSearch)
		eq := p.lx.next(ModeSearch)
		if name.Kind != Word || eq.Kind != Op || eq.Text != "=" {
			p.fail(name.Pos, "rangemap expects name=value pairs, found %s", name)
		}
		v := p.lx.next(ModeSearch)
		if v.Kind != Word && v.Kind != String {
			p.fail(v.Pos, "expected a value for %s, found %s", name.Text, v)
		}
		switch strings.ToLower(name.Text) {
		case "field":
			cmd.Field = v.Text
			continue
		case "default":
			cmd.Default = v.Text
			continue
		}
		m := rangeRe.FindStringSubmatch(v.Text)
		if m == nil {
			p.fail(v.Pos, "rangemap range %s needs <low>-<high> numbers, got %q", name.Text, v.Text)
		}
		lo, _ := strconv.ParseFloat(m[1], 64) // cannot fail: rangeRe matched a number
		hi := lo
		if m[2] != "" {
			hi, _ = strconv.ParseFloat(m[2], 64) // cannot fail: rangeRe matched a number
		}
		if hi < lo {
			p.fail(v.Pos, "rangemap range %s ends below its start", name.Text)
		}
		cmd.Ranges = append(cmd.Ranges, Range{Name: name.Text, Lo: lo, Hi: hi, Text: v.Text})
	}
	if cmd.Field == "" {
		p.fail(pos, "rangemap needs field=")
	}
	if len(cmd.Ranges) == 0 {
		p.fail(pos, "rangemap needs at least one name=<low>-<high> range")
	}
	return cmd
}

// deltaCmd parses `delta field [AS name] [p=N]`.
func (p *parser) deltaCmd(sub bool, pos int) *DeltaCmd {
	cmd := &DeltaCmd{P: 1}
	cmd.Field, cmd.As = p.fieldAs("delta", sub, pos, func(name, value string, at int) {
		if name != "p" {
			p.fail(at, "unknown delta option %s", name)
		}
		cmd.P = p.intOption(name, value, at)
		if cmd.P < 1 {
			p.fail(at, "delta p needs one or more")
		}
	})
	return cmd
}

// foreachCmd parses `foreach [fieldstr=s] [matchstr=s] [matchseg1=s]...
// field... [eval ...]`, keeping the bracketed body as text: its
// templates are filled in per field before it is parsed.
func (p *parser) foreachCmd(sub bool, pos int) *ForeachCmd {
	cmd := &ForeachCmd{Templates: foreachDefaults}
	bodyPos := pos
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			p.fail(t.Pos, "foreach needs a [subsearch] with the eval to run")
		}
		if t.Kind == LBracket {
			p.lx.next(ModeSearch)
			cmd.Body = p.rawBracket(t.Pos)
			bodyPos = t.Pos
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "fieldstr":
				cmd.Templates[0] = value
			case "matchstr":
				cmd.Templates[1] = value
			case "matchseg1", "matchseg2", "matchseg3":
				cmd.Templates[2+int(name[8]-'1')] = value
			case "mode":
				if !strings.EqualFold(value, "multifield") {
					p.fail(t.Pos, "foreach mode=%s is not supported yet", value)
				}
			default:
				p.fail(t.Pos, "unknown foreach option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case Word, String:
			cmd.Fields = append(cmd.Fields, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in foreach", t)
		}
	}
	if len(cmd.Fields) == 0 {
		p.fail(pos, "foreach needs at least one field")
	}
	if strings.TrimSpace(cmd.Body) == "" {
		p.fail(pos, "foreach needs an eval in its [subsearch]")
	}
	// The body is parsed here, once, one level deeper than the command:
	// its templates are filled in per field in the tree (Eval).
	body, err := cmd.parseBody(p.depth + 1)
	if err != nil {
		p.fail(bodyPos, "%s", strings.TrimPrefix(err.Error(), "foreach: "))
	}
	cmd.parsed = body
	p.noArgs("foreach", sub)
	return cmd
}

// rawBracket reads the text up to the bracket that closes the one at
// open (just read), skipping quoted strings and nested brackets, and
// moves past it.
func (p *parser) rawBracket(open int) string {
	src := p.lx.src
	depth := 1
	for i := p.lx.pos; i < len(src); i++ {
		switch src[i] {
		case '"', '\'':
			q := src[i]
			for i++; i < len(src) && src[i] != q; i++ {
				if src[i] == '\\' && q == '"' {
					i++
				}
			}
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				body := src[p.lx.pos:i]
				p.lx.restore(lexState{pos: i + 1})
				return body
			}
		}
	}
	p.fail(open, "unclosed '['")
	return ""
}

// timewrapCmd parses `timewrap <span> [align=end|now]
// [series=relative|exact|short] [time_format=s]`.
func (p *parser) timewrapCmd(sub bool, pos int) *TimewrapCmd {
	cmd := &TimewrapCmd{Align: "end", Series: "relative"}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "align":
				v := strings.ToLower(value)
				if v != "end" && v != "now" {
					p.fail(t.Pos, "timewrap align needs end or now, got %q", value)
				}
				cmd.Align = v
			case "series":
				v := strings.ToLower(value)
				if v != "relative" && v != "exact" && v != "short" {
					p.fail(t.Pos, "timewrap series needs relative, exact or short, got %q", value)
				}
				cmd.Series = v
			case "time_format":
				cmd.TimeFormat = value
			default:
				p.fail(t.Pos, "unknown timewrap option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind != Word {
			p.fail(t.Pos, "unexpected %s in timewrap", t)
		}
		if cmd.Span != "" {
			p.fail(t.Pos, "timewrap takes a single span, found a second: %s", t.Text)
		}
		cmd.Span = t.Text
	}
	if cmd.Span == "" {
		p.fail(pos, "timewrap needs a span, such as 1d or 1week")
	}
	if cmd.Series == "exact" && cmd.TimeFormat == "" {
		cmd.TimeFormat = "%Y-%m-%d"
	}
	return cmd
}

// ---- formatting --------------------------------------------------------------------

func formatEveryday(c Command) (string, bool) {
	switch x := c.(type) {
	case *TailCmd:
		return fmt.Sprintf("tail %d", x.N), true
	case *ReverseCmd:
		return "reverse", true
	case *RegexCmd:
		op := "="
		if x.Negate {
			op = "!="
		}
		return fmt.Sprintf("regex %s%s%q", x.Field, op, x.Regex), true
	case *MakeresultsCmd:
		s := fmt.Sprintf("makeresults count=%d", x.Count)
		if x.Annotate {
			s += " annotate=true"
		}
		return s, true
	case *EventcountCmd:
		s := "eventcount"
		for _, ix := range x.Indexes {
			s += " index=" + ix
		}
		if !x.Summarize {
			s += " summarize=false"
		}
		return s, true
	case *AddtotalsCmd:
		s := fmt.Sprintf("addtotals row=%t col=%t", x.Row, x.Col)
		if x.LabelField != "" {
			s += fmt.Sprintf(" labelfield=%s label=%q", x.LabelField, x.Label)
		}
		if x.FieldName != "Total" {
			s += fmt.Sprintf(" fieldname=%q", x.FieldName)
		}
		if len(x.Fields) > 0 {
			s += " " + strings.Join(x.Fields, ", ")
		}
		return s, true
	case *AddcoltotalsCmd:
		s := "addcoltotals"
		if x.LabelField != "" {
			s += fmt.Sprintf(" labelfield=%s label=%q", x.LabelField, x.Label)
		}
		if len(x.Fields) > 0 {
			s += " " + strings.Join(x.Fields, ", ")
		}
		return s, true
	case *ConvertCmd:
		s := "convert"
		if x.TimeFormat != "" {
			s += fmt.Sprintf(" timeformat=%q", x.TimeFormat)
		}
		for _, cv := range x.Conversions {
			s += " " + cv.Func + "(" + cv.Field + ")"
			if cv.As != "" {
				s += " AS " + cv.As
			}
		}
		return s, true
	case *MakemvCmd:
		s := "makemv"
		if x.Tokenizer != "" {
			s += fmt.Sprintf(" tokenizer=%q", x.Tokenizer)
		} else {
			s += fmt.Sprintf(" delim=%q", x.Delim)
		}
		if x.AllowEmpty {
			s += " allowempty=true"
		}
		return s + " " + x.Field, true
	case *NomvCmd:
		return "nomv " + x.Field, true
	case *StrcatCmd:
		s := "strcat"
		if x.AllRequired {
			s += " allrequired=true"
		}
		for _, src := range x.Sources {
			if src.Literal {
				s += fmt.Sprintf(" %q", src.Value)
			} else {
				s += " " + src.Value
			}
		}
		return s + " " + x.Dest, true
	case *AddinfoCmd:
		return "addinfo", true
	case *RangemapCmd:
		s := "rangemap field=" + x.Field
		for _, r := range x.Ranges {
			s += " " + r.Name + "=" + r.Text
		}
		return s + fmt.Sprintf(" default=%q", x.Default), true
	case *DeltaCmd:
		return fmt.Sprintf("delta %s AS %s p=%d", x.Field, x.Output(), x.P), true
	case *AccumCmd:
		return fmt.Sprintf("accum %s AS %s", x.Field, x.Output()), true
	case *ForeachCmd:
		return "foreach " + strings.Join(x.Fields, " ") + " [" + x.Body + "]", true
	case *IplocationCmd:
		return formatIplocation(x), true
	case *IocCmd:
		return formatIoc(x), true
	case *BaselineCmd:
		return formatBaseline(x), true
	case *FieldsummaryCmd:
		return formatFieldsummary(x), true
	case *FromCmd:
		return formatFrom(x), true
	case *TimewrapCmd:
		s := fmt.Sprintf("timewrap %s align=%s series=%s", x.Span, x.Align, x.Series)
		if x.TimeFormat != "" {
			s += fmt.Sprintf(" time_format=%q", x.TimeFormat)
		}
		return s, true
	}
	return "", false
}
