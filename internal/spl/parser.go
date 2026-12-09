// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
)

// ParseError reports where in the source text parsing failed.
type ParseError struct {
	Pos int
	Msg string
	Src string
}

func (e *ParseError) Error() string {
	if e.Src == "" && e.Pos < 0 {
		return "parse error: " + e.Msg
	}
	if e.Src == "" {
		return fmt.Sprintf("parse error at %d: %s", e.Pos, e.Msg)
	}
	pos := e.Pos
	if pos > len(e.Src) {
		pos = len(e.Src)
	}
	return fmt.Sprintf("parse error at column %d: %s\n  %s\n  %s^", pos+1, e.Msg, e.Src, strings.Repeat(" ", pos))
}

type parser struct {
	lx  *lexer
	src string
	// depth is how deeply the parser is nested now: parentheses, NOT,
	// unary minus and [subsearches] together (enter).
	depth int
}

// MaxDepth is how deeply a search may nest: parentheses, NOT, unary
// minus, a function call's parentheses and [subsearches] count together.
// The parser and every walk over what it builds recurse once or more per
// level, so without a bound a search of a few hundred kilobytes of "("
// could use up a goroutine's stack, which ends the process rather than
// failing the search. The compiler (internal/chsql) and Format hold the
// same limit for a pipeline built some other way.
const MaxDepth = 128

// DepthMessage is the error for a search nested more than MaxDepth levels.
var DepthMessage = fmt.Sprintf("the search nests more than %d levels", MaxDepth)

// enter counts one more level of nesting at pos, failing past MaxDepth;
// leave counts it back.
func (p *parser) enter(pos int) {
	p.depth++
	if p.depth > MaxDepth {
		p.fail(pos, "%s", DepthMessage)
	}
}

func (p *parser) leave() { p.depth-- }

// DefaultMaxQueryBytes is how long a search may be after its macros are
// expanded, unless the engine sets another (SetMaxQueryBytes).
const DefaultMaxQueryBytes = 64 << 10

var maxQueryBytes atomic.Int64

// SetMaxQueryBytes sets how long a search may be after its macros are
// expanded (LOGLINE_SEARCH_MAX_QUERY_BYTES); 0 or less restores the
// default.
func SetMaxQueryBytes(n int64) {
	if n <= 0 {
		n = DefaultMaxQueryBytes
	}
	maxQueryBytes.Store(n)
}

// MaxQueryBytes is how long a search may be after its macros are expanded.
func MaxQueryBytes() int64 {
	if n := maxQueryBytes.Load(); n > 0 {
		return n
	}
	return DefaultMaxQueryBytes
}

// checkSize refuses a search longer than MaxQueryBytes before anything
// reads it.
func checkSize(src string) error {
	if n := MaxQueryBytes(); int64(len(src)) > n {
		return &ParseError{Pos: -1, Msg: fmt.Sprintf("the search is %d bytes long after its macros are expanded, more than the %d a search may be", len(src), n)}
	}
	return nil
}

// expander expands search macros before parsing (internal/macro,
// D131-6); the engine and the terminal set it once at start.
var expander atomic.Pointer[func(string) (string, error)]

// SetMacroExpander makes Parse expand macros with f first: every search
// path (the search page, jobs, dashboards, saved searches and alerts,
// the terminal) parses through here. nil turns it off.
func SetMacroExpander(f func(string) (string, error)) {
	if f == nil {
		expander.Store(nil)
		return
	}
	expander.Store(&f)
}

// MacroError is a query whose macros do not expand.
type MacroError struct{ Err error }

func (e *MacroError) Error() string { return "macros: " + e.Err.Error() }
func (e *MacroError) Unwrap() error { return e.Err }

// Expand is the query with its macros expanded, as Parse sees it; the
// query itself without an expander or without a backtick. A query longer
// than MaxQueryBytes once expanded is refused with a *ParseError.
func Expand(src string) (string, error) {
	f := expander.Load()
	if f == nil || !strings.ContainsRune(src, '`') {
		if err := checkSize(src); err != nil {
			return "", err
		}
		return src, nil
	}
	out, err := (*f)(src)
	if err != nil {
		return "", &MacroError{Err: err}
	}
	if err := checkSize(out); err != nil {
		return "", err
	}
	return out, nil
}

// Parse parses SPL text into a pipeline, its macros expanded first.
func Parse(src string) (pl *Pipeline, err error) {
	src, err = Expand(src)
	if err != nil {
		return nil, err
	}
	return ParseExpanded(src)
}

// ParseExpanded parses SPL text whose macros were expanded already
// (Expand), as it is: a backtick in it is text, never a macro call, so
// what it reads cannot change when a macro does. The length is Expand's
// check: the planner also parses the search text a subsearch returned
// here, which the subsearch's row limit bounds instead.
func ParseExpanded(src string) (pl *Pipeline, err error) {
	p := &parser{lx: &lexer{src: src}, src: src}
	defer func() {
		if r := recover(); r != nil {
			pe, ok := r.(*ParseError)
			if !ok {
				panic(r)
			}
			pe.Src = src
			pl, err = nil, pe
		}
	}()
	pl = p.pipeline(false)
	if p.lx.err != nil {
		pe := p.lx.err.(*ParseError)
		pe.Src = src
		return nil, pe
	}
	return pl, nil
}

func (p *parser) fail(pos int, format string, args ...any) {
	panic(&ParseError{Pos: pos, Msg: fmt.Sprintf(format, args...)})
}

func (p *parser) expect(k Kind, m Mode) Token {
	t := p.lx.next(m)
	if t.Kind != k {
		p.fail(t.Pos, "expected %s, found %s", k, t)
	}
	return t
}

// atEnd reports whether t ends a command.
func atEnd(t Token, sub bool) bool {
	return t.Kind == EOF || t.Kind == Pipe || (sub && t.Kind == RBracket)
}

func (p *parser) pipeline(sub bool) *Pipeline {
	pl := &Pipeline{}
	t := p.lx.peek(ModeSearch)
	if sub {
		p.enter(t.Pos)
		defer p.leave()
	}
	switch {
	case t.Kind == Pipe:
		// leading pipe: first command is explicit
	case atEnd(t, sub):
		p.fail(t.Pos, "empty search")
	default:
		if t.Kind == Word && strings.EqualFold(t.Text, "search") {
			p.lx.next(ModeSearch)
		}
		pl.Commands = append(pl.Commands, p.searchCmd(sub))
	}
	for {
		t = p.lx.peek(ModeSearch)
		if t.Kind != Pipe {
			break
		}
		p.lx.next(ModeSearch)
		pl.Commands = append(pl.Commands, p.command(sub))
	}
	if sub {
		p.expect(RBracket, ModeSearch)
	} else if t.Kind != EOF {
		p.fail(t.Pos, "unexpected %s", t)
	}
	return pl
}

func (p *parser) command(sub bool) Command {
	name := p.lx.next(ModeSearch)
	if name.Kind != Word {
		p.fail(name.Pos, "expected a command name after '|', found %s", name)
	}
	switch strings.ToLower(name.Text) {
	case "search":
		return p.searchCmd(sub)
	case "where":
		return &WhereCmd{Expr: p.expr()}
	case "fields":
		return p.fieldsCmd(sub)
	case "rename":
		return p.renameCmd(sub)
	case "eval":
		return p.evalCmd()
	case "stats":
		aggs, by, _ := p.aggs(sub, nil)
		if len(aggs) == 0 {
			p.fail(name.Pos, "stats needs at least one aggregation")
		}
		return &StatsCmd{Aggs: aggs, By: by}
	case "sort":
		return p.sortCmd(sub)
	case "head":
		return p.headCmd(sub)
	case "dedup":
		return p.dedupCmd(sub)
	case "top", "rare":
		return p.topCmd(sub, strings.EqualFold(name.Text, "rare"))
	case "timechart":
		return p.timechartCmd(sub)
	case "bin", "bucket":
		return p.binCmd(sub)
	case "table":
		return &TableCmd{Fields: p.fieldList(sub)}
	case "rex":
		return p.rexCmd(sub)
	case "fillnull":
		return p.fillnullCmd(sub)
	case "chart":
		return p.chartCmd(sub)
	case "spath":
		return p.spathCmd(sub)
	case "mvexpand":
		return p.mvexpandCmd(sub)
	case "eventstats":
		aggs, by, opts := p.aggs(sub, map[string]string{"allnum": ""})
		if _, ok := opts["allnum"]; ok {
			p.fail(name.Pos, "eventstats option allnum is not supported yet")
		}
		if len(aggs) == 0 {
			p.fail(name.Pos, "eventstats needs at least one aggregation")
		}
		return &EventstatsCmd{Aggs: aggs, By: by}
	case "streamstats":
		return p.streamstatsCmd(sub, name.Pos)
	case "lookup":
		return p.lookupCmd(sub)
	case "inputlookup":
		return p.inputlookupCmd(sub)
	case "outputlookup":
		return p.outputlookupCmd(sub)
	case "join":
		return p.joinCmd(sub, name.Pos)
	case "append":
		return p.appendCmd(sub, name.Pos)
	case "return":
		return p.returnCmd(sub)
	case "format":
		return p.formatCmd(sub)
	case "appendcols":
		return p.appendcolsCmd(sub, name.Pos)
	case "appendpipe":
		return p.appendpipeCmd(sub, name.Pos)
	case "union":
		return p.unionCmd(sub, name.Pos)
	case "multisearch":
		return p.multisearchCmd(sub, name.Pos)
	case "transaction":
		return p.transactionCmd(sub)
	case "selfjoin":
		return p.selfjoinCmd(sub, name.Pos)
	case "tail":
		return p.tailCmd(sub)
	case "reverse":
		p.noArgs("reverse", sub)
		return &ReverseCmd{}
	case "regex":
		return p.regexCmd(sub, name.Pos)
	case "makeresults":
		return p.makeresultsCmd(sub)
	case "eventcount":
		return p.eventcountCmd(sub)
	case "from":
		return p.fromCmd(sub, name.Pos)
	case "addtotals":
		return p.addtotalsCmd(sub)
	case "addcoltotals":
		return p.addcoltotalsCmd(sub)
	case "convert":
		return p.convertCmd(sub, name.Pos)
	case "makemv":
		return p.makemvCmd(sub, name.Pos)
	case "nomv":
		return &NomvCmd{Field: p.oneField("nomv", sub, name.Pos)}
	case "strcat":
		return p.strcatCmd(sub, name.Pos)
	case "addinfo":
		p.noArgs("addinfo", sub)
		return &AddinfoCmd{}
	case "rangemap":
		return p.rangemapCmd(sub, name.Pos)
	case "delta":
		return p.deltaCmd(sub, name.Pos)
	case "accum":
		f, as := p.fieldAs("accum", sub, name.Pos, nil)
		return &AccumCmd{Field: f, As: as}
	case "foreach":
		return p.foreachCmd(sub, name.Pos)
	case "timewrap":
		return p.timewrapCmd(sub, name.Pos)
	case "iplocation":
		return p.iplocationCmd(sub, name.Pos)
	case "ioc":
		return p.iocCmd(sub, name.Pos)
	case "baseline":
		return p.baselineCmd(sub, name.Pos)
	case "fieldsummary":
		return p.fieldsummaryCmd(sub)
	}
	g := &GenericCmd{Cmd: strings.ToLower(name.Text)}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		p.lx.next(ModeSearch)
		if t.Kind == String {
			g.Args = append(g.Args, fmt.Sprintf("%q", t.Text))
		} else {
			g.Args = append(g.Args, t.Text)
		}
	}
	return g
}

// ---- search expressions -------------------------------------------------

func exprEnd(t Token) bool {
	return t.Kind == EOF || t.Kind == Pipe || t.Kind == RBracket || t.Kind == RParen
}

func (p *parser) searchCmd(sub bool) *SearchCmd {
	cmd := &SearchCmd{}
	if !exprEnd(p.lx.peek(ModeSearch)) {
		cmd.Expr = p.searchExpr()
	}
	cmd.Expr = liftTime(cmd.Expr, cmd)
	return cmd
}

func isWord(t Token, text string) bool {
	return t.Kind == Word && t.Text == text
}

// searchExpr is a search's boolean expression. In the search command
// OR binds tighter than AND, written or implied: `a b OR c` is
// a AND (b OR c), and `a OR b c` is (a OR b) AND c. NOT binds tighter
// than both, so `NOT a OR b` is (NOT a) OR b. (In eval and where, AND
// binds tighter than OR, as in most languages; that parser is expr.)
func (p *parser) searchExpr() SearchExpr {
	terms := []SearchExpr{p.orGroup()}
	for {
		t := p.lx.peek(ModeSearch)
		if isWord(t, "AND") {
			p.lx.next(ModeSearch)
			terms = append(terms, p.orGroup())
			continue
		}
		if exprEnd(t) {
			break
		}
		terms = append(terms, p.orGroup())
	}
	if len(terms) == 1 {
		return terms[0]
	}
	return &AndExpr{Terms: terms}
}

// orGroup is terms joined by OR: one operand of an AND.
func (p *parser) orGroup() SearchExpr {
	left := p.unaryExpr()
	var terms []SearchExpr
	for isWord(p.lx.peek(ModeSearch), "OR") {
		p.lx.next(ModeSearch)
		if terms == nil {
			terms = []SearchExpr{left}
		}
		terms = append(terms, p.unaryExpr())
	}
	if terms == nil {
		return left
	}
	return &OrExpr{Terms: terms}
}

func (p *parser) unaryExpr() SearchExpr {
	if t := p.lx.peek(ModeSearch); isWord(t, "NOT") {
		p.lx.next(ModeSearch)
		p.enter(t.Pos)
		defer p.leave()
		return &NotExpr{X: p.unaryExpr()}
	}
	return p.primaryExpr()
}

func (p *parser) primaryExpr() SearchExpr {
	t := p.lx.next(ModeSearch)
	switch t.Kind {
	case LParen:
		p.enter(t.Pos)
		e := p.searchExpr()
		p.expect(RParen, ModeSearch)
		p.leave()
		return e
	case LBracket:
		return &SubsearchExpr{Pipeline: p.pipeline(true)}
	case String:
		return &TermExpr{Value: t.Text, Quoted: true}
	case Word:
		if isWord(t, "AND") || isWord(t, "OR") {
			p.fail(t.Pos, "%s needs an expression on both sides", t.Text)
		}
		nt := p.lx.peek(ModeSearch)
		if nt.Kind == Op {
			p.lx.next(ModeSearch)
			v := p.lx.next(ModeSearch)
			if v.Kind != Word && v.Kind != String {
				p.fail(v.Pos, "expected a value after %s%s, found %s", t.Text, nt.Text, v)
			}
			return &CmpExpr{Field: t.Text, Op: nt.Text, Value: v.Text, Quoted: v.Kind == String}
		}
		if nt.Kind == Word && strings.EqualFold(nt.Text, "IN") {
			st := p.lx.save()
			p.lx.next(ModeSearch)
			if p.lx.peek(ModeSearch).Kind == LParen {
				p.lx.next(ModeSearch)
				return p.inList(t.Text)
			}
			p.lx.restore(st)
		}
		return &TermExpr{Value: t.Text}
	}
	p.fail(t.Pos, "unexpected %s in search expression", t)
	return nil
}

func (p *parser) inList(field string) SearchExpr {
	in := &InExpr{Field: field}
	for {
		t := p.lx.next(ModeSearch)
		switch t.Kind {
		case RParen:
			if len(in.Values) == 0 {
				p.fail(t.Pos, "IN list is empty")
			}
			return in
		case Comma:
			continue
		case Word, String:
			in.Values = append(in.Values, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in IN list", t)
		}
	}
}

func isTimeField(f string) bool {
	switch strings.ToLower(f) {
	case "earliest", "latest", "_index_earliest", "_index_latest":
		return true
	}
	return false
}

// liftTime removes earliest=/latest= from the top level of a search
// expression and records them on the command.
func liftTime(e SearchExpr, cmd *SearchCmd) SearchExpr {
	take := func(c *CmpExpr) bool {
		if !isTimeField(c.Field) || c.Op != "=" {
			return false
		}
		switch strings.ToLower(c.Field) {
		case "earliest":
			cmd.Earliest = c.Value
		case "latest":
			cmd.Latest = c.Value
		default:
			return false
		}
		return true
	}
	switch x := e.(type) {
	case *CmpExpr:
		if take(x) {
			return nil
		}
	case *AndExpr:
		var keep []SearchExpr
		for _, t := range x.Terms {
			if c, ok := t.(*CmpExpr); ok && take(c) {
				continue
			}
			keep = append(keep, t)
		}
		switch len(keep) {
		case 0:
			return nil
		case 1:
			return keep[0]
		}
		return &AndExpr{Terms: keep}
	}
	return e
}

// ---- eval expressions ---------------------------------------------------

func (p *parser) expr() Expr { return p.orE() }

func isIdentFold(t Token, text string) bool {
	return t.Kind == Ident && strings.EqualFold(t.Text, text)
}

func (p *parser) orE() Expr {
	l := p.andE()
	for isIdentFold(p.lx.peek(ModeEval), "OR") {
		p.lx.next(ModeEval)
		l = &Binary{Op: "OR", L: l, R: p.andE()}
	}
	return l
}

func (p *parser) andE() Expr {
	l := p.notE()
	for isIdentFold(p.lx.peek(ModeEval), "AND") {
		p.lx.next(ModeEval)
		l = &Binary{Op: "AND", L: l, R: p.notE()}
	}
	return l
}

func (p *parser) notE() Expr {
	if t := p.lx.peek(ModeEval); isIdentFold(t, "NOT") {
		p.lx.next(ModeEval)
		p.enter(t.Pos)
		defer p.leave()
		return &Unary{Op: "NOT", X: p.notE()}
	}
	return p.cmpE()
}

func (p *parser) cmpE() Expr {
	l := p.concatE()
	t := p.lx.peek(ModeEval)
	if t.Kind == Op {
		switch t.Text {
		case "==", "=", "!=", "<", "<=", ">", ">=":
			p.lx.next(ModeEval)
			op := t.Text
			if op == "==" {
				op = "="
			}
			return &Binary{Op: op, L: l, R: p.concatE()}
		}
	}
	if t.Kind == Ident && t.Text == "LIKE" {
		p.lx.next(ModeEval)
		return &Binary{Op: "LIKE", L: l, R: p.concatE()}
	}
	return l
}

func (p *parser) concatE() Expr {
	l := p.addE()
	for {
		t := p.lx.peek(ModeEval)
		if t.Kind == Op && t.Text == "." {
			p.lx.next(ModeEval)
			l = &Binary{Op: ".", L: l, R: p.addE()}
			continue
		}
		return l
	}
}

func (p *parser) addE() Expr {
	l := p.mulE()
	for {
		t := p.lx.peek(ModeEval)
		if t.Kind == Op && (t.Text == "+" || t.Text == "-") {
			p.lx.next(ModeEval)
			l = &Binary{Op: t.Text, L: l, R: p.mulE()}
			continue
		}
		return l
	}
}

func (p *parser) mulE() Expr {
	l := p.unaryE()
	for {
		t := p.lx.peek(ModeEval)
		if t.Kind == Op && (t.Text == "*" || t.Text == "/" || t.Text == "%") {
			p.lx.next(ModeEval)
			l = &Binary{Op: t.Text, L: l, R: p.unaryE()}
			continue
		}
		return l
	}
}

func (p *parser) unaryE() Expr {
	t := p.lx.peek(ModeEval)
	if t.Kind == Op && (t.Text == "-" || t.Text == "+") {
		p.lx.next(ModeEval)
		p.enter(t.Pos)
		defer p.leave()
		if t.Text == "+" {
			return p.unaryE()
		}
		return &Unary{Op: "-", X: p.unaryE()}
	}
	return p.primaryE()
}

func (p *parser) primaryE() Expr {
	t := p.lx.next(ModeEval)
	switch t.Kind {
	case Number:
		v, err := strconv.ParseFloat(t.Text, 64)
		if err != nil {
			p.fail(t.Pos, "bad number %q", t.Text)
		}
		return &NumLit{Text: t.Text, Value: v}
	case String:
		return &StrLit{Value: t.Text}
	case Quoted:
		return &FieldRef{Name: t.Text}
	case LParen:
		p.enter(t.Pos)
		e := p.expr()
		p.expect(RParen, ModeEval)
		p.leave()
		return e
	case LBracket:
		return &SubsearchVal{Pipeline: p.pipeline(true)}
	case Ident:
		if p.lx.peek(ModeEval).Kind == LParen {
			p.lx.next(ModeEval)
			c := &Call{Func: strings.ToLower(t.Text)}
			if p.lx.peek(ModeEval).Kind == RParen {
				p.lx.next(ModeEval)
				return c
			}
			p.enter(t.Pos)
			defer p.leave()
			for {
				c.Args = append(c.Args, p.expr())
				n := p.lx.next(ModeEval)
				if n.Kind == Comma {
					continue
				}
				if n.Kind == RParen {
					return c
				}
				p.fail(n.Pos, "expected ',' or ')' in call to %s, found %s", c.Func, n)
			}
		}
		return &FieldRef{Name: t.Text}
	}
	p.fail(t.Pos, "unexpected %s in expression", t)
	return nil
}

func (p *parser) evalCmd() *EvalCmd {
	cmd := &EvalCmd{}
	for {
		name := p.lx.next(ModeEval)
		if name.Kind != Ident && name.Kind != Quoted {
			p.fail(name.Pos, "eval expects field = expression, found %s", name)
		}
		eq := p.lx.next(ModeEval)
		if eq.Kind != Op || eq.Text != "=" {
			p.fail(eq.Pos, "expected '=' after %s in eval, found %s", name.Text, eq)
		}
		cmd.Assigns = append(cmd.Assigns, Assign{Field: name.Text, Expr: p.expr()})
		if p.lx.peek(ModeEval).Kind == Comma {
			p.lx.next(ModeEval)
			continue
		}
		return cmd
	}
}

// ---- argument helpers ----------------------------------------------------

// fieldList reads words and strings separated by optional commas until the
// end of the command. Each field may be followed by nothing else.
func (p *parser) fieldList(sub bool) []string {
	var out []string
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return out
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case Word, String:
			out = append(out, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in field list", t)
		}
	}
}

// option reads `name=value` if the next tokens form one. It returns false
// and leaves the input untouched otherwise.
func (p *parser) option() (name, value string, ok bool) {
	st := p.lx.save()
	t := p.lx.next(ModeSearch)
	if t.Kind != Word {
		p.lx.restore(st)
		return "", "", false
	}
	eq := p.lx.peek(ModeSearch)
	if eq.Kind != Op || eq.Text != "=" {
		p.lx.restore(st)
		return "", "", false
	}
	p.lx.next(ModeSearch)
	v := p.lx.next(ModeSearch)
	if v.Kind != Word && v.Kind != String {
		p.fail(v.Pos, "expected a value for option %s, found %s", t.Text, v)
	}
	return strings.ToLower(t.Text), v.Text, true
}

func (p *parser) intOption(name, value string, pos int) int {
	n, err := strconv.Atoi(value)
	if err != nil {
		p.fail(pos, "option %s needs a whole number, got %q", name, value)
	}
	return n
}

func parseBool(s string) bool {
	switch strings.ToLower(s) {
	case "t", "true", "1", "yes", "y":
		return true
	}
	return false
}

func (p *parser) fieldsCmd(sub bool) *FieldsCmd {
	cmd := &FieldsCmd{}
	t := p.lx.peek(ModeSearch)
	if t.Kind == Word && (t.Text == "-" || t.Text == "+") {
		p.lx.next(ModeSearch)
		cmd.Remove = t.Text == "-"
	} else if t.Kind == Word && len(t.Text) > 1 && (t.Text[0] == '-' || t.Text[0] == '+') {
		p.lx.next(ModeSearch)
		cmd.Remove = t.Text[0] == '-'
		cmd.Fields = append(cmd.Fields, t.Text[1:])
	}
	cmd.Fields = append(cmd.Fields, p.fieldList(sub)...)
	if len(cmd.Fields) == 0 {
		p.fail(t.Pos, "fields needs at least one field")
	}
	return cmd
}

func (p *parser) renameCmd(sub bool) *RenameCmd {
	cmd := &RenameCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			if len(cmd.Pairs) == 0 {
				p.fail(t.Pos, "rename needs old AS new")
			}
			return cmd
		}
		if t.Kind == Comma {
			p.lx.next(ModeSearch)
			continue
		}
		from := p.renameName("a field name in rename")
		as := p.lx.next(ModeSearch)
		if as.Kind != Word || !strings.EqualFold(as.Text, "as") {
			p.fail(as.Pos, "expected AS after %s in rename, found %s", from, as)
		}
		toPos := p.lx.peek(ModeSearch).Pos
		to := p.renameName("a new field name after AS")
		if WildcardCount(from) != WildcardCount(to) {
			p.fail(toPos, "rename wildcard mismatch: %q AS %q; both names need the same number of *", from, to)
		}
		cmd.Pairs = append(cmd.Pairs, RenamePair{From: from, To: to})
	}
}

// renameName reads a field name for rename. An unquoted name may carry a
// parenthesized part written without spaces, as stats names its output:
// `rename avg(bytes) AS avg_bytes`, `rename count(*) AS *`.
func (p *parser) renameName(what string) string {
	t := p.lx.next(ModeSearch)
	if t.Kind == String {
		return t.Text
	}
	if t.Kind != Word {
		p.fail(t.Pos, "expected %s, found %s", what, t)
	}
	end := t.Pos + len(t.Text)
	for {
		lp := p.lx.peek(ModeSearch)
		if lp.Kind != LParen || lp.Pos != end {
			break
		}
		depth := 0
		for {
			x := p.lx.next(ModeSearch)
			switch x.Kind {
			case LParen:
				depth++
			case RParen:
				depth--
			case EOF, Pipe:
				p.fail(x.Pos, "unbalanced parentheses in field name %s", p.src[t.Pos:end])
			}
			end = x.Pos + len(x.Text)
			if depth == 0 {
				break
			}
		}
		// A word glued to the closing parenthesis continues the name.
		if w := p.lx.peek(ModeSearch); w.Kind == Word && w.Pos == end {
			p.lx.next(ModeSearch)
			end = w.Pos + len(w.Text)
		}
	}
	return p.src[t.Pos:end]
}

// aggs parses a stats-style argument list: aggregations, options, and an
// optional BY clause. Options whose names are in opts are collected there.
func (p *parser) aggs(sub bool, opts map[string]string) (aggs []Agg, by []string, found map[string]string) {
	found = map[string]string{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return
		}
		if t.Kind == Comma {
			p.lx.next(ModeSearch)
			continue
		}
		if t.Kind != Word {
			p.fail(t.Pos, "unexpected %s in aggregation list", t)
		}
		if strings.EqualFold(t.Text, "by") {
			p.lx.next(ModeSearch)
			by = p.fieldList(sub)
			if len(by) == 0 {
				p.fail(t.Pos, "BY needs at least one field")
			}
			return
		}
		if name, value, ok := p.option(); ok {
			if _, known := opts[name]; !known {
				p.fail(t.Pos, "unknown option %s", name)
			}
			found[name] = value
			continue
		}
		aggs = append(aggs, p.aggTerm())
	}
}

// aggTerm reads one aggregation: `fn`, `fn(field)` or `fn(eval(expr))`,
// with an optional `AS name`.
func (p *parser) aggTerm() Agg {
	t := p.lx.next(ModeSearch)
	if t.Kind != Word {
		p.fail(t.Pos, "unexpected %s in aggregation list", t)
	}
	agg := Agg{Func: strings.ToLower(t.Text)}
	if p.lx.peek(ModeSearch).Kind == LParen {
		p.lx.next(ModeSearch)
		inner := p.lx.peek(ModeSearch)
		switch {
		case inner.Kind == RParen:
		case inner.Kind == Word && strings.EqualFold(inner.Text, "eval"):
			st := p.lx.save()
			p.lx.next(ModeSearch)
			if p.lx.peek(ModeSearch).Kind == LParen {
				p.lx.next(ModeSearch)
				agg.Expr = p.expr()
				p.expect(RParen, ModeEval)
			} else {
				p.lx.restore(st)
				f := p.lx.next(ModeSearch)
				agg.Field = f.Text
			}
		case inner.Kind == Word || inner.Kind == String:
			p.lx.next(ModeSearch)
			agg.Field = inner.Text
		default:
			p.fail(inner.Pos, "expected a field name in %s(), found %s", agg.Func, inner)
		}
		p.expect(RParen, ModeSearch)
	}
	if as := p.lx.peek(ModeSearch); as.Kind == Word && strings.EqualFold(as.Text, "as") {
		p.lx.next(ModeSearch)
		alias := p.lx.next(ModeSearch)
		if alias.Kind != Word && alias.Kind != String {
			p.fail(alias.Pos, "expected a name after AS, found %s", alias)
		}
		agg.Alias = alias.Text
	}
	return agg
}

func (p *parser) sortCmd(sub bool) *SortCmd {
	cmd := &SortCmd{Limit: -1}
	cmd.Keys = p.sortKeys(sub, &cmd.Limit)
	if len(cmd.Keys) == 0 {
		p.fail(p.lx.pos, "sort needs at least one field")
	}
	return cmd
}

// sortKeys reads a sort clause to the end of the command: `-a, +b`,
// `- a`, `num(a)`, `a desc`. With limit set, a leading number is a count.
func (p *parser) sortKeys(sub bool, limit *int) []SortKey {
	var keys []SortKey
	first := true
	pendingDesc := 0 // 1 = next key desc, 2 = next key asc
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		p.lx.next(ModeSearch)
		if t.Kind == Comma {
			continue
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in sort", t)
		}
		if first {
			first = false
			if n, err := strconv.Atoi(t.Text); err == nil && limit != nil {
				*limit = n
				continue
			}
		}
		if t.Kind == Word {
			switch t.Text {
			case "-":
				pendingDesc = 1
				continue
			case "+":
				pendingDesc = 2
				continue
			}
			switch strings.ToLower(t.Text) {
			case "desc", "d":
				if len(keys) == 0 {
					p.fail(t.Pos, "desc must follow a field")
				}
				for i := range keys {
					keys[i].Desc = true
				}
				continue
			case "asc", "a":
				continue
			}
		}
		key := SortKey{Field: t.Text}
		if t.Kind == Word {
			if strings.HasPrefix(key.Field, "-") {
				key.Desc = true
				key.Field = key.Field[1:]
			} else if strings.HasPrefix(key.Field, "+") {
				key.Field = key.Field[1:]
			}
		}
		if pendingDesc == 1 {
			key.Desc = true
		}
		pendingDesc = 0
		// sort num(field), str(field), ip(field), auto(field): keep the field.
		if p.lx.peek(ModeSearch).Kind == LParen {
			switch strings.ToLower(key.Field) {
			case "num", "str", "ip", "auto":
				p.lx.next(ModeSearch)
				f := p.lx.next(ModeSearch)
				if f.Kind != Word && f.Kind != String {
					p.fail(f.Pos, "expected a field inside %s(), found %s", key.Field, f)
				}
				key.Field = f.Text
				p.expect(RParen, ModeSearch)
			}
		}
		keys = append(keys, key)
	}
	return keys
}

// headCmd parses `head [N | (expr)] [limit=N] [keeplast=bool] [null=bool]`.
// A count and an expression may both be given; the stricter one wins, as
// in Splunk. A count and limit= together are an error.
func (p *parser) headCmd(sub bool) *HeadCmd {
	cmd := &HeadCmd{N: -1}
	counted := false
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if t.Kind == LParen {
			if cmd.Expr != nil {
				p.fail(t.Pos, "head takes a single (expression)")
			}
			p.lx.next(ModeSearch)
			cmd.Expr = p.expr()
			p.expect(RParen, ModeEval)
			continue
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "limit":
				if counted {
					p.fail(t.Pos, "head takes a count or limit=, not both")
				}
				cmd.N = p.intOption(name, value, t.Pos)
				counted = true
			case "keeplast":
				cmd.KeepLast = parseBool(value)
			case "null":
				cmd.Null = parseBool(value)
			default:
				p.fail(t.Pos, "unknown head option %s", name)
			}
			continue
		}
		n := p.lx.next(ModeSearch)
		v, err := strconv.Atoi(n.Text)
		if n.Kind != Word || err != nil {
			p.fail(n.Pos, "head expects a count or a (expression), found %s", n)
		}
		if counted {
			p.fail(n.Pos, "head takes a count or limit=, not both")
		}
		cmd.N = v
		counted = true
	}
	if cmd.N < -1 || (counted && cmd.N < 0) {
		p.fail(p.lx.pos, "head needs a count of zero or more")
	}
	if !counted && cmd.Expr == nil {
		cmd.N = 10
	}
	return cmd
}

// dedupCmd parses `dedup [N] field... [keepevents=bool] [keepempty=bool]
// [consecutive=bool] [sortby (+|-)field...]`.
func (p *parser) dedupCmd(sub bool) *DedupCmd {
	cmd := &DedupCmd{Count: 1}
	t := p.lx.peek(ModeSearch)
	if t.Kind == Word {
		if n, err := strconv.Atoi(t.Text); err == nil {
			if n < 1 {
				p.fail(t.Pos, "dedup needs a count of one or more, got %d", n)
			}
			cmd.Count = n
			p.lx.next(ModeSearch)
		}
	}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if t.Kind == Word && strings.EqualFold(t.Text, "sortby") {
			p.lx.next(ModeSearch)
			cmd.SortBy = p.sortKeys(sub, nil)
			if len(cmd.SortBy) == 0 {
				p.fail(t.Pos, "sortby needs at least one field")
			}
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "keepevents":
				cmd.KeepEvents = parseBool(value)
			case "keepempty":
				cmd.KeepEmpty = parseBool(value)
			case "consecutive":
				cmd.Consecutive = parseBool(value)
			default:
				p.fail(t.Pos, "unknown dedup option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind == Comma {
			continue
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in dedup", t)
		}
		cmd.Fields = append(cmd.Fields, t.Text)
	}
	if len(cmd.Fields) == 0 {
		p.fail(p.lx.pos, "dedup needs at least one field")
	}
	return cmd
}

func (p *parser) topCmd(sub bool, rare bool) *TopCmd {
	cmd := &TopCmd{Rare: rare, Limit: 10, ShowCount: true, ShowPerc: true, CountField: "count", PercentField: "percent", OtherStr: "OTHER"}
	first := true
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if t.Kind == Word && strings.EqualFold(t.Text, "by") {
			p.lx.next(ModeSearch)
			cmd.By = p.fieldList(sub)
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "limit":
				cmd.Limit = p.intOption(name, value, t.Pos)
			case "showcount":
				cmd.ShowCount = parseBool(value)
			case "showperc":
				cmd.ShowPerc = parseBool(value)
			case "countfield":
				cmd.CountField = value
			case "percentfield":
				cmd.PercentField = value
			case "useother":
				cmd.UseOther = parseBool(value)
			case "otherstr":
				cmd.OtherStr = value
			default:
				p.fail(t.Pos, "unknown %s option %s", cmd.Name(), name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind == Comma {
			continue
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in %s", t, cmd.Name())
		}
		if first {
			first = false
			if n, err := strconv.Atoi(t.Text); err == nil {
				cmd.Limit = n
				continue
			}
		}
		cmd.Fields = append(cmd.Fields, t.Text)
	}
	if len(cmd.Fields) == 0 {
		p.fail(p.lx.pos, "%s needs at least one field", cmd.Name())
	}
	if cmd.Limit < 0 {
		p.fail(p.lx.pos, "%s needs a limit of zero or more", cmd.Name())
	}
	return cmd
}

func (p *parser) timechartCmd(sub bool) *TimechartCmd {
	aggs, by, opts := p.aggs(sub, map[string]string{"span": "", "limit": "", "usenull": "", "nullstr": "", "useother": "", "otherstr": "", "cont": ""})
	cmd := &TimechartCmd{Span: opts["span"], Aggs: aggs, Limit: 10, UseOther: true, OtherStr: "OTHER", UseNull: true, NullStr: "NULL", Cont: true}
	if len(by) > 1 {
		p.fail(p.lx.pos, "timechart supports a single BY field")
	}
	if len(by) == 1 {
		cmd.By = by[0]
	}
	if len(cmd.Aggs) == 0 {
		cmd.Aggs = []Agg{{Func: "count"}}
	}
	if v, ok := opts["limit"]; ok {
		cmd.Limit, cmd.Bottom = p.seriesLimit("timechart", v, p.lx.pos)
	}
	if v, ok := opts["useother"]; ok {
		cmd.UseOther = parseBool(v)
	}
	if v, ok := opts["otherstr"]; ok {
		cmd.OtherStr = v
	}
	if v, ok := opts["usenull"]; ok {
		cmd.UseNull = parseBool(v)
	}
	if v, ok := opts["nullstr"]; ok {
		cmd.NullStr = v
	}
	if v, ok := opts["cont"]; ok {
		cmd.Cont = parseBool(v)
	}
	return cmd
}

// seriesLimit reads timechart's and chart's limit=: N, topN or bottomN.
func (p *parser) seriesLimit(cmd, v string, pos int) (limit int, bottom bool) {
	n := strings.ToLower(v)
	switch {
	case strings.HasPrefix(n, "top"):
		n = n[3:]
	case strings.HasPrefix(n, "bottom"):
		n = n[6:]
		bottom = true
	}
	limit, err := strconv.Atoi(n)
	if err != nil || limit < 0 {
		p.fail(pos, "%s limit needs a count of zero or more, optionally after top or bottom, got %q", cmd, v)
	}
	return limit, bottom
}

func (p *parser) binCmd(sub bool) *BinCmd {
	cmd := &BinCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "span":
				cmd.Span = value
			default:
				p.fail(t.Pos, "bin option %s is not supported yet", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind == Word && strings.EqualFold(t.Text, "as") {
			as := p.lx.next(ModeSearch)
			if as.Kind != Word && as.Kind != String {
				p.fail(as.Pos, "expected a field name after AS, found %s", as)
			}
			cmd.As = as.Text
			continue
		}
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in bin", t)
		}
		if cmd.Field != "" {
			p.fail(t.Pos, "bin takes a single field, found a second: %s", t.Text)
		}
		cmd.Field = t.Text
	}
	if cmd.Field == "" {
		p.fail(p.lx.pos, "bin needs a field")
	}
	if cmd.Span == "" {
		p.fail(p.lx.pos, "bin needs span=")
	}
	return cmd
}

func (p *parser) rexCmd(sub bool) *RexCmd {
	cmd := &RexCmd{Field: "_raw", MaxMatch: 1}
	sed := false
	regexPos := 0
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "field":
				cmd.Field = value
			case "max_match":
				cmd.MaxMatch = p.intOption(name, value, t.Pos)
				if cmd.MaxMatch < 0 {
					p.fail(t.Pos, "rex max_match needs zero (all matches) or more")
				}
			case "mode":
				if !strings.EqualFold(value, "sed") {
					p.fail(t.Pos, "rex mode=%s is not a mode; the only one is mode=sed", value)
				}
				sed = true
			default:
				p.fail(t.Pos, "unknown rex option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind != String {
			p.fail(t.Pos, "rex expects a quoted regular expression, found %s", t)
		}
		if cmd.Regex != "" {
			p.fail(t.Pos, "rex takes a single regular expression")
		}
		cmd.Regex = t.Text
		regexPos = t.Pos
	}
	if cmd.Regex == "" {
		p.fail(p.lx.pos, "rex needs a regular expression")
	}
	if sed {
		expr, err := ParseSed(cmd.Regex)
		if err != nil {
			p.fail(regexPos, "rex mode=sed: %v", err)
		}
		cmd.Sed = expr
	}
	return cmd
}

// fillnullCmd parses `fillnull [value=<string>] [<field>...]`. The value
// defaults to 0, as in Splunk.
func (p *parser) fillnullCmd(sub bool) *FillnullCmd {
	cmd := &FillnullCmd{Value: "0"}
	seen := map[string]bool{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return cmd
		}
		if name, value, ok := p.option(); ok {
			if name != "value" {
				p.fail(t.Pos, "unknown fillnull option %s", name)
			}
			cmd.Value = value
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
			continue
		case Word, String:
		default:
			p.fail(t.Pos, "unexpected %s in fillnull", t)
		}
		if strings.Contains(t.Text, "*") {
			p.fail(t.Pos, "fillnull field names cannot have wildcards yet: %s", t.Text)
		}
		if !seen[t.Text] {
			seen[t.Text] = true
			cmd.Fields = append(cmd.Fields, t.Text)
		}
	}
}

// optionAhead reports whether the next tokens are `name=`, leaving the
// input untouched.
func (p *parser) optionAhead() bool {
	st := p.lx.save()
	defer p.lx.restore(st)
	if p.lx.next(ModeSearch).Kind != Word {
		return false
	}
	eq := p.lx.peek(ModeSearch)
	return eq.Kind == Op && eq.Text == "="
}

func isKeyword(t Token, words ...string) bool {
	if t.Kind != Word {
		return false
	}
	for _, w := range words {
		if strings.EqualFold(t.Text, w) {
			return true
		}
	}
	return false
}

// chartCmd parses `chart [options] agg... [over <row> [by <column>] |
// by <row> [<column>]]`. Options may also follow the split fields, as
// Splunk accepts them there.
func (p *parser) chartCmd(sub bool) *ChartCmd {
	cmd := &ChartCmd{Limit: 10, UseOther: true, OtherStr: "OTHER", UseNull: true, NullStr: "NULL"}
	var by []string
	sawBy := false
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
			switch name {
			case "limit":
				cmd.Limit, cmd.Bottom = p.seriesLimit("chart", value, t.Pos)
			case "useother":
				cmd.UseOther = parseBool(value)
			case "otherstr":
				cmd.OtherStr = value
			case "usenull":
				cmd.UseNull = parseBool(value)
			case "nullstr":
				cmd.NullStr = value
			case "span":
				cmd.Span = value
			case "bins":
				cmd.Bins = p.intOption(name, value, t.Pos)
				if cmd.Bins < 1 {
					p.fail(t.Pos, "chart bins needs one or more")
				}
			case "minspan", "start", "end", "aligntime", "cont", "format", "sep", "agg":
				p.fail(t.Pos, "chart option %s is not supported yet", name)
			default:
				p.fail(t.Pos, "unknown chart option %s", name)
			}
			continue
		}
		switch {
		case isKeyword(t, "over"):
			p.lx.next(ModeSearch)
			if cmd.Over != "" || sawBy {
				p.fail(t.Pos, "chart takes OVER once, before BY")
			}
			f := p.lx.next(ModeSearch)
			if f.Kind != Word && f.Kind != String {
				p.fail(f.Pos, "expected a field name after OVER, found %s", f)
			}
			cmd.Over = f.Text
			continue
		case isKeyword(t, "by"):
			p.lx.next(ModeSearch)
			if sawBy {
				p.fail(t.Pos, "chart takes a single BY clause")
			}
			sawBy = true
			for {
				f := p.lx.peek(ModeSearch)
				if atEnd(f, sub) || isKeyword(f, "over", "by", "where") || p.optionAhead() {
					break
				}
				p.lx.next(ModeSearch)
				if f.Kind == Comma {
					continue
				}
				if f.Kind != Word && f.Kind != String {
					p.fail(f.Pos, "unexpected %s in chart's BY clause", f)
				}
				by = append(by, f.Text)
			}
			if len(by) == 0 {
				p.fail(t.Pos, "BY needs at least one field")
			}
			continue
		case isKeyword(t, "where"):
			p.lx.next(ModeSearch)
			if cmd.Where != nil {
				p.fail(t.Pos, "chart takes a single where clause")
			}
			cmd.Where = p.chartWhere(t.Pos)
			continue
		case cmd.Over != "" || sawBy:
			p.fail(t.Pos, "unexpected %s after chart's split fields", t)
		}
		cmd.Aggs = append(cmd.Aggs, p.aggTerm())
	}
	switch {
	case cmd.Over != "":
		if len(by) > 1 {
			p.fail(p.lx.pos, "chart OVER takes a single BY field, found %d", len(by))
		}
		if len(by) == 1 {
			cmd.By = by[0]
		}
	case len(by) > 2:
		p.fail(p.lx.pos, "chart takes at most two BY fields, found %d", len(by))
	case len(by) > 0:
		cmd.Over = by[0]
		if len(by) == 2 {
			cmd.By = by[1]
		}
	}
	if len(cmd.Aggs) == 0 {
		p.fail(p.lx.pos, "chart needs at least one aggregation")
	}
	if cmd.By != "" && cmd.By == cmd.Over {
		p.fail(p.lx.pos, "chart needs two different fields to split by, got %s twice", cmd.By)
	}
	if cmd.Span != "" && cmd.Over == "" {
		p.fail(p.lx.pos, "chart span= needs a row field to bucket (OVER, or the first BY field)")
	}
	if cmd.Bins > 0 && cmd.Over == "" {
		p.fail(p.lx.pos, "chart bins= needs a row field to bucket (OVER, or the first BY field)")
	}
	if cmd.Bins > 0 && cmd.Span != "" {
		cmd.Bins = 0 // span= sets the buckets itself, as in Splunk
	}
	if cmd.Where != nil && cmd.By == "" {
		p.fail(p.lx.pos, "chart's where clause filters the columns, so it needs a column field (BY after OVER, or a second BY field)")
	}
	return cmd
}

// chartWhere parses chart's where clause after the word: `<agg> in topN`,
// `<agg> notin bottomN` or `<agg> <op> <number>`, where agg is count,
// sum, avg, min or max of a column's cells.
func (p *parser) chartWhere(pos int) *ChartWhere {
	w := &ChartWhere{}
	t := p.lx.next(ModeSearch)
	if t.Kind != Word {
		p.fail(t.Pos, "chart's where clause needs count, sum, avg, min or max, found %s", t)
	}
	w.Agg = strings.ToLower(t.Text)
	switch w.Agg {
	case "count", "sum", "avg", "min", "max":
	default:
		p.fail(t.Pos, "chart's where clause needs count, sum, avg, min or max, found %s", t.Text)
	}
	op := p.lx.next(ModeSearch)
	switch {
	case isKeyword(op, "in", "notin"):
		w.NotIn = strings.EqualFold(op.Text, "notin")
		which := p.lx.next(ModeSearch)
		if which.Kind != Word {
			p.fail(which.Pos, "expected topN or bottomN after %s, found %s", op.Text, which)
		}
		text := strings.ToLower(which.Text)
		n := ""
		switch {
		case strings.HasPrefix(text, "top"):
			n = text[3:]
		case strings.HasPrefix(text, "bottom"):
			n = text[6:]
		default:
			p.fail(which.Pos, "expected topN or bottomN after %s, found %s", op.Text, which.Text)
		}
		if n == "" {
			num := p.lx.next(ModeSearch)
			n = num.Text
		}
		count, err := strconv.Atoi(n)
		if err != nil || count <= 0 {
			p.fail(which.Pos, "chart's where clause needs a count of one or more after top or bottom, got %q", n)
		}
		if strings.HasPrefix(text, "top") {
			w.Top = count
		} else {
			w.Bottom = count
		}
	case op.Kind == Op:
		switch op.Text {
		case ">", ">=", "<", "<=", "!=":
			w.Op = op.Text
		case "=", "==":
			w.Op = "="
		default:
			p.fail(op.Pos, "chart's where clause needs in, notin or a comparison after %s, found %s", w.Agg, op.Text)
		}
		v := p.lx.next(ModeSearch)
		f, err := strconv.ParseFloat(v.Text, 64)
		if v.Kind != Word || err != nil {
			p.fail(v.Pos, "chart's where clause compares with a number, found %s", v)
		}
		w.Value = f
	default:
		p.fail(op.Pos, "chart's where clause needs in, notin or a comparison after %s, found %s", w.Agg, op)
	}
	return w
}

// optionExpr parses an option's value as an eval expression, as
// streamstats reads reset_before="(x > 1)".
func (p *parser) optionExpr(cmd, name, value string, pos int) (e Expr) {
	sub := &parser{lx: &lexer{src: value}, src: value, depth: p.depth}
	defer func() {
		if r := recover(); r != nil {
			pe, ok := r.(*ParseError)
			if !ok {
				panic(r)
			}
			p.fail(pos, "%s %s: %s", cmd, name, pe.Msg)
		}
	}()
	if strings.TrimSpace(value) == "" {
		sub.fail(0, "needs an expression")
	}
	e = sub.expr()
	if t := sub.lx.peek(ModeEval); t.Kind != EOF {
		sub.fail(t.Pos, "unexpected %s after the expression", t)
	}
	if sub.lx.err != nil {
		panic(sub.lx.err)
	}
	return e
}

// spathCmd parses `spath [input=<field>] [output=<field>] [path=<path> |
// <path>]`.
func (p *parser) spathCmd(sub bool) *SpathCmd {
	cmd := &SpathCmd{Input: "_raw"}
	pathPos := 0
	setPath := func(v string, pos int) {
		if cmd.Path != "" {
			p.fail(pos, "spath takes a single path")
		}
		cmd.Path, pathPos = v, pos
	}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "input":
				cmd.Input = value
			case "output":
				cmd.Output = value
			case "path":
				setPath(value, t.Pos)
			default:
				p.fail(t.Pos, "unknown spath option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in spath", t)
		}
		setPath(t.Text, t.Pos)
	}
	if cmd.Path == "" {
		if cmd.Output != "" {
			p.fail(p.lx.pos, "spath output= needs a path")
		}
		return cmd
	}
	steps, err := ParseSpathPath(cmd.Path)
	if err != nil {
		p.fail(pathPos, "%v", err)
	}
	cmd.Steps = steps
	return cmd
}

// mvexpandCmd parses `mvexpand <field> [limit=<int>]`.
func (p *parser) mvexpandCmd(sub bool) *MvexpandCmd {
	cmd := &MvexpandCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			if name != "limit" {
				p.fail(t.Pos, "unknown mvexpand option %s", name)
			}
			cmd.Limit = p.intOption(name, value, t.Pos)
			if cmd.Limit < 0 {
				p.fail(t.Pos, "mvexpand limit needs zero (every value) or more")
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "unexpected %s in mvexpand", t)
		}
		if cmd.Field != "" {
			p.fail(t.Pos, "mvexpand takes a single field, found a second: %s", t.Text)
		}
		cmd.Field = t.Text
	}
	if cmd.Field == "" {
		p.fail(p.lx.pos, "mvexpand needs a field")
	}
	return cmd
}

// streamstatsCmd parses `streamstats [current=<bool>] [window=<int>]
// [global=<bool>] agg... [by fields]`.
func (p *parser) streamstatsCmd(sub bool, pos int) *StreamstatsCmd {
	known := map[string]string{"current": "", "window": "", "global": "", "allnum": "",
		"reset_on_change": "", "reset_before": "", "reset_after": "", "time_window": ""}
	aggs, by, opts := p.aggs(sub, known)
	cmd := &StreamstatsCmd{Aggs: aggs, By: by, Current: true, Global: true}
	if v, ok := opts["allnum"]; ok {
		cmd.AllNum = parseBool(v)
	}
	if v, ok := opts["reset_on_change"]; ok {
		cmd.ResetOnChange = parseBool(v)
		if cmd.ResetOnChange && len(by) == 0 {
			p.fail(pos, "streamstats reset_on_change needs BY fields to watch for a change")
		}
	}
	if v, ok := opts["reset_before"]; ok {
		cmd.ResetBefore = p.optionExpr("streamstats", "reset_before", v, pos)
	}
	if v, ok := opts["reset_after"]; ok {
		cmd.ResetAfter = p.optionExpr("streamstats", "reset_after", v, pos)
	}
	if v, ok := opts["time_window"]; ok {
		cmd.TimeWindow = v
		if _, both := opts["window"]; both {
			p.fail(pos, "streamstats takes window= or time_window=, not both")
		}
	}
	if v, ok := opts["current"]; ok {
		cmd.Current = parseBool(v)
	}
	if v, ok := opts["global"]; ok {
		cmd.Global = parseBool(v)
	}
	if v, ok := opts["window"]; ok {
		cmd.Window = p.intOption("window", v, pos)
		if cmd.Window < 0 {
			p.fail(pos, "streamstats window needs zero (every result) or more")
		}
	}
	if len(cmd.Aggs) == 0 {
		p.fail(pos, "streamstats needs at least one aggregation")
	}
	return cmd
}
