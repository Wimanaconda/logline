// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strings"
)

// Pipeline is a parsed SPL search: a sequence of commands separated by pipes.
type Pipeline struct {
	Commands []Command
}

// Command is one stage of a pipeline.
type Command interface {
	Name() string
}

// SearchCmd filters events. It is the implicit first command of every search
// and may also appear later in a pipeline. Time modifiers found at the top
// level of the expression are lifted into Earliest and Latest.
type SearchCmd struct {
	Expr     SearchExpr // nil means match everything
	Earliest string
	Latest   string
}

func (*SearchCmd) Name() string { return "search" }

// SearchExpr is a node of a search command's boolean expression.
type SearchExpr interface{ searchExpr() }

type AndExpr struct{ Terms []SearchExpr }
type OrExpr struct{ Terms []SearchExpr }
type NotExpr struct{ X SearchExpr }

// TermExpr is a free-text term matched against _raw. Unquoted terms may carry
// wildcards.
type TermExpr struct {
	Value  string
	Quoted bool
}

// CmpExpr compares a field with a literal: field=value, field!=value, field>n.
type CmpExpr struct {
	Field  string
	Op     string
	Value  string
	Quoted bool
}

// InExpr is `field IN (a, b, c)`.
type InExpr struct {
	Field  string
	Values []string
}

type SubsearchExpr struct{ Pipeline *Pipeline }

func (*AndExpr) searchExpr()       {}
func (*OrExpr) searchExpr()        {}
func (*NotExpr) searchExpr()       {}
func (*TermExpr) searchExpr()      {}
func (*CmpExpr) searchExpr()       {}
func (*InExpr) searchExpr()        {}
func (*SubsearchExpr) searchExpr() {}

type WhereCmd struct{ Expr Expr }

func (*WhereCmd) Name() string { return "where" }

type FieldsCmd struct {
	Remove bool
	Fields []string
}

func (*FieldsCmd) Name() string { return "fields" }

type RenameCmd struct{ Pairs []RenamePair }
type RenamePair struct{ From, To string }

func (*RenameCmd) Name() string { return "rename" }

type EvalCmd struct{ Assigns []Assign }
type Assign struct {
	Field string
	Expr  Expr
}

func (*EvalCmd) Name() string { return "eval" }

type StatsCmd struct {
	Aggs []Agg
	By   []string
}

func (*StatsCmd) Name() string { return "stats" }

// Agg is one aggregation such as count, avg(bytes) AS b, or count(eval(x>1)).
type Agg struct {
	Func  string // as written, lower-cased: count, dc, avg, perc95, p99 ...
	Field string // argument field, empty for bare count
	Expr  Expr   // set for fn(eval(...))
	Alias string
}

// Counting reports whether the aggregation counts events or distinct
// values (count and dc, in every spelling): over no events it is 0,
// where every other function has nothing to aggregate and is null.
func (a Agg) Counting() bool {
	switch a.Func {
	case "count", "c", "dc", "distinct_count", "estdc":
		return true
	}
	return false
}

// CountingNames lists the output names of the aggregations that count
// (Counting), in order: what a time bucket with no events reads 0 for,
// where the other aggregations read null.
func CountingNames(aggs []Agg) []string {
	var out []string
	for _, a := range aggs {
		if a.Counting() {
			out = append(out, a.DefaultName())
		}
	}
	return out
}

// DefaultName is the output column name Splunk would use without AS.
func (a Agg) DefaultName() string {
	if a.Alias != "" {
		return a.Alias
	}
	if a.Field == "" && a.Expr == nil {
		return a.Func
	}
	if a.Expr != nil {
		return a.Func + "(eval(" + FormatExpr(a.Expr) + "))"
	}
	return a.Func + "(" + a.Field + ")"
}

type SortCmd struct {
	Limit int // -1 means default (10000), 0 means unlimited
	Keys  []SortKey
}
type SortKey struct {
	Field string
	Desc  bool
}

func (*SortCmd) Name() string { return "sort" }

// HeadCmd keeps the first N results, or with Expr the results up to the
// first one for which the expression is false (or null, unless Null), and
// that one too with KeepLast. N is -1 when only the expression limits.
type HeadCmd struct {
	N        int
	Expr     Expr
	KeepLast bool
	Null     bool
}

func (*HeadCmd) Name() string { return "head" }

// DedupCmd keeps the first Count results for each combination of Fields,
// in SortBy order when one is given, which decides the results kept.
// KeepEmpty keeps the results without one of the fields, which are
// dropped otherwise; KeepEvents keeps every result, the duplicates with
// the fields removed; Consecutive only counts a result as a duplicate of
// the run of results with the same values right before it.
type DedupCmd struct {
	Count       int
	Fields      []string
	SortBy      []SortKey
	KeepEvents  bool
	KeepEmpty   bool
	Consecutive bool
}

func (*DedupCmd) Name() string { return "dedup" }

// TopCmd is top or rare. Limit 0 means every value; with UseOther the
// values past the limit are summed into one more row per group whose
// fields read OtherStr.
type TopCmd struct {
	Rare         bool
	Limit        int
	Fields       []string
	By           []string
	ShowCount    bool
	ShowPerc     bool
	CountField   string
	PercentField string
	UseOther     bool
	OtherStr     string
}

func (c *TopCmd) Name() string {
	if c.Rare {
		return "rare"
	}
	return "top"
}

// TimechartCmd is timechart. With a BY field, the Limit series with the
// largest sums (smallest with Bottom) are kept, 0 meaning all, and with
// UseOther the rest are summed into a series named OtherStr, as in Splunk.
type TimechartCmd struct {
	Span     string // "" or "auto" means automatic
	Aggs     []Agg
	By       string
	Limit    int
	Bottom   bool
	UseOther bool
	OtherStr string
	// UseNull counts events without the BY field under a series named
	// NullStr; without it they are left out. Cont fills the buckets no
	// event fell in; without it they are left out.
	UseNull bool
	NullStr string
	Cont    bool
}

func (*TimechartCmd) Name() string { return "timechart" }

type BinCmd struct {
	Field string
	Span  string
	As    string
}

func (*BinCmd) Name() string { return "bin" }

type TableCmd struct{ Fields []string }

func (*TableCmd) Name() string { return "table" }

// RexCmd extracts named groups from Field, up to MaxMatch matches each (0
// means all; more than one makes multivalue fields), or with Sed rewrites
// Field in place; Regex then holds the sed expression as written.
type RexCmd struct {
	Field    string
	Regex    string
	MaxMatch int
	Sed      *SedExpr
}

func (*RexCmd) Name() string { return "rex" }

// ChartCmd is chart: the aggregations per value of the row field (OVER, or
// the first BY field), and with a column field (BY after OVER, or the
// second BY field) one column per value of it, as timechart does over
// time. Limit, Bottom, UseOther and OtherStr filter those columns as in
// timechart; with UseNull, results without the column field count under
// a column named NullStr.
type ChartCmd struct {
	Aggs     []Agg
	Over     string
	By       string
	Limit    int
	Bottom   bool
	UseOther bool
	OtherStr string
	UseNull  bool
	NullStr  string
	// Span buckets the row field first, as bin does: a time span for a
	// time field, a number for a numeric one.
	Span string
	// Where keeps only the columns that pass it, in place of Limit.
	Where *ChartWhere
	// Bins, without Span, buckets the row field into at most that many
	// buckets: the smallest time span of timechart's list over the
	// search's range for _time, the smallest power of ten over the
	// values' range for a number.
	Bins int
}

func (*ChartCmd) Name() string { return "chart" }

// ChartWhere is chart's where clause: Agg (count, sum, avg, min or max)
// summarizes each column's cells of the first aggregation, and a column
// is kept when that summary is among the Top or Bottom N (NotIn: is
// not), or compares to Value by Op (>, >=, <, <=, =, !=).
type ChartWhere struct {
	Agg    string
	Top    int
	Bottom int
	NotIn  bool
	Op     string
	Value  float64
}

// EventstatsCmd adds the aggregations, computed over all results or per
// combination of the By fields, to every result.
type EventstatsCmd struct {
	Aggs []Agg
	By   []string
}

func (*EventstatsCmd) Name() string { return "eventstats" }

// StreamstatsCmd adds running aggregations to each result, over the
// results before it in order, per combination of the By fields: with
// Current the result itself counts too, and with a Window above 0 only
// the last Window results do. With Global (the default) a window with By
// fields is the last Window results of any group, of which the result's
// own group counts; without, each group has a window of its own.
type StreamstatsCmd struct {
	Aggs    []Agg
	By      []string
	Current bool
	Window  int
	Global  bool
	// ResetOnChange starts a new window whenever the BY fields' values
	// differ from the previous result's; ResetBefore starts one at a
	// result it holds for, ResetAfter after one. TimeWindow is a span:
	// the window is the results within that much time before this one,
	// in the stream's time order.
	ResetOnChange bool
	ResetBefore   Expr
	ResetAfter    Expr
	TimeWindow    string
	// AllNum leaves a numeric aggregation (sum, avg, min, max and the
	// rest that read numbers) empty where a value in its window is not
	// a number.
	AllNum bool
}

func (*StreamstatsCmd) Name() string { return "streamstats" }

// MvexpandCmd turns each result into one result per value of the
// multivalue Field, the first Limit values only when Limit is above 0.
type MvexpandCmd struct {
	Field string
	Limit int
}

func (*MvexpandCmd) Name() string { return "mvexpand" }

// FillnullCmd replaces null values with Value: in Fields, which are
// created where they do not exist, or with no Fields in every field of
// the results.
type FillnullCmd struct {
	Value  string
	Fields []string
}

func (*FillnullCmd) Name() string { return "fillnull" }

// GenericCmd is any command the parser does not know. Its raw arguments are
// kept so the planner can produce a precise "not supported yet" error.
type GenericCmd struct {
	Cmd  string
	Args []string
}

func (c *GenericCmd) Name() string { return c.Cmd }

// Expr is a node of an eval expression.
type Expr interface{ expr() }

type NumLit struct {
	Text  string
	Value float64
}
type StrLit struct{ Value string }
type FieldRef struct{ Name string }
type Binary struct {
	Op   string // AND OR = != < <= > >= LIKE + - * / % .
	L, R Expr
}
type Unary struct {
	Op string // NOT -
	X  Expr
}
type Call struct {
	Func string
	Args []Expr
}

// SubsearchVal is a [subsearch] inside an eval or where expression. The
// planner runs it and puts what it returns in its place
// (docs/LOOKUPS.md, "Subsearches in eval and where").
type SubsearchVal struct{ Pipeline *Pipeline }

func (*NumLit) expr()       {}
func (*StrLit) expr()       {}
func (*FieldRef) expr()     {}
func (*Binary) expr()       {}
func (*Unary) expr()        {}
func (*Call) expr()         {}
func (*SubsearchVal) expr() {}

// tooDeep is what Format writes for a tree nested more than MaxDepth
// levels (CheckDepth), which no parser builds.
var tooDeep = "<" + DepthMessage + ">"

// FormatExpr renders an eval expression back to canonical SPL text.
func FormatExpr(e Expr) string {
	if CheckDepth(e) != nil {
		return tooDeep
	}
	return formatExpr(e)
}

// sameLevel reports whether an operator binds as tightly as op and
// groups to the left with it, so that (a op b) op2 c needs no
// parentheses around a op b: a chain such as a + b - c formats without
// nesting a level for every operator.
func sameLevel(op, op2 string) bool {
	level := func(o string) int {
		switch o {
		case "OR":
			return 1
		case "AND":
			return 2
		case ".":
			return 3
		case "+", "-":
			return 4
		case "*", "/", "%":
			return 5
		}
		return 0
	}
	return level(op) != 0 && level(op) == level(op2)
}

func formatExpr(e Expr) string {
	switch x := e.(type) {
	case *NumLit:
		return x.Text
	case *StrLit:
		return fmt.Sprintf("%q", x.Value)
	case *FieldRef:
		if isPlainIdent(x.Name) {
			return x.Name
		}
		return "'" + x.Name + "'"
	case *Binary:
		l := formatExpr(x.L)
		if lb, ok := x.L.(*Binary); ok && sameLevel(lb.Op, x.Op) {
			l = strings.TrimSuffix(strings.TrimPrefix(l, "("), ")")
		}
		return "(" + l + " " + x.Op + " " + formatExpr(x.R) + ")"
	case *Unary:
		if x.Op == "NOT" {
			return "NOT " + formatExpr(x.X)
		}
		return x.Op + formatExpr(x.X)
	case *Call:
		parts := make([]string, len(x.Args))
		for i, a := range x.Args {
			parts[i] = formatExpr(a)
		}
		return x.Func + "(" + strings.Join(parts, ", ") + ")"
	case *SubsearchVal:
		return "[" + Format(x.Pipeline) + "]"
	}
	return "?"
}

// FormatSearch renders a search expression back to canonical SPL text.
func FormatSearch(e SearchExpr) string {
	if CheckDepth(e) != nil {
		return tooDeep
	}
	return formatSearch(e)
}

func formatSearch(e SearchExpr) string {
	switch x := e.(type) {
	case *AndExpr:
		return "(" + joinSearch(x.Terms, " AND ") + ")"
	case *OrExpr:
		return "(" + joinSearch(x.Terms, " OR ") + ")"
	case *NotExpr:
		return "NOT " + formatSearch(x.X)
	case *TermExpr:
		if x.Quoted {
			return fmt.Sprintf("%q", x.Value)
		}
		return x.Value
	case *CmpExpr:
		if x.Quoted {
			return fmt.Sprintf("%s%s%q", x.Field, x.Op, x.Value)
		}
		return x.Field + x.Op + x.Value
	case *InExpr:
		return x.Field + " IN (" + strings.Join(x.Values, ", ") + ")"
	case *SubsearchExpr:
		return "[" + Format(x.Pipeline) + "]"
	}
	return "?"
}

func joinSearch(terms []SearchExpr, sep string) string {
	parts := make([]string, len(terms))
	for i, t := range terms {
		parts[i] = formatSearch(t)
	}
	return strings.Join(parts, sep)
}

// Format renders a pipeline back to canonical SPL text. It is used for
// debugging output and for stable test fixtures, not for round-tripping user
// input byte for byte. A pipeline nested more than MaxDepth levels
// (CheckDepth) is not walked: it formats as a note saying so.
func Format(p *Pipeline) string {
	if CheckDepth(p) != nil {
		return tooDeep
	}
	parts := make([]string, 0, len(p.Commands))
	for _, c := range p.Commands {
		parts = append(parts, formatCommand(c))
	}
	s := strings.Join(parts, " | ")
	if len(p.Commands) > 0 {
		if _, ok := p.Commands[0].(*SearchCmd); !ok {
			s = "| " + s // a generating command, which a pipe introduces
		}
	}
	return s
}

// FormatCommand renders one command back to canonical SPL text, as
// Format does.
func FormatCommand(c Command) string {
	if CheckDepth(c) != nil {
		return tooDeep
	}
	return formatCommand(c)
}

func formatCommand(c Command) string {
	switch x := c.(type) {
	case *SearchCmd:
		var parts []string
		if x.Expr != nil {
			parts = append(parts, FormatSearch(x.Expr))
		}
		if x.Earliest != "" {
			parts = append(parts, "earliest="+x.Earliest)
		}
		if x.Latest != "" {
			parts = append(parts, "latest="+x.Latest)
		}
		return "search " + strings.Join(parts, " ")
	case *WhereCmd:
		return "where " + FormatExpr(x.Expr)
	case *FieldsCmd:
		sign := "+"
		if x.Remove {
			sign = "-"
		}
		return "fields " + sign + " " + strings.Join(x.Fields, ", ")
	case *RenameCmd:
		parts := make([]string, len(x.Pairs))
		for i, p := range x.Pairs {
			parts[i] = p.From + " AS " + p.To
		}
		return "rename " + strings.Join(parts, ", ")
	case *EvalCmd:
		parts := make([]string, len(x.Assigns))
		for i, a := range x.Assigns {
			parts[i] = a.Field + " = " + FormatExpr(a.Expr)
		}
		return "eval " + strings.Join(parts, ", ")
	case *StatsCmd:
		return "stats " + formatAggs(x.Aggs) + formatBy(x.By)
	case *SortCmd:
		limit := ""
		if x.Limit >= 0 {
			limit = fmt.Sprintf("%d ", x.Limit)
		}
		return "sort " + limit + formatSortKeys(x.Keys)
	case *HeadCmd:
		if x.Expr == nil {
			return fmt.Sprintf("head %d", x.N)
		}
		s := "head (" + FormatExpr(x.Expr) + ")"
		if x.N >= 0 {
			s += fmt.Sprintf(" limit=%d", x.N)
		}
		if x.KeepLast {
			s += " keeplast=true"
		}
		if x.Null {
			s += " null=true"
		}
		return s
	case *DedupCmd:
		s := "dedup "
		if x.Count != 1 {
			s += fmt.Sprintf("%d ", x.Count)
		}
		s += strings.Join(x.Fields, ", ")
		if x.KeepEvents {
			s += " keepevents=true"
		}
		if x.KeepEmpty {
			s += " keepempty=true"
		}
		if x.Consecutive {
			s += " consecutive=true"
		}
		if len(x.SortBy) > 0 {
			s += " sortby " + formatSortKeys(x.SortBy)
		}
		return s
	case *TopCmd:
		other := ""
		if x.UseOther {
			other = fmt.Sprintf(" useother=true otherstr=%q", x.OtherStr)
		}
		return fmt.Sprintf("%s limit=%d%s %s%s", x.Name(), x.Limit, other, strings.Join(x.Fields, ", "), formatBy(x.By))
	case *TimechartCmd:
		span := ""
		if x.Span != "" {
			span = "span=" + x.Span + " "
		}
		by := ""
		if x.By != "" {
			by = " by " + x.By
			if x.Limit != 10 || x.Bottom {
				dir := ""
				if x.Bottom {
					dir = "bottom"
				}
				span += fmt.Sprintf("limit=%s%d ", dir, x.Limit)
			}
			if !x.UseOther || x.OtherStr != "OTHER" {
				span += fmt.Sprintf("useother=%t otherstr=%q ", x.UseOther, x.OtherStr)
			}
		}
		return "timechart " + span + formatAggs(x.Aggs) + by
	case *BinCmd:
		s := "bin span=" + x.Span + " " + x.Field
		if x.As != "" {
			s += " AS " + x.As
		}
		return s
	case *TableCmd:
		return "table " + strings.Join(x.Fields, ", ")
	case *RexCmd:
		if x.Sed != nil {
			return fmt.Sprintf("rex field=%s mode=sed %q", x.Field, x.Regex)
		}
		s := fmt.Sprintf("rex field=%s %q", x.Field, x.Regex)
		if x.MaxMatch != 1 {
			s += fmt.Sprintf(" max_match=%d", x.MaxMatch)
		}
		return s
	case *ChartCmd:
		s := "chart "
		if x.By != "" {
			if x.Limit != 10 || x.Bottom {
				dir := ""
				if x.Bottom {
					dir = "bottom"
				}
				s += fmt.Sprintf("limit=%s%d ", dir, x.Limit)
			}
			if !x.UseOther || x.OtherStr != "OTHER" {
				s += fmt.Sprintf("useother=%t otherstr=%q ", x.UseOther, x.OtherStr)
			}
			if !x.UseNull || x.NullStr != "NULL" {
				s += fmt.Sprintf("usenull=%t nullstr=%q ", x.UseNull, x.NullStr)
			}
		}
		s += formatAggs(x.Aggs)
		if x.Over != "" {
			s += " over " + x.Over
		}
		if x.Bins > 0 {
			s += fmt.Sprintf(" bins=%d", x.Bins)
		}
		if x.By != "" {
			s += " by " + x.By
		}
		return s
	case *SpathCmd:
		s := "spath input=" + x.Input
		if x.Path != "" {
			s += " output=" + x.OutputField() + " path=" + x.Path
		}
		return s
	case *EventstatsCmd:
		return "eventstats " + formatAggs(x.Aggs) + formatBy(x.By)
	case *StreamstatsCmd:
		s := "streamstats "
		if !x.Current {
			s += "current=false "
		}
		if x.Window > 0 {
			s += fmt.Sprintf("window=%d ", x.Window)
			if !x.Global {
				s += "global=false "
			}
		}
		if x.AllNum {
			s += "allnum=true "
		}
		return s + formatAggs(x.Aggs) + formatBy(x.By)
	case *MvexpandCmd:
		if x.Limit > 0 {
			return fmt.Sprintf("mvexpand %s limit=%d", x.Field, x.Limit)
		}
		return "mvexpand " + x.Field
	case *FillnullCmd:
		s := fmt.Sprintf("fillnull value=%q", x.Value)
		if len(x.Fields) > 0 {
			s += " " + strings.Join(x.Fields, ", ")
		}
		return s
	case *GenericCmd:
		return x.Cmd + " " + strings.Join(x.Args, " ")
	}
	if s, ok := formatTransaction(c); ok {
		return s
	}
	if s, ok := formatCombine(c); ok {
		return s
	}
	if s, ok := formatKnowledge(c); ok {
		return s
	}
	if s, ok := formatEveryday(c); ok {
		return s
	}
	return c.Name()
}

func formatSortKeys(keys []SortKey) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		sign := "+"
		if k.Desc {
			sign = "-"
		}
		parts[i] = sign + k.Field
	}
	return strings.Join(parts, ", ")
}

func formatAggs(aggs []Agg) string {
	parts := make([]string, len(aggs))
	for i, a := range aggs {
		s := a.Func
		switch {
		case a.Expr != nil:
			s += "(eval(" + FormatExpr(a.Expr) + "))"
		case a.Field != "":
			s += "(" + a.Field + ")"
		}
		if a.Alias != "" {
			s += " AS " + a.Alias
		}
		parts[i] = s
	}
	return strings.Join(parts, ", ")
}

func formatBy(by []string) string {
	if len(by) == 0 {
		return ""
	}
	return " by " + strings.Join(by, ", ")
}

func isPlainIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 && !isIdentStart(c) {
			return false
		}
		if !isIdentByte(c) {
			return false
		}
	}
	return true
}
