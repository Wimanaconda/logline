// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strconv"
	"strings"
)

// ---- lookups, subsearch commands (docs/LOOKUPS.md) ---------------------------

// LookupField pairs a lookup table's field with the field in the events.
type LookupField struct {
	Lookup string // the field in the table
	Local  string // the field in the events; the same name when not given
}

func (f LookupField) String() string {
	if f.Local == f.Lookup {
		return f.Lookup
	}
	return f.Lookup + " AS " + f.Local
}

// LookupCmd is `lookup <table> <field> [AS <local>] [, ...] [OUTPUT|OUTPUTNEW
// <field> [AS <local>] ...]`: the first match's fields join the event.
// No OUTPUT means every field of the table that is not a key.
type LookupCmd struct {
	Table     string
	Keys      []LookupField
	Outputs   []LookupField
	OutputNew bool // fill the output fields only where they are empty
}

func (*LookupCmd) Name() string { return "lookup" }

// InputlookupCmd is `inputlookup [append=bool] [start=n] [max=n] <table>
// [where <search>]`: the table's rows as results, from row Start (0 the
// first) and at most Max of them (0 every one), those Where matches.
// With Append it adds them to the results instead, later in a search.
type InputlookupCmd struct {
	Table  string
	Append bool
	Start  int
	Max    int
	Where  SearchExpr
}

func (*InputlookupCmd) Name() string { return "inputlookup" }

// OutputlookupCmd is `outputlookup [append=bool] [create_empty=bool]
// [override_if_empty=bool] [max=n] <table>`: the results replace the
// table, or are added to it with Append; at most Max rows (0 every one).
// No results make an empty lookup unless CreateEmpty is off (for a new
// table) or OverrideIfEmpty is off (for one that exists). It must be the
// last command.
type OutputlookupCmd struct {
	Table           string
	Append          bool
	CreateEmpty     bool // true by default
	OverrideIfEmpty bool // true by default
	Max             int
	// KeyField, for a KV store lookup, is the field whose value is a
	// row's key: results update the rows with their key and add the
	// others.
	KeyField string
}

func (*OutputlookupCmd) Name() string { return "outputlookup" }

// JoinCmd is `join [type=inner|left|outer] [max=N] [overwrite=bool]
// [usetime=bool [earlier=bool]] <field-list> [subsearch]`: each result
// takes the subsearch rows with the same values in the fields, at most
// Max of them (0 for every one), each making a row of its own.
type JoinCmd struct {
	Type      string // inner (the default), left or outer (the same)
	Overwrite bool   // the subsearch's values win over the result's (the default)
	Max       int    // matching rows each result joins with; 1 by default, 0 every one
	// UseTime limits the matches by _time: subsearch rows at or before
	// the result's (Earlier, the default) or at or after it.
	UseTime  bool
	Earlier  bool
	Fields   []string
	Pipeline *Pipeline
}

func (*JoinCmd) Name() string { return "join" }

// AppendCmd is `append [maxtime=seconds] [maxout=rows] [subsearch]`: the
// subsearch's results follow. MaxTime and MaxOut, when set, are the
// subsearch's own limits instead of the account's (never above them).
type AppendCmd struct {
	MaxTime  int
	MaxOut   int
	Pipeline *Pipeline
}

func (*AppendCmd) Name() string { return "append" }

// ReturnItem is one thing `return` puts in the search it builds.
type ReturnItem struct {
	Field string
	Alias string // alias=field
	Value bool   // $field: the value alone
}

// ReturnCmd is `return [count] [field | $field | alias=field ...]`: the
// first rows become a search string, as Splunk's does for a subsearch.
type ReturnCmd struct {
	Count int
	Items []ReturnItem
}

func (*ReturnCmd) Name() string { return "return" }

// FormatCmd is `format [mvsep=s] [maxresults=n] ["rowprefix" "colprefix"
// "colsep" "colend" "rowsep" "rowend"] [emptystr=s]`: the rows become one
// search string, a row's fields joined by colsep and the rows by rowsep
// (AND and OR by default), a multivalue field's values by mvsep (OR).
type FormatCmd struct {
	MvSep      string   // "" is OR
	MaxResults int      // rows formatted; 0 every one
	Seps       []string // the six strings, or none for the defaults
	EmptyStr   string   // what no rows give; "" is NOT ()
}

func (*FormatCmd) Name() string { return "format" }

func (p *parser) lookupCmd(sub bool) *LookupCmd {
	cmd := &LookupCmd{}
	for {
		name, value, ok := p.option()
		if !ok {
			break
		}
		switch name {
		case "local", "update":
			_ = value // accepted for compatibility; every lookup is local and current
		default:
			p.fail(p.lx.peek(ModeSearch).Pos, "unknown lookup option %s", name)
		}
	}
	t := p.lx.next(ModeSearch)
	if t.Kind != Word && t.Kind != String {
		p.fail(t.Pos, "lookup needs the table's name, found %s", t)
	}
	cmd.Table = strings.TrimSuffix(t.Text, ".csv")
	cmd.Keys = p.lookupFields(sub, true)
	if len(cmd.Keys) == 0 {
		p.fail(t.Pos, "lookup needs at least one field to match on")
	}
	if nt := p.lx.peek(ModeSearch); nt.Kind == Word && (strings.EqualFold(nt.Text, "OUTPUT") || strings.EqualFold(nt.Text, "OUTPUTNEW")) {
		p.lx.next(ModeSearch)
		cmd.OutputNew = strings.EqualFold(nt.Text, "OUTPUTNEW")
		cmd.Outputs = p.lookupFields(sub, false)
		if len(cmd.Outputs) == 0 {
			p.fail(nt.Pos, "%s needs at least one field", strings.ToUpper(nt.Text))
		}
	}
	if t := p.lx.peek(ModeSearch); !atEnd(t, sub) {
		p.fail(t.Pos, "unexpected %s in lookup", t)
	}
	return cmd
}

// lookupFields reads `a [AS b], c [AS d]` up to OUTPUT, OUTPUTNEW or the
// end.
func (p *parser) lookupFields(sub, stopAtOutput bool) []LookupField {
	var out []LookupField
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return out
		}
		if t.Kind == Comma {
			p.lx.next(ModeSearch)
			continue
		}
		if t.Kind != Word && t.Kind != String {
			return out
		}
		if stopAtOutput && t.Kind == Word && (strings.EqualFold(t.Text, "OUTPUT") || strings.EqualFold(t.Text, "OUTPUTNEW")) {
			return out
		}
		p.lx.next(ModeSearch)
		f := LookupField{Lookup: t.Text, Local: t.Text}
		if as := p.lx.peek(ModeSearch); as.Kind == Word && strings.EqualFold(as.Text, "AS") {
			p.lx.next(ModeSearch)
			local := p.lx.next(ModeSearch)
			if local.Kind != Word && local.Kind != String {
				p.fail(local.Pos, "expected a field name after AS, found %s", local)
			}
			f.Local = local.Text
		}
		out = append(out, f)
	}
}

// tableName reads the options before a lookup's name, handing each to
// set, which says whether it knows it, and then the name.
func (p *parser) tableName(sub bool, what string, set func(name, value string, pos int) bool) string {
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			p.fail(t.Pos, "%s needs the table's name", what)
		}
		if name, value, ok := p.option(); ok {
			if !set(name, value, t.Pos) {
				p.fail(t.Pos, "%s option %s is not supported yet", what, name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind != Word && t.Kind != String {
			p.fail(t.Pos, "%s needs the table's name, found %s", what, t)
		}
		return strings.TrimSuffix(t.Text, ".csv")
	}
}

func (p *parser) inputlookupCmd(sub bool) *InputlookupCmd {
	cmd := &InputlookupCmd{}
	cmd.Table = p.tableName(sub, "inputlookup", func(name, value string, pos int) bool {
		switch name {
		case "append":
			cmd.Append = parseBool(value)
		case "strict":
			_ = value // accepted: a lookup that is not there is always an error
		case "start", "max":
			n := p.intOption(name, value, pos)
			if n < 0 {
				p.fail(pos, "inputlookup %s is a row count, 0 or more", name)
			}
			if name == "start" {
				cmd.Start = n
			} else {
				cmd.Max = n
			}
		default:
			return false
		}
		return true
	})
	if t := p.lx.peek(ModeSearch); t.Kind == Word && strings.EqualFold(t.Text, "where") {
		p.lx.next(ModeSearch)
		if exprEnd(p.lx.peek(ModeSearch)) {
			p.fail(t.Pos, "inputlookup's where needs search terms")
		}
		sc := p.searchCmd(sub)
		if sc.Earliest != "" || sc.Latest != "" {
			p.fail(t.Pos, "inputlookup's where takes field comparisons, not earliest= or latest=")
		}
		cmd.Where = sc.Expr
	}
	if nt := p.lx.peek(ModeSearch); !atEnd(nt, sub) {
		p.fail(nt.Pos, "unexpected %s after the table's name", nt)
	}
	return cmd
}

func (p *parser) outputlookupCmd(sub bool) *OutputlookupCmd {
	cmd := &OutputlookupCmd{CreateEmpty: true, OverrideIfEmpty: true}
	cmd.Table = p.tableName(sub, "outputlookup", func(name, value string, pos int) bool {
		switch name {
		case "append":
			cmd.Append = parseBool(value)
		case "create_empty":
			cmd.CreateEmpty = parseBool(value)
		case "override_if_empty":
			cmd.OverrideIfEmpty = parseBool(value)
		case "max":
			if cmd.Max = p.intOption(name, value, pos); cmd.Max < 0 {
				p.fail(pos, "outputlookup max is a row count, 0 for every row")
			}
		case "key_field":
			cmd.KeyField = value
		default:
			return false
		}
		return true
	})
	if nt := p.lx.peek(ModeSearch); !atEnd(nt, sub) {
		p.fail(nt.Pos, "unexpected %s after the table's name", nt)
	}
	return cmd
}

func (p *parser) joinCmd(sub bool, pos int) *JoinCmd {
	cmd := &JoinCmd{Type: "inner", Overwrite: true, Max: 1, Earlier: true}
	for {
		t := p.lx.peek(ModeSearch)
		if t.Kind == LBracket {
			break
		}
		if atEnd(t, sub) {
			p.fail(pos, "join needs a [subsearch]")
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "type":
				switch strings.ToLower(value) {
				case "inner", "left", "outer":
					cmd.Type = strings.ToLower(value)
				default:
					p.fail(t.Pos, "join type is inner, left or outer, not %s", value)
				}
			case "overwrite":
				cmd.Overwrite = parseBool(value)
			case "max":
				if cmd.Max = p.intOption(name, value, t.Pos); cmd.Max < 0 {
					p.fail(t.Pos, "join max is a count of rows, 0 for every matching one")
				}
			case "usetime":
				cmd.UseTime = parseBool(value)
			case "earlier":
				cmd.Earlier = parseBool(value)
			default:
				p.fail(t.Pos, "join option %s is not supported yet", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case Word, String:
			cmd.Fields = append(cmd.Fields, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in join", t)
		}
	}
	p.expect(LBracket, ModeSearch)
	cmd.Pipeline = p.pipeline(true)
	if t := p.lx.peek(ModeSearch); !atEnd(t, sub) {
		p.fail(t.Pos, "unexpected %s after the join's subsearch", t)
	}
	return cmd
}

func (p *parser) appendCmd(sub bool, pos int) *AppendCmd {
	cmd := &AppendCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if t.Kind == LBracket {
			break
		}
		if atEnd(t, sub) {
			p.fail(pos, "append needs a [subsearch]")
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "maxtime":
				if cmd.MaxTime = p.intOption(name, value, t.Pos); cmd.MaxTime < 1 {
					p.fail(t.Pos, "append maxtime is seconds, at least 1")
				}
			case "maxout":
				if cmd.MaxOut = p.intOption(name, value, t.Pos); cmd.MaxOut < 1 {
					p.fail(t.Pos, "append maxout is rows, at least 1")
				}
			default:
				p.fail(t.Pos, "append option %s is not supported yet", name)
			}
			continue
		}
		p.fail(t.Pos, "unexpected %s in append", t)
	}
	p.expect(LBracket, ModeSearch)
	cmd.Pipeline = p.pipeline(true)
	if t := p.lx.peek(ModeSearch); !atEnd(t, sub) {
		p.fail(t.Pos, "unexpected %s after the append's subsearch", t)
	}
	return cmd
}

func (p *parser) returnCmd(sub bool) *ReturnCmd {
	cmd := &ReturnCmd{Count: 1}
	first := true
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if alias, field, ok := p.option(); ok {
			cmd.Items = append(cmd.Items, ReturnItem{Field: field, Alias: alias})
			first = false
			continue
		}
		p.lx.next(ModeSearch)
		switch {
		case t.Kind == Comma:
		case t.Kind == Word && first && isNumber(t.Text):
			n, _ := strconv.Atoi(t.Text) // cannot fail: isNumber checked the text
			if n < 1 {
				p.fail(t.Pos, "return's count must be at least 1")
			}
			cmd.Count = n
		case t.Kind == Word && strings.HasPrefix(t.Text, "$"):
			cmd.Items = append(cmd.Items, ReturnItem{Field: t.Text[1:], Value: true})
		case t.Kind == Word || t.Kind == String:
			cmd.Items = append(cmd.Items, ReturnItem{Field: t.Text})
		default:
			p.fail(t.Pos, "unexpected %s in return", t)
		}
		first = false
	}
	return cmd
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (p *parser) formatCmd(sub bool) *FormatCmd {
	cmd := &FormatCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "mvsep":
				cmd.MvSep = value
			case "maxresults":
				if cmd.MaxResults = p.intOption(name, value, t.Pos); cmd.MaxResults < 0 {
					p.fail(t.Pos, "format maxresults is a count of rows, 0 for every one")
				}
			case "emptystr":
				cmd.EmptyStr = value
			default:
				p.fail(t.Pos, "unknown format option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		if t.Kind != String {
			p.fail(t.Pos, "format takes options and six quoted strings (row prefix, column prefix, column separator, column end, row separator, row end), not %s", t)
		}
		cmd.Seps = append(cmd.Seps, t.Text)
	}
	if n := len(cmd.Seps); n != 0 && n != 6 {
		p.fail(p.lx.peek(ModeSearch).Pos, "format takes six quoted strings or none, not %d", n)
	}
	return cmd
}

func formatLookupFields(fs []LookupField) string {
	parts := make([]string, len(fs))
	for i, f := range fs {
		parts[i] = f.String()
	}
	return strings.Join(parts, ", ")
}

func formatKnowledge(c Command) (string, bool) {
	switch x := c.(type) {
	case *LookupCmd:
		s := "lookup " + x.Table + " " + formatLookupFields(x.Keys)
		if len(x.Outputs) > 0 {
			kw := " OUTPUT "
			if x.OutputNew {
				kw = " OUTPUTNEW "
			}
			s += kw + formatLookupFields(x.Outputs)
		}
		return s, true
	case *InputlookupCmd:
		s := "inputlookup"
		if x.Append {
			s += " append=true"
		}
		if x.Start > 0 {
			s += fmt.Sprintf(" start=%d", x.Start)
		}
		if x.Max > 0 {
			s += fmt.Sprintf(" max=%d", x.Max)
		}
		s += " " + x.Table
		if x.Where != nil {
			s += " where " + FormatSearch(x.Where)
		}
		return s, true
	case *OutputlookupCmd:
		s := "outputlookup"
		if x.Append {
			s += " append=true"
		}
		if !x.CreateEmpty {
			s += " create_empty=false"
		}
		if !x.OverrideIfEmpty {
			s += " override_if_empty=false"
		}
		if x.Max > 0 {
			s += fmt.Sprintf(" max=%d", x.Max)
		}
		if x.KeyField != "" {
			s += " key_field=" + x.KeyField
		}
		return s + " " + x.Table, true
	case *JoinCmd:
		s := "join type=" + x.Type
		if !x.Overwrite {
			s += " overwrite=false"
		}
		if x.Max != 1 {
			s += fmt.Sprintf(" max=%d", x.Max)
		}
		if x.UseTime {
			s += fmt.Sprintf(" usetime=true earlier=%t", x.Earlier)
		}
		if len(x.Fields) > 0 {
			s += " " + strings.Join(x.Fields, ", ")
		}
		return s + " [" + Format(x.Pipeline) + "]", true
	case *AppendCmd:
		s := "append"
		if x.MaxTime > 0 {
			s += fmt.Sprintf(" maxtime=%d", x.MaxTime)
		}
		if x.MaxOut > 0 {
			s += fmt.Sprintf(" maxout=%d", x.MaxOut)
		}
		return s + " [" + Format(x.Pipeline) + "]", true
	case *ReturnCmd:
		parts := []string{fmt.Sprintf("return %d", x.Count)}
		for _, it := range x.Items {
			switch {
			case it.Value:
				parts = append(parts, "$"+it.Field)
			case it.Alias != "":
				parts = append(parts, it.Alias+"="+it.Field)
			default:
				parts = append(parts, it.Field)
			}
		}
		return strings.Join(parts, " "), true
	case *FormatCmd:
		s := "format"
		if x.MvSep != "" {
			s += " mvsep=" + QuoteValue(x.MvSep)
		}
		if x.MaxResults > 0 {
			s += fmt.Sprintf(" maxresults=%d", x.MaxResults)
		}
		for _, sep := range x.Seps {
			s += " " + strconv.Quote(sep)
		}
		if x.EmptyStr != "" {
			s += " emptystr=" + QuoteValue(x.EmptyStr)
		}
		return s, true
	}
	return "", false
}
