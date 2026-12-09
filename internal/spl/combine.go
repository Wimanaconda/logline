// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strings"
)

// ---- appendcols, appendpipe, union, multisearch, selfjoin (docs/LOOKUPS.md) --

// AppendcolsCmd is `appendcols [override=bool] [maxtime=s] [maxout=n]
// [subsearch]`: the subsearch's first row joins the first result, its
// second the second, and so on; rows past the results' end follow as
// results of their own. Override lets the subsearch's values replace the
// result's; by default a value the result has stays.
type AppendcolsCmd struct {
	Override bool
	MaxTime  int
	MaxOut   int
	Pipeline *Pipeline
}

func (*AppendcolsCmd) Name() string { return "appendcols" }

// AppendpipeCmd is `appendpipe [run_in_preview=bool] [subpipeline]`: the
// commands in brackets run over the results so far, and what they give
// follows the results.
type AppendpipeCmd struct{ Pipeline *Pipeline }

func (*AppendpipeCmd) Name() string { return "appendpipe" }

// UnionCmd is `union [maxtime=s] [maxout=n] [subsearch] ...`: the
// datasets' rows together. First in a search it generates the results
// from its datasets, each run as a search of its own; later it adds
// them to the results, as append does, under the subsearch limits.
type UnionCmd struct {
	MaxTime  int
	MaxOut   int
	Datasets []*Pipeline
}

func (*UnionCmd) Name() string { return "union" }

// MultisearchCmd is `multisearch [search ...] [search ...] ...`: two or
// more searches of events at once, their events together newest first.
// It must be the first command, and its searches may only use streaming
// commands (MultisearchStreaming).
type MultisearchCmd struct{ Datasets []*Pipeline }

func (*MultisearchCmd) Name() string { return "multisearch" }

// SelfjoinCmd is `selfjoin [overwrite=bool] [max=n] [keepsingle=bool]
// <field-list>`: each result joins the results after it with the same
// values in the fields.
type SelfjoinCmd struct {
	Overwrite  bool // the other result's values replace this one's (the default)
	Max        int  // other results each result joins; 1 by default, 0 every one
	KeepSingle bool // keep a result that has no other to join
	Fields     []string
}

func (*SelfjoinCmd) Name() string { return "selfjoin" }

// MultisearchStreaming are the commands a multisearch's searches may use:
// the ones that work on each event alone.
var MultisearchStreaming = map[string]bool{
	"search": true, "where": true, "eval": true, "fields": true, "rename": true, "rex": true,
	"spath": true, "lookup": true, "fillnull": true, "mvexpand": true, "bin": true,
}

// subOptions reads the options before a [subsearch] up to its bracket,
// handing each to set, which says whether it knows it.
func (p *parser) subOptions(sub bool, pos int, what string, set func(name, value string, pos int) bool) {
	for {
		t := p.lx.peek(ModeSearch)
		if t.Kind == LBracket {
			return
		}
		if atEnd(t, sub) {
			p.fail(pos, "%s needs a [subsearch]", what)
		}
		name, value, ok := p.option()
		if !ok {
			p.fail(t.Pos, "unexpected %s in %s", t, what)
		}
		if !set(name, value, t.Pos) {
			p.fail(t.Pos, "%s option %s is not supported yet", what, name)
		}
	}
}

func (p *parser) subLimit(name, value string, pos int, what, unit string) int {
	n := p.intOption(name, value, pos)
	if n < 1 {
		p.fail(pos, "%s %s is %s, at least 1", what, name, unit)
	}
	return n
}

func (p *parser) appendcolsCmd(sub bool, pos int) *AppendcolsCmd {
	cmd := &AppendcolsCmd{}
	p.subOptions(sub, pos, "appendcols", func(name, value string, at int) bool {
		switch name {
		case "override":
			cmd.Override = parseBool(value)
		case "maxtime":
			cmd.MaxTime = p.subLimit(name, value, at, "appendcols", "seconds")
		case "maxout":
			cmd.MaxOut = p.subLimit(name, value, at, "appendcols", "rows")
		default:
			return false
		}
		return true
	})
	p.expect(LBracket, ModeSearch)
	cmd.Pipeline = p.pipeline(true)
	if t := p.lx.peek(ModeSearch); !atEnd(t, sub) {
		p.fail(t.Pos, "unexpected %s after the appendcols subsearch", t)
	}
	return cmd
}

func (p *parser) appendpipeCmd(sub bool, pos int) *AppendpipeCmd {
	p.subOptions(sub, pos, "appendpipe", func(name, value string, at int) bool {
		return name == "run_in_preview" // accepted; there is no preview
	})
	open := p.expect(LBracket, ModeSearch)
	cmd := &AppendpipeCmd{Pipeline: p.subpipeline(open.Pos)}
	if t := p.lx.peek(ModeSearch); !atEnd(t, sub) {
		p.fail(t.Pos, "unexpected %s after the appendpipe subpipeline", t)
	}
	return cmd
}

// subpipeline reads commands up to the closing bracket: `[stats count |
// eval x=1]`, a leading pipe allowed. Unlike a subsearch, the first word
// names a command rather than starting search terms.
func (p *parser) subpipeline(pos int) *Pipeline {
	pl := &Pipeline{}
	p.enter(pos)
	defer p.leave()
	if t := p.lx.peek(ModeSearch); t.Kind == Pipe {
		p.lx.next(ModeSearch)
	}
	if t := p.lx.peek(ModeSearch); atEnd(t, true) {
		p.fail(pos, "the subpipeline needs a command")
	}
	pl.Commands = append(pl.Commands, p.command(true))
	for p.lx.peek(ModeSearch).Kind == Pipe {
		p.lx.next(ModeSearch)
		pl.Commands = append(pl.Commands, p.command(true))
	}
	p.expect(RBracket, ModeSearch)
	return pl
}

// datasets reads one or more [subsearches], commas between them allowed.
func (p *parser) datasets(sub bool, what string) []*Pipeline {
	var out []*Pipeline
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			return out
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case LBracket:
			out = append(out, p.pipeline(true))
		default:
			p.fail(t.Pos, "%s takes [subsearches], not %s", what, t)
		}
	}
}

func (p *parser) unionCmd(sub bool, pos int) *UnionCmd {
	cmd := &UnionCmd{}
	p.subOptions(sub, pos, "union", func(name, value string, at int) bool {
		switch name {
		case "maxtime":
			cmd.MaxTime = p.subLimit(name, value, at, "union", "seconds")
		case "maxout":
			cmd.MaxOut = p.subLimit(name, value, at, "union", "rows")
		default:
			return false
		}
		return true
	})
	cmd.Datasets = p.datasets(sub, "union")
	return cmd
}

func (p *parser) multisearchCmd(sub bool, pos int) *MultisearchCmd {
	cmd := &MultisearchCmd{Datasets: p.datasets(sub, "multisearch")}
	if len(cmd.Datasets) < 2 {
		p.fail(pos, "multisearch needs at least two [searches]")
	}
	for _, d := range cmd.Datasets {
		for _, c := range d.Commands {
			if !MultisearchStreaming[c.Name()] {
				p.fail(pos, "a multisearch's searches may only use commands that work on each event alone, not %s", c.Name())
			}
		}
	}
	return cmd
}

func (p *parser) selfjoinCmd(sub bool, pos int) *SelfjoinCmd {
	cmd := &SelfjoinCmd{Overwrite: true, Max: 1}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			switch name {
			case "overwrite":
				cmd.Overwrite = parseBool(value)
			case "keepsingle":
				cmd.KeepSingle = parseBool(value)
			case "max":
				if cmd.Max = p.intOption(name, value, t.Pos); cmd.Max < 0 {
					p.fail(t.Pos, "selfjoin max is a count of results, 0 for every one")
				}
			default:
				p.fail(t.Pos, "unknown selfjoin option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case Word, String:
			cmd.Fields = append(cmd.Fields, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in selfjoin", t)
		}
	}
	if len(cmd.Fields) == 0 {
		p.fail(pos, "selfjoin needs the fields to join on")
	}
	return cmd
}

func formatDatasets(ds []*Pipeline) string {
	parts := make([]string, len(ds))
	for i, d := range ds {
		parts[i] = "[" + Format(d) + "]"
	}
	return strings.Join(parts, " ")
}

func formatCombine(c Command) (string, bool) {
	limits := func(maxtime, maxout int) string {
		s := ""
		if maxtime > 0 {
			s += fmt.Sprintf(" maxtime=%d", maxtime)
		}
		if maxout > 0 {
			s += fmt.Sprintf(" maxout=%d", maxout)
		}
		return s
	}
	switch x := c.(type) {
	case *AppendcolsCmd:
		s := "appendcols"
		if x.Override {
			s += " override=true"
		}
		return s + limits(x.MaxTime, x.MaxOut) + " [" + Format(x.Pipeline) + "]", true
	case *AppendpipeCmd:
		parts := make([]string, len(x.Pipeline.Commands))
		for i, c := range x.Pipeline.Commands {
			parts[i] = FormatCommand(c)
		}
		return "appendpipe [" + strings.Join(parts, " | ") + "]", true
	case *UnionCmd:
		return "union" + limits(x.MaxTime, x.MaxOut) + " " + formatDatasets(x.Datasets), true
	case *MultisearchCmd:
		return "multisearch " + formatDatasets(x.Datasets), true
	case *SelfjoinCmd:
		s := "selfjoin"
		if !x.Overwrite {
			s += " overwrite=false"
		}
		if x.Max != 1 {
			s += fmt.Sprintf(" max=%d", x.Max)
		}
		if x.KeepSingle {
			s += " keepsingle=true"
		}
		return s + " " + strings.Join(x.Fields, ", "), true
	}
	return "", false
}
