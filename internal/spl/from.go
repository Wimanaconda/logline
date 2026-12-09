// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

// FromCmd reads a summary's data (docs/SUMMARIES.md): `| from
// summary=<name>` gives the summary's own stats or timechart over the
// search's time range from the summary table alone, and span= rolls a
// timechart summary's buckets up into longer ones. It is a generating
// command, so it comes first, after a pipe.
type FromCmd struct {
	Summary string
	Span    string
}

func (*FromCmd) Name() string { return "from" }

func (p *parser) fromCmd(sub bool, pos int) *FromCmd {
	cmd := &FromCmd{}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		name, value, ok := p.option()
		if !ok {
			p.fail(t.Pos, "from takes summary=<name> and span=<span>, found %s", t)
		}
		switch name {
		case "summary":
			cmd.Summary = value
		case "span":
			cmd.Span = value
		default:
			p.fail(t.Pos, "unknown from option %s; from reads summary=<name>", name)
		}
	}
	if cmd.Summary == "" {
		p.fail(pos, "from needs summary=<name>, the summary to read")
	}
	return cmd
}

func formatFrom(x *FromCmd) string {
	s := "from summary=" + x.Summary
	if x.Span != "" {
		s += " span=" + x.Span
	}
	return s
}
