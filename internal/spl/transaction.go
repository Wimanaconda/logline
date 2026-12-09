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

// ---- transaction (docs/TRANSACTION.md) ----------------------------------------

// TxnFilter is what startswith= and endswith= test an event with: search
// terms (`startswith="login"`) or an eval expression
// (`startswith=eval(status>=500)`).
type TxnFilter struct {
	Search SearchExpr
	Eval   Expr
}

func (f *TxnFilter) String() string {
	if f.Eval != nil {
		return "eval(" + FormatExpr(f.Eval) + ")"
	}
	return strconv.Quote(FormatSearch(f.Search))
}

// TransactionCmd is `transaction [<field-list>] [maxspan=<span>]
// [maxpause=<span>] [maxevents=<n>] [startswith=<filter>]
// [endswith=<filter>] [keepevicted=<bool>] [mvlist=<bool>|<field-list>]
// [connected=<bool>]`: events with the same values in the fields, close
// enough in time, become one event.
type TransactionCmd struct {
	Fields    []string
	MaxSpan   time.Duration // 0: no limit
	MaxPause  time.Duration // 0: no limit
	MaxEvents int           // 1000 by default; 0 or below: no limit
	StartsWith,
	EndsWith *TxnFilter
	KeepEvicted bool
	// MvList keeps every value of every field, in the events' order,
	// rather than the distinct values sorted; MvListFields does so for
	// those fields alone.
	MvList       bool
	MvListFields []string
	Connected    bool // true by default
}

func (*TransactionCmd) Name() string { return "transaction" }

var txnSpanRe = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*([a-zA-Z]*)$`)

// ParseTxnSpan reads maxspan= and maxpause=: a number of seconds,
// minutes, hours or days (`30s`, `5m`, `2h`, `1d`; no unit is seconds).
// -1 is no limit, which is 0.
func ParseTxnSpan(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "-1" {
		return 0, nil
	}
	m := txnSpanRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a span such as 30s, 5m, 2h or 1d", s)
	}
	n, _ := strconv.ParseFloat(m[1], 64) // cannot fail: the pattern matched a number
	unit := time.Second
	switch strings.ToLower(m[2]) {
	case "", "s", "sec", "secs", "second", "seconds":
	case "m", "min", "mins", "minute", "minutes":
		unit = time.Minute
	case "h", "hr", "hrs", "hour", "hours":
		unit = time.Hour
	case "d", "day", "days":
		unit = 24 * time.Hour
	default:
		return 0, fmt.Errorf("%q: the unit is s, m, h or d", s)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%q: a span is more than zero, or -1 for none", s)
	}
	return time.Duration(n * float64(unit)), nil
}

func (p *parser) transactionCmd(sub bool) *TransactionCmd {
	cmd := &TransactionCmd{MaxEvents: 1000, Connected: true}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if t.Kind == Word && p.optionAhead() {
			name := strings.ToLower(t.Text)
			if name == "startswith" || name == "endswith" {
				p.lx.next(ModeSearch) // the name
				p.lx.next(ModeSearch) // =
				f := p.txnFilter(name, t.Pos)
				if name == "startswith" {
					cmd.StartsWith = f
				} else {
					cmd.EndsWith = f
				}
				continue
			}
			name, value, _ := p.option()
			switch name {
			case "maxspan", "maxpause":
				d, err := ParseTxnSpan(value)
				if err != nil {
					p.fail(t.Pos, "transaction %s: %v", name, err)
				}
				if name == "maxspan" {
					cmd.MaxSpan = d
				} else {
					cmd.MaxPause = d
				}
			case "maxevents":
				cmd.MaxEvents = p.intOption(name, value, t.Pos)
			case "keepevicted":
				cmd.KeepEvicted = parseBool(value)
			case "connected":
				cmd.Connected = parseBool(value)
			case "mvlist":
				switch strings.ToLower(value) {
				case "t", "true", "1", "yes", "y":
					cmd.MvList = true
				case "f", "false", "0", "no", "n":
				default:
					for _, f := range strings.Split(value, ",") {
						if f = strings.TrimSpace(f); f != "" {
							cmd.MvListFields = append(cmd.MvListFields, f)
						}
					}
				}
			case "delim", "mvraw", "nullstr", "keeporphans", "unifyends", "maxopentxn", "maxopenevents":
				p.fail(t.Pos, "transaction option %s is not supported yet", name)
			default:
				p.fail(t.Pos, "unknown transaction option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
		case Word, String:
			cmd.Fields = append(cmd.Fields, t.Text)
		default:
			p.fail(t.Pos, "unexpected %s in transaction", t)
		}
	}
	return cmd
}

// txnFilter reads the value of startswith= or endswith=: eval(<expr>), or
// a quoted (or one-word) search.
func (p *parser) txnFilter(name string, pos int) *TxnFilter {
	rest := p.src[p.lx.pos:]
	trimmed := strings.TrimLeft(rest, " \t\r\n")
	if len(trimmed) >= 5 && strings.EqualFold(trimmed[:4], "eval") && trimmed[4] == '(' {
		p.lx.restore(lexState{pos: p.lx.pos + (len(rest) - len(trimmed)) + 4})
		return &TxnFilter{Eval: p.expr()} // the parentheses are the expression's own
	}
	v := p.lx.next(ModeSearch)
	if v.Kind != Word && v.Kind != String {
		p.fail(v.Pos, "transaction %s takes eval(<expression>) or a quoted search, found %s", name, v)
	}
	sub := &parser{lx: &lexer{src: v.Text}, src: v.Text, depth: p.depth}
	var expr SearchExpr
	func() {
		defer func() {
			if r := recover(); r != nil {
				pe, ok := r.(*ParseError)
				if !ok {
					panic(r)
				}
				p.fail(pos, "transaction %s: %s", name, pe.Msg)
			}
		}()
		sc := sub.searchCmd(false)
		if t := sub.lx.peek(ModeSearch); t.Kind != EOF {
			sub.fail(t.Pos, "unexpected %s in the search", t)
		}
		if sub.lx.err != nil {
			panic(sub.lx.err)
		}
		expr = sc.Expr
	}()
	if expr == nil {
		p.fail(pos, "transaction %s needs a search or eval(<expression>)", name)
	}
	return &TxnFilter{Search: expr}
}

func formatTransaction(c Command) (string, bool) {
	x, ok := c.(*TransactionCmd)
	if !ok {
		return "", false
	}
	parts := []string{"transaction"}
	if len(x.Fields) > 0 {
		parts = append(parts, strings.Join(x.Fields, ", "))
	}
	if x.MaxSpan > 0 {
		parts = append(parts, "maxspan="+txnSpan(x.MaxSpan))
	}
	if x.MaxPause > 0 {
		parts = append(parts, "maxpause="+txnSpan(x.MaxPause))
	}
	if x.MaxEvents != 1000 {
		parts = append(parts, fmt.Sprintf("maxevents=%d", x.MaxEvents))
	}
	if x.StartsWith != nil {
		parts = append(parts, "startswith="+x.StartsWith.String())
	}
	if x.EndsWith != nil {
		parts = append(parts, "endswith="+x.EndsWith.String())
	}
	if x.KeepEvicted {
		parts = append(parts, "keepevicted=true")
	}
	switch {
	case x.MvList:
		parts = append(parts, "mvlist=true")
	case len(x.MvListFields) > 0:
		parts = append(parts, "mvlist="+QuoteValue(strings.Join(x.MvListFields, ",")))
	}
	if !x.Connected {
		parts = append(parts, "connected=false")
	}
	return strings.Join(parts, " "), true
}

func txnSpan(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "s"
}
