// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// IocCmd matches fields against the threat intelligence indicators the
// administrator's feeds hold (docs/INTEL.md) and adds what matched:
// IocOutputs, each with Prefix in front, null on a row that matched
// nothing. Fields are tried in order and the first that matches wins;
// with none named, the Threat Intel page's match fields are tried.
type IocCmd struct {
	Fields []string
	// Types keeps matches of these indicator types only (ip covers
	// cidr; hash covers md5, sha1 and sha256).
	Types []string
	// MinConfidence keeps matches of at least this confidence, 0 to 100.
	MinConfidence int
	// Feeds keeps matches listed by one of these feeds.
	Feeds  []string
	Prefix string
	// Only keeps the rows that matched.
	Only bool
	// Auto marks the enrichment the planner adds to an events search
	// (docs/INTEL.md, "Automatic enrichment"); never parsed.
	Auto bool
}

func (*IocCmd) Name() string { return "ioc" }

// IocOutputs are the fields ioc adds, without the prefix.
var IocOutputs = []string{"value", "type", "field", "feeds", "confidence", "threat", "tags", "first_seen", "last_seen", "expires", "ref"}

// IocTypes are the indicator types, and the two names that stand for
// several of them.
var (
	IocTypes   = []string{"ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "email"}
	IocAliases = map[string][]string{"ip": {"ip", "cidr"}, "hash": {"md5", "sha1", "sha256"}}
)

// IocTypeSet expands a type list (aliases included) to the indicator
// types, in IocTypes order; nil for none.
func IocTypeSet(types []string) []string {
	if len(types) == 0 {
		return nil
	}
	want := map[string]bool{}
	for _, t := range types {
		t = strings.ToLower(strings.TrimSpace(t))
		if a, ok := IocAliases[t]; ok {
			for _, x := range a {
				want[x] = true
			}
			continue
		}
		want[t] = true
	}
	var out []string
	for _, t := range IocTypes {
		if want[t] {
			out = append(out, t)
		}
	}
	return out
}

// DefaultIocPrefix is the prefix of ioc's fields.
const DefaultIocPrefix = "ioc_"

// Outputs are the names the command writes, prefix included, in order.
func (c *IocCmd) Outputs() []string {
	out := make([]string, len(IocOutputs))
	for i, n := range IocOutputs {
		out[i] = c.Prefix + n
	}
	return out
}

// iocCmd parses `ioc [field=<f>[,<f>...]] [type=<t>[,<t>...]]
// [min_confidence=<n>] [feed=<id>[,<id>...]] [prefix=<s>] [only=<bool>]
// [<field> ...]`. A list is separated by commas, in an option's value or
// after it.
func (p *parser) iocCmd(sub bool, pos int) *IocCmd {
	cmd := &IocCmd{Prefix: DefaultIocPrefix}
	var list *[]string // the list a comma continues
	comma := false
	add := func(to *[]string, v string, pos int) {
		for _, x := range strings.Split(v, ",") {
			x = strings.TrimSpace(x)
			if x == "" {
				continue
			}
			if strings.Contains(x, "*") {
				p.fail(pos, "ioc takes field names without wildcards: %s", x)
			}
			if !slices.Contains(*to, x) {
				*to = append(*to, x)
			}
		}
	}
	for {
		t := p.lx.peek(ModeSearch)
		if atEnd(t, sub) {
			break
		}
		if name, value, ok := p.option(); ok {
			comma, list = false, nil
			switch name {
			case "field", "fields":
				add(&cmd.Fields, value, t.Pos)
				list = &cmd.Fields
			case "type", "types":
				add(&cmd.Types, strings.ToLower(value), t.Pos)
				list = &cmd.Types
			case "feed", "feeds":
				add(&cmd.Feeds, value, t.Pos)
				list = &cmd.Feeds
			case "min_confidence":
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 || n > 100 {
					p.fail(t.Pos, "ioc min_confidence is a whole number from 0 to 100, got %q", value)
				}
				cmd.MinConfidence = n
			case "prefix":
				cmd.Prefix = value
			case "only":
				cmd.Only = parseBool(value)
			default:
				p.fail(t.Pos, "unknown ioc option %s", name)
			}
			continue
		}
		p.lx.next(ModeSearch)
		switch t.Kind {
		case Comma:
			comma = true
			continue
		case Word, String:
		default:
			p.fail(t.Pos, "unexpected %s in ioc", t)
		}
		if comma && list != nil {
			v := t.Text
			if list == &cmd.Types {
				v = strings.ToLower(v)
			}
			add(list, v, t.Pos)
		} else {
			add(&cmd.Fields, t.Text, t.Pos)
			list = &cmd.Fields
		}
		comma = false
	}
	for _, ty := range cmd.Types {
		if _, alias := IocAliases[ty]; !alias && !slices.Contains(IocTypes, ty) {
			p.fail(pos, "ioc type %s: one of ip, cidr, domain, url, hash, md5, sha1, sha256, email", ty)
		}
	}
	return cmd
}

func formatIoc(c *IocCmd) string {
	s := "ioc"
	if c.Prefix != DefaultIocPrefix {
		s += fmt.Sprintf(" prefix=%q", c.Prefix)
	}
	if len(c.Types) > 0 {
		s += " type=" + strings.Join(c.Types, ",")
	}
	if c.MinConfidence > 0 {
		s += fmt.Sprintf(" min_confidence=%d", c.MinConfidence)
	}
	if len(c.Feeds) > 0 {
		s += fmt.Sprintf(" feed=%q", strings.Join(c.Feeds, ","))
	}
	if c.Only {
		s += " only=true"
	}
	if len(c.Fields) > 0 {
		s += " " + strings.Join(c.Fields, " ")
	}
	return s
}
