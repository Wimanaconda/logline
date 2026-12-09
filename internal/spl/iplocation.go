// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import "fmt"

// IplocationCmd adds the location of the address in Field from the
// GeoIP database the administrator loaded (docs/LOOKUPS.md, "GeoIP"):
// City, Region, Country, lat and lon, and with AllFields the
// IplocationExtra fields too, each name with Prefix in front.
type IplocationCmd struct {
	Field     string
	Prefix    string
	AllFields bool
}

func (*IplocationCmd) Name() string { return "iplocation" }

// IplocationFields are the fields iplocation always adds, and
// IplocationExtra the ones allfields=true adds after them.
var (
	IplocationFields = []string{"City", "Region", "Country", "lat", "lon"}
	IplocationExtra  = []string{"Continent", "CountryCode", "Timezone", "PostalCode", "MetroCode"}
)

// Outputs are the names the command writes, prefix included, in order.
func (c *IplocationCmd) Outputs() []string {
	names := IplocationFields
	if c.AllFields {
		names = append(append([]string(nil), IplocationFields...), IplocationExtra...)
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = c.Prefix + n
	}
	return out
}

// iplocationCmd parses `iplocation [prefix=<string>] [allfields=<bool>]
// [lang=<code>] <field>`. lang is refused: the databases are read in
// English.
func (p *parser) iplocationCmd(sub bool, pos int) *IplocationCmd {
	cmd := &IplocationCmd{}
	field, as := p.fieldAs("iplocation", sub, pos, func(name, value string, at int) {
		switch name {
		case "prefix":
			cmd.Prefix = value
		case "allfields":
			cmd.AllFields = parseBool(value)
		case "lang":
			p.fail(at, "iplocation option lang is not supported yet: the names are the database's English ones")
		default:
			p.fail(at, "unknown iplocation option %s", name)
		}
	})
	if as != "" {
		p.fail(pos, "iplocation takes no AS: use prefix= to name its fields")
	}
	cmd.Field = field
	return cmd
}

func formatIplocation(c *IplocationCmd) string {
	s := "iplocation"
	if c.Prefix != "" {
		s += fmt.Sprintf(" prefix=%q", c.Prefix)
	}
	if c.AllFields {
		s += " allfields=true"
	}
	return s + " " + c.Field
}
