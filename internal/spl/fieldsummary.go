// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strings"
)

// FieldsummaryCmd turns the results into one row per field: how many
// results have it, its distinct values, the statistics of its numeric
// values, and its most common values (MaxVals of them, 0 for all). Fields
// limits it to the fields named, wildcards allowed; with none it covers
// every field but the event text (docs/COMPATIBILITY.md, fieldsummary).
type FieldsummaryCmd struct {
	MaxVals int
	Fields  []string
}

func (*FieldsummaryCmd) Name() string { return "fieldsummary" }

// DefaultFieldsummaryMaxVals is how many values fieldsummary lists per
// field without maxvals=.
const DefaultFieldsummaryMaxVals = 100

// FieldsummaryColumns are the columns of fieldsummary's output, in order.
var FieldsummaryColumns = []string{"field", "count", "distinct_count", "is_exact", "max", "mean", "min", "numeric_count", "stdev", "values"}

// HasWildcards says a field pattern has a wildcard.
func (c *FieldsummaryCmd) HasWildcards() bool {
	for _, f := range c.Fields {
		if strings.Contains(f, "*") {
			return true
		}
	}
	return false
}

// Covers says whether fieldsummary reports on the field name: one its
// list names (a wildcard matching), or with no list every field but
// _raw, the event text, which is the whole event once more.
func (c *FieldsummaryCmd) Covers(name string) bool {
	if len(c.Fields) == 0 {
		return name != "_raw"
	}
	for _, f := range c.Fields {
		if WildcardMatch(f, name) {
			return true
		}
	}
	return false
}

// fieldsummaryCmd parses `fieldsummary [maxvals=N] [field...]`.
func (p *parser) fieldsummaryCmd(sub bool) *FieldsummaryCmd {
	cmd := &FieldsummaryCmd{MaxVals: DefaultFieldsummaryMaxVals}
	cmd.Fields = p.totalsFields("fieldsummary", sub, func(name, value string, pos int) {
		if name != "maxvals" {
			p.fail(pos, "unknown fieldsummary option %s", name)
		}
		cmd.MaxVals = p.intOption(name, value, pos)
		if cmd.MaxVals < 0 {
			p.fail(pos, "fieldsummary maxvals cannot be negative")
		}
	})
	return cmd
}

func formatFieldsummary(x *FieldsummaryCmd) string {
	s := fmt.Sprintf("fieldsummary maxvals=%d", x.MaxVals)
	if len(x.Fields) > 0 {
		s += " " + strings.Join(x.Fields, " ")
	}
	return s
}
