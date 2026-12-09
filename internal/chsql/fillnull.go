// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"regexp"

	"github.com/Wimanaconda/logline/internal/spl"
)

// numericValue matches the fill values that stay numbers in a number
// column.
var numericValue = regexp.MustCompile(`^-?\d+(\.\d+)?$`)

// fillnull compiles `fillnull`. With a field list, each listed field is
// filled where it is null, and created where it does not exist, as Splunk
// does. Without one, every column is filled; on events that would include
// every search-time field, whose names are only known per event, so that
// case runs in-process on the flattened events instead.
//
// A number column filled with a number stays a number; anything else
// becomes a string. A multivalue field with no values counts as null, since
// an empty array is how a missing multivalue field looks here. Time columns
// are never null and are left alone.
func (b *Builder) fillnull(cmd *spl.FillnullCmd) error {
	if len(cmd.Fields) == 0 && b.schema.Dynamic {
		return b.stayInProcess(cmd, "fillnull without a field list on events",
			"fills every search-time field, and their names are only known per event")
	}
	names := cmd.Fields
	if len(names) == 0 {
		names = b.schema.Names()
	}
	numeric := numericValue.MatchString(cmd.Value)
	value := lit(cmd.Value)
	schema := b.schema.clone()
	var replace, added []string
	for _, name := range names {
		expr, kind, ok := b.ref(name)
		_, materialized := b.schema.Lookup(name)
		var filled string
		outKind := KString
		switch {
		case !ok && numeric:
			filled, outKind = numberSQL(cmd.Value), KNumber
		case !ok:
			filled = value
		case kind == KTime:
			continue
		case kind == KArray:
			filled, outKind = "if(empty("+expr+"), ["+value+"], "+expr+")", KArray
		case kind == KNumber && numeric:
			filled, outKind = "ifNull("+expr+", "+numberSQL(cmd.Value)+")", KNumber
		default:
			filled = "if(" + expr + " IS NULL, " + value + ", " + strOf(expr, kind) + ")"
		}
		item := filled + " AS " + q(name)
		if materialized {
			replace = append(replace, item)
		} else {
			added = append(added, item)
		}
		schema.set(name, outKind)
	}
	if len(replace) == 0 && len(added) == 0 {
		b.in = ""
		return nil
	}
	// REPLACE keeps each existing column where it was; new ones go last.
	b.commit(b.wrap(selectList(replace, added)), schema)
	return nil
}
