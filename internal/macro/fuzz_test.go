// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package macro

import (
	"strings"
	"testing"
)

// FuzzExpand: a query and the definitions it calls expand to text no
// longer than MaxExpanded or to an error; expansion never panics,
// never loops and never builds past the bound.
func FuzzExpand(f *testing.F) {
	seeds := []struct{ query, def, arg string }{
		{"index=web `m`", "status>=500", "x"},
		{"index=web `m(5)` | stats count", "status>=$a$", "5"},
		{"`n` | `m(\"a,b\")`", "host=$a$ OR host=$a$", "y"},
		{"index=web \"`not a macro`\" `m`", "`n`", "z"},
		{"`m(" + strings.Repeat("x", 100) + ")`", strings.Repeat("$a$", 50), "$a$"},
		{"`m", "x", "y"},
		{"`m(a, b, c)`", "$a$", "q"},
	}
	for _, s := range seeds {
		f.Add(s.query, s.def, s.arg)
	}
	f.Fuzz(func(t *testing.T, query, def, arg string) {
		defs := []Macro{
			{Name: "m", Definition: def},
			{Name: "m", Args: []string{"a"}, Definition: def},
			{Name: "n", Definition: "`m` `m(" + arg + ")`"},
			{Name: "d", Args: []string{"a", "b"}, Definition: def + " $b$ $a$"},
		}
		out, err := Expand(query, defs)
		if err != nil {
			return
		}
		if len(out) > MaxExpanded() {
			t.Fatalf("expanded to %d bytes, more than %d", len(out), MaxExpanded())
		}
		_ = References(query)
	})
}
