// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package textdiff

import "testing"

func TestLines(t *testing.T) {
	d := Lines("a\nb\nc\nd\ne\nf\n", "a\nb\nC\nd\ne\nf\ng\n")
	var changed []string
	for _, l := range d {
		if l.Op != " " {
			changed = append(changed, l.Op+l.Text)
		}
	}
	if len(changed) != 3 || changed[0] != "-c" || changed[1] != "+C" || changed[2] != "+g" {
		t.Errorf("diff: %v", changed)
	}
	if Changed(Lines("x\n", "x\n")) || !Changed(Lines("", "x")) {
		t.Error("Changed")
	}
	c := Compact(d, 1)
	if len(c) != 8 || c[0].Text != "..." || c[5].Text != "..." || c[len(c)-1].Text != "g" {
		t.Errorf("compact: %v", c)
	}
}
