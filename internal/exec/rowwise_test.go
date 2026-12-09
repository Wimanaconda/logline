// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import "testing"

// TestSearchMultivalue: a term on a multivalue field matches when one of
// its values does; != when it has values and none is equal.
func TestSearchMultivalue(t *testing.T) {
	row := Row{"zone": []any{"internal", "lab"}, "port": []any{"22", "443"}, "none": []any{}}
	for _, c := range []struct {
		field, op, value string
		want             bool
	}{
		{"zone", "=", "lab", true}, {"zone", "=", "LAB", true}, {"zone", "=", "l*", true}, {"zone", "=", "office", false},
		{"zone", "!=", "lab", false}, {"zone", "!=", "office", true}, {"none", "!=", "x", false}, {"none", "=", "x", false},
		{"port", ">", "100", true}, {"port", "<", "20", false},
	} {
		got, err := cmpMatch(c.field, c.op, c.value, row)
		if err != nil || got != c.want {
			t.Errorf("%s%s%s: %v %v", c.field, c.op, c.value, got, err)
		}
	}
}
