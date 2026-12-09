// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import "testing"

func TestSplitCall(t *testing.T) {
	cases := []struct{ call, name, params, args string }{
		{"count()", "count", "", "()"},
		{"uniqExact(toString(t1.`host`))", "uniqExact", "", "(toString(t1.`host`))"},
		{"quantileExact(0.5)(toFloat64OrNull(x))", "quantileExact", "(0.5)", "(toFloat64OrNull(x))"},
		{"topK(1)(s)", "topK", "(1)", "(s)"},
		{"groupArray(100)(s)", "groupArray", "(100)", "(s)"},
		// A literal with a parenthesis inside the arguments is not a parameter list.
		{"countIf(x = 'a)(b')", "countIf", "", "(x = 'a)(b')"},
		{"argMaxIf(v, t, v IS NOT NULL)", "argMaxIf", "", "(v, t, v IS NOT NULL)"},
	}
	for _, c := range cases {
		name, params, args := splitCall(c.call)
		if name != c.name || params != c.params || args != c.args {
			t.Errorf("splitCall(%q) = %q %q %q, want %q %q %q", c.call, name, params, args, c.name, c.params, c.args)
		}
	}
}

// On shards an aggregate call becomes its -State form on the shard side
// and its -Merge form over that column on the initiator's.
func TestShardAgg(t *testing.T) {
	b := &Builder{shards: true}
	if got := b.shardAgg("count()"); got != "countMerge(`__s1`)" {
		t.Errorf("count: %s", got)
	}
	if got := b.shardAgg("quantileExact(0.5)(x)"); got != "quantileExactMerge(0.5)(`__s2`)" {
		t.Errorf("quantile: %s", got)
	}
	want := []string{"countState() AS `__s1`", "quantileExactState(0.5)(x) AS `__s2`"}
	if len(b.states) != 2 || b.states[0] != want[0] || b.states[1] != want[1] {
		t.Errorf("states: %q", b.states)
	}
	one := &Builder{}
	if got := one.shardAgg("count()"); got != "count()" || len(one.states) != 0 {
		t.Errorf("one host: %s %q", got, one.states)
	}
}
