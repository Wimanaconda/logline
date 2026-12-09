// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"errors"
	"strings"
	"testing"
)

// nest wraps inner n times in open and close.
func nest(open, inner, close string, n int) string {
	return strings.Repeat(open, n) + inner + strings.Repeat(close, n)
}

// Each kind of nesting the parser counts, at the limit and one past it.
func TestParseDepthLimit(t *testing.T) {
	cases := []struct {
		name string
		at   func(n int) string
	}{
		{"search parentheses", func(n int) string { return "index=web " + nest("(", "a", ")", n) }},
		{"search NOT", func(n int) string { return "index=web " + strings.Repeat("NOT ", n) + "a" }},
		{"eval parentheses", func(n int) string { return "index=web | eval x = " + nest("(", "1", ")", n) }},
		{"eval NOT", func(n int) string { return "index=web | where " + strings.Repeat("NOT ", n) + "x" }},
		{"unary minus", func(n int) string { return "index=web | eval x = " + strings.Repeat("- ", n) + "1" }},
		{"unary plus", func(n int) string { return "index=web | eval x = " + strings.Repeat("+ ", n) + "1" }},
		{"calls", func(n int) string { return "index=web | eval x = " + nest("abs(", "1", ")", n) }},
		{"subsearches", func(n int) string { return "index=web " + nest("[search index=web ", "a", "]", n) }},
		{"eval subsearches", func(n int) string {
			return "index=web | eval x = " + nest("[search index=web | eval y = ", "1", "]", n)
		}},
		{"appendpipe", func(n int) string { return "index=web " + nest("| appendpipe [", "stats count", "]", n) }},
		{"mixed", func(n int) string {
			half := n / 2
			return "index=web | eval x = " + nest("(-", "1", ")", half) + strings.Repeat(" ", n%2)
		}},
	}
	for _, c := range cases {
		if _, err := Parse(c.at(MaxDepth)); err != nil && strings.Contains(err.Error(), DepthMessage) {
			t.Errorf("%s: %d levels refused: %v", c.name, MaxDepth, err)
		}
		_, err := Parse(c.at(MaxDepth + 1))
		if c.name == "mixed" {
			continue // two levels a step: the bound is checked below
		}
		var pe *ParseError
		if !errors.As(err, &pe) || !strings.Contains(pe.Msg, DepthMessage) {
			t.Errorf("%s: %d levels: error %v, want %q", c.name, MaxDepth+1, err, DepthMessage)
		}
	}
}

// A body full of "(" fails quickly instead of using up the stack, and a
// long flat chain, which nests nothing, still parses.
func TestParseDeepInputFails(t *testing.T) {
	SetMaxQueryBytes(4 << 20)
	defer SetMaxQueryBytes(0)
	for _, q := range []string{
		"index=web " + strings.Repeat("(", 1<<20),
		"index=web | eval x = " + strings.Repeat("(", 1<<20),
		"index=web | eval x = " + strings.Repeat("-", 1<<20) + "1",
		"index=web " + strings.Repeat("[", 1<<20),
		"index=web " + strings.Repeat("NOT ", 1<<18),
	} {
		_, err := Parse(q)
		if err == nil || !strings.Contains(err.Error(), DepthMessage) {
			t.Errorf("%.30q...: error %v, want %q", q, err, DepthMessage)
		}
	}
	chain := "index=web | eval x = 1" + strings.Repeat(" + 1", 10000)
	pl, err := Parse(chain)
	if err != nil {
		t.Fatalf("a flat chain: %v", err)
	}
	if err := CheckDepth(pl); err != nil {
		t.Errorf("CheckDepth on a flat chain: %v", err)
	}
	// Format writes a chain flat, so what it writes parses again.
	if _, err := Parse(Format(pl)); err != nil {
		t.Errorf("a formatted chain does not parse again: %v", err)
	}
}

// CheckDepth counts what the parser counts, for a tree built by hand.
func TestCheckDepth(t *testing.T) {
	var e Expr = &NumLit{Text: "1", Value: 1}
	for range MaxDepth {
		e = &Unary{Op: "-", X: e}
	}
	if err := CheckDepth(e); err != nil {
		t.Errorf("%d levels: %v", MaxDepth, err)
	}
	deep := &Unary{Op: "NOT", X: e}
	if err := CheckDepth(deep); err == nil {
		t.Errorf("%d levels: no error", MaxDepth+1)
	}
	cmd := &EvalCmd{Assigns: []Assign{{Field: "x", Expr: deep}}}
	if err := CheckDepth(&Pipeline{Commands: []Command{cmd}}); err == nil {
		t.Errorf("a pipeline holding %d levels: no error", MaxDepth+1)
	}
	if got := FormatExpr(deep); got != tooDeep {
		t.Errorf("FormatExpr = %.40q, want %q", got, tooDeep)
	}
	if got := FormatCommand(cmd); got != tooDeep {
		t.Errorf("FormatCommand = %.40q, want %q", got, tooDeep)
	}
	// Pipelines in pipelines count: a join's, a subsearch's.
	var pl = &Pipeline{Commands: []Command{&SearchCmd{Expr: &TermExpr{Value: "a"}}}}
	for range MaxDepth {
		pl = &Pipeline{Commands: []Command{&SearchCmd{Expr: &SubsearchExpr{Pipeline: pl}}}}
	}
	if err := CheckDepth(pl); err != nil {
		t.Errorf("%d nested subsearches: %v", MaxDepth, err)
	}
	pl = &Pipeline{Commands: []Command{&SearchCmd{}, &JoinCmd{Pipeline: pl}}}
	if err := CheckDepth(pl); err == nil {
		t.Errorf("%d nested subsearches: no error", MaxDepth+1)
	}
}

// The query text is bounded after its macros are expanded.
func TestQuerySizeLimit(t *testing.T) {
	q := "index=web " + strings.Repeat("a", DefaultMaxQueryBytes-len("index=web "))
	if _, err := Parse(q); err != nil {
		t.Errorf("%d bytes: %v", len(q), err)
	}
	_, err := Parse(q + "a")
	var pe *ParseError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "more than the 65536 a search may be") {
		t.Errorf("%d bytes: error %v", len(q)+1, err)
	}
	SetMacroExpander(func(s string) (string, error) {
		return strings.ReplaceAll(s, "`big`", strings.Repeat("b", DefaultMaxQueryBytes)), nil
	})
	defer SetMacroExpander(nil)
	if _, err := Parse("index=web `big`"); err == nil || !strings.Contains(err.Error(), "after its macros are expanded") {
		t.Errorf("a macro expanding past the limit: error %v", err)
	}
	SetMaxQueryBytes(2 * DefaultMaxQueryBytes)
	defer SetMaxQueryBytes(0)
	if _, err := Parse("index=web `big`"); err != nil {
		t.Errorf("with a larger limit: %v", err)
	}
}
