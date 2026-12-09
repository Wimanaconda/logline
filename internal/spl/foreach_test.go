// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"strings"
	"testing"
)

func foreachOf(t *testing.T, q string) *ForeachCmd {
	t.Helper()
	pl, err := Parse(q)
	if err != nil {
		t.Fatalf("Parse(%q): %v", q, err)
	}
	return pl.Commands[len(pl.Commands)-1].(*ForeachCmd)
}

// The templates are filled in the parsed body: what foreach runs for a
// plain field name is what it ran when it filled in the text.
func TestForeachFillsTheTree(t *testing.T) {
	c := foreachOf(t, `index=web | foreach *_ms [eval <<MATCHSTR>>_s = <<FIELD>> / 1000, '<<FIELD>>_x' = "<<FIELD>>" . "!", n = <<MATCHSEG1>> + 1]`)
	e, err := c.Eval([]string{"load_ms", "x"})
	if err != nil {
		t.Fatal(err)
	}
	got := FormatCommand(e)
	want := `eval load_s = (load_ms / 1000), load_ms_x = ("load_ms" . "!"), n = (load + 1)`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// What a wildcard matched, when it is a number, is a number where the
	// template stands alone outside quotes.
	c = foreachOf(t, `index=web | foreach v_* [eval total = total + <<MATCHSTR>>, f = '<<MATCHSTR>>']`)
	e, err = c.Eval([]string{"v_5", "v_1.5"})
	if err != nil {
		t.Fatal(err)
	}
	got = FormatCommand(e)
	want = `eval total = (total + 5), f = '5', total = (total + 1.5), f = '1.5'`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A field name from the data is one field's name, whatever it holds: it
// never becomes search text, a second command or a macro call.
func TestForeachHostileNames(t *testing.T) {
	SetMacroExpander(func(s string) (string, error) {
		return strings.ReplaceAll(s, "`evil`", "zqx_macro"), nil
	})
	defer SetMacroExpander(nil)
	c := foreachOf(t, `index=web | foreach f_* [eval <<FIELD>> = <<FIELD>> * 2, s = "<<FIELD>>"]`)
	names := []string{
		"f_a) + 1 + (b",
		"f_x | delete",
		"f_x, y = 1",
		"f_x = 1 | eval y",
		"f_`evil`",
		"f_\" . \"",
		"f_' + '",
		"f_1+1",
		"f_" + strings.Repeat("(", 500),
	}
	e, err := c.Eval(names)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Assigns) != 2*len(names) {
		t.Fatalf("%d assignments for %d fields", len(e.Assigns), len(names))
	}
	for i, name := range names {
		a, s := e.Assigns[2*i], e.Assigns[2*i+1]
		if a.Field != name {
			t.Errorf("assigned %q, want %q", a.Field, name)
		}
		b, ok := a.Expr.(*Binary)
		if !ok {
			t.Errorf("%q: %s is not one product", name, FormatExpr(a.Expr))
			continue
		}
		if f, ok := b.L.(*FieldRef); !ok || f.Name != name {
			t.Errorf("%q: reads %s, want the field itself", name, FormatExpr(b.L))
		}
		if lit, ok := s.Expr.(*StrLit); !ok || lit.Value != name {
			t.Errorf("%q: the string is %s", name, FormatExpr(s.Expr))
		}
	}
}

// The body is parsed once, when the search is: a body that does not
// parse is an error then, at its bracket.
func TestForeachBodyParsedOnce(t *testing.T) {
	_, err := Parse(`index=web | foreach x [eval a = (1]`)
	if err == nil || !strings.Contains(err.Error(), "expected ')'") {
		t.Errorf("error %v", err)
	}
	_, err = Parse(`index=web | foreach x [stats count]`)
	if err == nil || !strings.Contains(err.Error(), "foreach runs eval only") {
		t.Errorf("error %v", err)
	}
	// A command built by hand is parsed when Eval needs it.
	c := &ForeachCmd{Fields: []string{"a"}, Body: "eval <<FIELD>>_2 = <<FIELD>> * 2", Templates: foreachDefaults}
	e, err := c.Eval(nil)
	if err != nil || FormatCommand(e) != "eval a_2 = (a * 2)" {
		t.Errorf("by hand: %v %v", e, err)
	}
}
