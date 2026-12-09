// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"math"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// A number reaches the SQL as written only when it is plain decimal text;
// whatever else strconv.ParseFloat reads is formatted here.
func TestNumberSQL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"12", "12"},
		{"-0.5", "-0.5"},
		{".5", ".5"},
		{"5.", "5."},
		{"1e-3", "1e-3"},
		{"-2E+10", "-2E+10"},
		{"+5", "5"},
		{"0x1p4", "16"},
		{"1_000", "1000"},
		{"0x_1p4", "16"},
		{"Inf", "NULL"},
		{"-infinity", "NULL"},
		{"NaN", "NULL"},
		{"1e999", "NULL"},
		{"1e", "NULL"},
		{"--1", "NULL"},
		{"1) OR (1", "NULL"},
	}
	for _, c := range cases {
		if got := numberSQL(c.in); got != c.want {
			t.Errorf("numberSQL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A negative operand under unary minus must not make "--", the start of
// a SQL comment; a subsearch's value -5 is a number literal "-5".
func TestNegateNegative(t *testing.T) {
	b := &Builder{}
	sql, _, err := b.evalExpr(&spl.Unary{Op: "-", X: &spl.NumLit{Text: "-5", Value: -5}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sql, "--") || sql != "(-(-5))" {
		t.Errorf("got %q, want (-(-5))", sql)
	}
	if got := negate("x"); got != "(-(x))" {
		t.Errorf("negate(x) = %q", got)
	}
}

// num writes the shortest text that reads back as the number and
// refuses what has none.
func TestNum(t *testing.T) {
	for f, want := range map[float64]string{0: "0", -0.5: "-0.5", 1e21: "1e+21", 0.1: "0.1", 123456789: "1.23456789e+08", 1.5e-7: "1.5e-07"} {
		got, err := num(f)
		if err != nil || got != want {
			t.Errorf("num(%v) = %q, %v; want %q", f, got, err, want)
		}
	}
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got, err := num(f); err == nil {
			t.Errorf("num(%v) = %q, want an error", f, got)
		}
	}
}
