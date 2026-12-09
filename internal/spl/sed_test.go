// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseSed(t *testing.T) {
	cases := []struct {
		in   string
		want SedExpr
	}{
		{`s/a/b/`, SedExpr{Op: 's', Regex: "a", Replacement: "b"}},
		{`s/(\d+)/[\1]/g`, SedExpr{Op: 's', Regex: `(\d+)`, Replacement: `[\1]`, Global: true}},
		{`s|/api/|/v2/|`, SedExpr{Op: 's', Regex: "/api/", Replacement: "/v2/"}},
		{`s/a\/b/c/`, SedExpr{Op: 's', Regex: "a/b", Replacement: "c"}},
		{`s/x//gi`, SedExpr{Op: 's', Regex: "x", Global: true, Fold: true}},
		{`s/x/y/1`, SedExpr{Op: 's', Regex: "x", Replacement: "y"}},
		{`y/abc/xyz/`, SedExpr{Op: 'y', Regex: "abc", Replacement: "xyz"}},
	}
	for _, c := range cases {
		got, err := ParseSed(c.in)
		if err != nil {
			t.Errorf("ParseSed(%q): %v", c.in, err)
			continue
		}
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("ParseSed(%q) = %+v, want %+v", c.in, *got, c.want)
		}
	}
}

func TestParseSedErrors(t *testing.T) {
	cases := []struct{ in, wantSub string }{
		{`x/a/b/`, "starts with s/ or y/"},
		{`s`, "starts with s/ or y/"},
		{`s/a/b`, "needs three"},
		{`s//b/`, "needs a regular expression"},
		{`s/a/b/2`, "only the 2nd match is not supported yet"},
		{`s/a/b/q`, "unknown s/// flag"},
		{`y/ab/x/`, "same number of characters"},
		{`y/a/b/g`, "takes no flags"},
		{`s\a\b\`, "bad delimiter"},
	}
	for _, c := range cases {
		_, err := ParseSed(c.in)
		if err == nil || !strings.Contains(err.Error(), c.wantSub) {
			t.Errorf("ParseSed(%q): error %v, want one containing %q", c.in, err, c.wantSub)
		}
	}
}
