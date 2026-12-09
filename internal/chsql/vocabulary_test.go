// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// caseStrings collects the quoted names in the `case "a", "b":` lines
// of one function of a source file, from its declaration to the next
// top-level one.
func caseStrings(t *testing.T, file, decl string) map[string]bool {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, decl)
	if start < 0 {
		t.Fatalf("%s: %q not found", file, decl)
	}
	body := text[start+len(decl):]
	if end := strings.Index(body, "\nfunc "); end >= 0 {
		body = body[:end]
	}
	out := map[string]bool{}
	caseRe := regexp.MustCompile(`(?m)^\s*case ((?:"[^"]+",?\s*)+):`)
	nameRe := regexp.MustCompile(`"([^"]+)"`)
	for _, m := range caseRe.FindAllStringSubmatch(body, -1) {
		for _, n := range nameRe.FindAllStringSubmatch(m[1], -1) {
			out[n[1]] = true
		}
	}
	return out
}

func sortedKeys(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func asSet(t *testing.T, what string, list []string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, x := range list {
		if out[x] {
			t.Errorf("%s: %s listed twice", what, x)
		}
		out[x] = true
	}
	return out
}

// The eval function list is the compiler's switch, no more and no less.
func TestEvalFunctionsMatchCompiler(t *testing.T) {
	want := caseStrings(t, "eval.go", "func (b *Builder) call(c *spl.Call) (string, Kind, error) {")
	got := asSet(t, "eval functions", EvalFunctions())
	if g, w := sortedKeys(got), sortedKeys(want); g != w {
		t.Errorf("eval functions\n got %s\nwant %s", g, w)
	}
}

// The aggregation list is aggOver's switch with its aliases; the
// percentile pattern is the one the compiler matches.
func TestAggFunctionsMatchCompiler(t *testing.T) {
	want := caseStrings(t, "stats.go", "func (b *Builder) aggOver(a spl.Agg, over string) (string, Kind, string, error) {")
	got := asSet(t, "aggregations", AggFunctions())
	if g, w := sortedKeys(got), sortedKeys(want); g != w {
		t.Errorf("aggregations\n got %s\nwant %s", g, w)
	}
	re := regexp.MustCompile(PercentilePattern())
	for _, ok := range []string{"p95", "perc99.9", "exactperc50", "upperperc90"} {
		if !re.MatchString(ok) {
			t.Errorf("%s should be a percentile", ok)
		}
	}
	for _, no := range []string{"p", "percentile", "pct95", "p95x"} {
		if re.MatchString(no) {
			t.Errorf("%s should not be a percentile", no)
		}
	}
	// Fresh copies: a caller cannot change the lists.
	EvalFunctions()[0] = "x"
	AggFunctions()[0] = "x"
	if EvalFunctions()[0] != "if" || AggFunctions()[0] != "count" {
		t.Errorf("the lists are shared")
	}
}
