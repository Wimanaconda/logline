// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

func TestEvalOf(t *testing.T) {
	for _, c := range []struct {
		search string // what a subsearch returned, as search text
		want   string
	}{
		{`host="web-01"`, `(host = "web-01")`},
		{`(host="a" OR host="b") AND tier="prod"`, `(((host = "a") OR (host = "b")) AND (tier = "prod"))`},
		{`"12.5"`, `12.5`},
		{`web-01`, `"web-01"`},
		{`count>=3`, `(count >= 3)`},
		{`host=web*`, `(host LIKE "web%")`},
		{`host!=db*`, `NOT (host LIKE "db%")`},
		{`NOT host="a"`, `NOT (host = "a")`},
		{`host IN (a, b)`, `((host = "a") OR (host = "b"))`},
		{`NOT ()`, `false()`},
	} {
		se, err := parseTerms(c.search)
		if err != nil {
			t.Fatalf("%s: %v", c.search, err)
		}
		e, err := EvalOf(se)
		if err != nil {
			t.Fatalf("%s: %v", c.search, err)
		}
		if got := spl.FormatExpr(e); got != c.want {
			t.Errorf("%s: %s, want %s", c.search, got, c.want)
		}
	}
}

func TestEvalSubsearchResolved(t *testing.T) {
	opts, err := CaseOptions("../../testdata/corpus/x")
	if err != nil {
		t.Fatal(err)
	}
	pl, err := spl.Parse(`| inputlookup hosts | where [| inputlookup hosts | where tier="canary" | return host] | eval n=[| inputlookup hosts | where tier="none" | return $host]`)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Build(pl, opts)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Describe()
	if !strings.Contains(d, `'web-03'`) || strings.Contains(d, "[") {
		t.Errorf("the subsearches are not resolved:\n%s", d)
	}
	// A subsearch where the planner does not run one is an error that says so.
	pl, _ = spl.Parse(`index=web | stats count by host | streamstats count AS n reset_before="(n > [| inputlookup hosts | return $host])"`)
	if pl != nil {
		if _, err := Build(pl, opts); err == nil || !strings.Contains(err.Error(), "only read in eval and where") {
			t.Errorf("streamstats: %v", err)
		}
	}
}
