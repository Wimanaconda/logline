// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// TestAutomaticLookups: an automatic lookup is a guarded join after the
// other layers, in the engine when its definition needs it, and left out
// when its lookup is gone.
func TestAutomaticLookups(t *testing.T) {
	lc := func(text string) *spl.LookupCmd {
		pl, err := spl.Parse("x | lookup " + text)
		if err != nil {
			t.Fatal(err)
		}
		return pl.Commands[1].(*spl.LookupCmd)
	}
	opts, err := CaseOptions("../../testdata/corpus/x")
	if err != nil {
		t.Fatal(err)
	}
	opts.SearchTime = []SearchTimeDef{{Sourcetype: "web", Lookups: []*spl.LookupCmd{lc("hosts host OUTPUT team AS owner"), lc("gone x OUTPUT y")}, Fields: []string{"owner", "y"}}}
	pl, _ := spl.Parse("index=web owner=platform | stats count by owner")
	p, err := Build(pl, opts)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Describe()
	for _, want := range []string{"LEFT ANY JOIN", "if(j1.`sourcetype` = 'web', if(`__m` = 1, `__o0`, NULL), if(j1.`fields`.`owner` IS NULL", "lowerUTF8(t2.`owner`) = 'platform'"} {
		if !strings.Contains(d, want) {
			t.Errorf("want %q in\n%s", want, d)
		}
	}
	if strings.Contains(d, "lookup_gone") {
		t.Errorf("a lookup that is gone was applied:\n%s", d)
	}
	opts.SearchTime[0].Lookups = []*spl.LookupCmd{lc("networks net AS clientip OUTPUT zone")}
	opts.SearchTime[0].Fields = []string{"zone"}
	pl, _ = spl.Parse("index=web | stats count by zone")
	if p, err = Build(pl, opts); err != nil {
		t.Fatal(err)
	}
	if len(p.Residual) < 2 || p.Residual[0].Describe() != "lookup networks net AS clientip OUTPUT zone" {
		t.Errorf("the CIDR lookup should run in the engine first: %s", p.Describe())
	}
}

func searchTimeDefs() []SearchTimeDef {
	return []SearchTimeDef{
		{Sourcetype: "app", Extract: []string{`(?<level>INFO|WARN|ERROR) (?<msg>.*)`}, Aliases: map[string]string{"sev": "level"},
			Calculated: map[string]string{"bad": `if(level=="ERROR", 1, 0)`}, Fields: []string{"bad", "level", "msg", "sev"}},
		{Sourcetype: "web", Extract: []string{`status=(?<code>\d+)`}, Fields: []string{"code"}},
	}
}

func searchTimeSQL(t *testing.T, query string) string {
	t.Helper()
	pl, err := spl.Parse(query)
	if err != nil {
		t.Fatalf("Parse(%q): %v", query, err)
	}
	o := CorpusOptions()
	o.SearchTime = searchTimeDefs()
	p, err := Build(pl, o)
	if err != nil {
		t.Fatalf("Build(%q): %v", query, err)
	}
	return p.Describe()
}

// TestSearchTime checks the shape of the layers a sourcetype's search-time
// half adds: guarded by sourcetype, applied only where wanted, and the
// leading search's terms on their fields lifted after them.
func TestSearchTime(t *testing.T) {
	appGuard := "if(t1.`sourcetype` = 'app', extractGroups(t1.`_raw`, '(?P<level>INFO|WARN|ERROR) (?P<msg>.*)'), [])"
	webGuard := "= 'web', extractGroups(t"
	cases := []struct {
		query     string
		want, not []string
	}{
		// Events show every field: every definition applies, and a field
		// the event has from index time keeps its value where the regex
		// does not match; an alias or a calculated field keeps the other
		// sourcetypes' value too, missing where it is missing.
		{`index=main`, []string{appGuard, webGuard,
			"if(length(__rex) = 0, if(t1.`fields`.`level` IS NULL, NULL, toString(t1.`fields`.`level`)), __rex[1]) AS `level`",
			"if(t2.`sourcetype` = 'app', t2.`level`, if(t2.`fields`.`sev` IS NULL, NULL, toString(t2.`fields`.`sev`))) AS `sev`",
			"if(t3.`sourcetype` = 'app', toString(if((t3.`level` = 'ERROR'), 1, 0)), if(t3.`fields`.`bad` IS NULL, NULL, toString(t3.`fields`.`bad`))) AS `bad`"}, nil},
		// A result names the fields it needs: only their definitions apply.
		{`index=main | stats count by level`, []string{appGuard}, []string{"'web'"}},
		{`index=main | stats count by code`, []string{webGuard}, []string{"'app'"}},
		{`index=main | stats count`, nil, []string{"extractGroups"}},
		// Pinned to a sourcetype, the others' definitions are skipped.
		{`index=main sourcetype=web`, []string{webGuard}, []string{"'app', extractGroups"}},
		{`index=main (sourcetype=web OR sourcetype=app) | stats count by code`, []string{webGuard}, nil},
		// A term on a search-time field in the leading search is lifted out
		// of the base, which lacks the field, and applied after the layers.
		{`index=main level=ERROR | stats count`, []string{appGuard, "lowerUTF8(t4.`level`) = 'error'"}, []string{"`fields`.`level`) = 'error'", "`fields`.`level`)) = 'error'"}},
		// The user's rex over the same name replaces the value, as always.
		{`index=app | rex field=_raw "(?<level>\w+)" | stats count by level`, []string{"if(length(__rex) = 0, NULL, __rex[1]) AS `level`"}, nil},
	}
	for _, c := range cases {
		sql := searchTimeSQL(t, c.query)
		for _, w := range c.want {
			if !strings.Contains(sql, w) {
				t.Errorf("%s:\nwant %q in\n%s", c.query, w, sql)
			}
		}
		for _, n := range c.not {
			if strings.Contains(sql, n) {
				t.Errorf("%s:\ndo not want %q in\n%s", c.query, n, sql)
			}
		}
	}
}

func TestSearchTimePrune(t *testing.T) {
	names := []string{"level", "code"}
	cases := []struct{ in, want string }{
		{`index=app level=ERROR`, `search index=app`},
		{`index=app level=ERROR host=web-01`, `search (index=app AND host=web-01)`},
		{`index=app (level=ERROR OR host=web-01)`, `search index=app`},
		{`index=app NOT level=INFO code=500`, `search index=app`},
		{`index=app host=web-01`, `search (index=app AND host=web-01)`},
	}
	for _, c := range cases {
		pl, err := spl.Parse(c.in)
		if err != nil {
			t.Fatal(err)
		}
		first := pl.Commands[0].(*spl.SearchCmd)
		got := spl.Format(&spl.Pipeline{Commands: []spl.Command{&spl.SearchCmd{Expr: pruneFields(first.Expr, names)}}})
		if got != c.want {
			t.Errorf("prune %q = %q, want %q", c.in, got, c.want)
		}
	}
	if p := pinnedSourcetypes(mustExpr(t, `index=app sourcetype=web`)); !p["web"] || len(p) != 1 {
		t.Errorf("pinned = %v", p)
	}
	if p := pinnedSourcetypes(mustExpr(t, `index=app sourcetype=web*`)); p != nil {
		t.Errorf("wildcard pinned = %v", p)
	}
	if p := pinnedSourcetypes(mustExpr(t, `index=app (sourcetype=web OR host=x)`)); len(p) != 0 {
		t.Errorf("or pinned = %v", p)
	}
}

func mustExpr(t *testing.T, q string) spl.SearchExpr {
	t.Helper()
	pl, err := spl.Parse(q)
	if err != nil {
		t.Fatal(err)
	}
	return pl.Commands[0].(*spl.SearchCmd).Expr
}
