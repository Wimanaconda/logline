// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestDetectDelimited(t *testing.T) {
	lines := []string{
		"time,user,src,action",
		"2026-11-17T10:00:00Z,alice,10.0.0.5,login",
		"2026-11-17T10:00:03Z,bob,10.0.0.9,upload",
		`2026-11-17T10:00:07Z,"smith, jane",10.0.0.12,logout`,
	}
	d := Detect(lines)
	if d.Suggested != MethodDelimited || d.Delimited == nil || d.Delimited.Delimiter != "," || d.Delimited.Columns != 4 {
		t.Fatalf("%+v %+v", d, d.Delimited)
	}
	if strings.Join(d.Delimited.Names, ",") != "time,user,src,action" {
		t.Errorf("header names %v", d.Delimited.Names)
	}
	if len(d.Delimited.Rows) != 4 || d.Delimited.Rows[3][1] != "smith, jane" {
		t.Errorf("rows %q", d.Delimited.Rows)
	}
	tabs := Detect([]string{"a\tb\tc\td", "1\t2\t3\t4", "x\ty\tz\tw"})
	if tabs.Delimited == nil || tabs.Delimited.Delimiter != "\t" {
		t.Errorf("tabs %+v", tabs.Delimited)
	}
	pipes := Detect([]string{"2026|web-01|GET|200", "2026|web-02|POST|500"})
	if pipes.Delimited == nil || pipes.Delimited.Delimiter != "|" || pipes.Suggested != MethodDelimited {
		t.Errorf("pipes %+v", pipes)
	}
}

func TestDetectKV(t *testing.T) {
	d := Detect(kvLines)
	if d.Suggested != MethodKV || d.KV == nil || d.KV.Separator != "=" {
		t.Fatalf("%+v", d)
	}
	keys := map[string]KeyGuess{}
	for _, k := range d.KV.Keys {
		keys[k.Key] = k
	}
	if keys["user"].Count != 4 || keys["reason"].Count != 1 || keys["reason"].Examples[0] != "too slow" || keys["src_ip"].Field != "src_ip" {
		t.Errorf("keys %+v", d.KV.Keys)
	}
	colon := Detect([]string{"Account Name: jdoe Logon Type: 10", "Account Name: asmith Logon Type: 3"})
	if colon.KV == nil || colon.KV.Separator != ":" {
		t.Errorf("colon %+v", colon.KV)
	}
}

func TestDetectJSON(t *testing.T) {
	d := Detect(jsonTextLines)
	if d.Suggested != MethodJSON || d.JSON == nil || !d.JSON.Embedded || d.JSON.Count != 3 {
		t.Fatalf("%+v %+v", d, d.JSON)
	}
	paths := map[string]PathFound{}
	for _, p := range d.JSON.Paths {
		paths[p.Path] = p
	}
	if paths["user"].Count != 3 || paths["id"].Examples[0] != "42" || paths["ok"].Field != "ok" {
		t.Errorf("paths %+v", d.JSON.Paths)
	}
	whole := Detect([]string{`{"actor":{"name":"a","id":1},"items":[{"sku":"x"}],"tags":[]}`})
	got := map[string]string{}
	for _, p := range whole.JSON.Paths {
		got[p.Path] = p.Field
	}
	if whole.JSON.Embedded || got["actor.name"] != "name" || got["items[0].sku"] != "sku" {
		t.Errorf("whole %+v", whole.JSON)
	}
}

func TestDetectXML(t *testing.T) {
	ev := `<Event><System><Provider Name="Security"/><EventID>4625</EventID></System><EventData><Data Name="TargetUserName">jdoe</Data><Data Name="IpAddress">10.1.2.3</Data></EventData></Event>`
	d := Detect([]string{ev, strings.Replace(ev, "jdoe", "asmith", 1)})
	if d.Suggested != MethodXML || d.XML == nil {
		t.Fatalf("%+v", d)
	}
	got := map[string]PathFound{}
	for _, p := range d.XML.Paths {
		got[p.Path] = p
	}
	for path, field := range map[string]string{
		"Event/System/Provider/@Name":                "Name",
		"Event/System/EventID":                       "EventID",
		"Event/EventData/Data[@Name=TargetUserName]": "TargetUserName",
		"Event/EventData/Data[@Name=IpAddress]":      "IpAddress",
	} {
		if got[path].Field != field {
			t.Errorf("%s: %+v", path, got[path])
		}
	}
	if p := got["Event/EventData/Data[@Name=TargetUserName]"]; p.Count != 2 || len(p.Examples) != 2 {
		t.Errorf("examples %+v", p)
	}
	// The detected paths validate and extract.
	x := Extraction{Sourcetype: "s", Method: MethodXML}
	for _, p := range d.XML.Paths {
		x.Fields = append(x.Fields, Field{Name: p.Field, Path: p.Path})
	}
	vals := apply(t, x, ev)
	if vals["TargetUserName"] != "jdoe" || vals["IpAddress"] != "10.1.2.3" || vals["EventID"] != "4625" || vals["Name"] != "Security" {
		t.Errorf("%v", vals)
	}
}

func TestDetectNothing(t *testing.T) {
	d := Detect([]string{"just some words here", "and more words over there"})
	if d.Suggested != MethodHighlight {
		t.Errorf("suggested %s", d.Suggested)
	}
}

func TestExplain(t *testing.T) {
	e := Explain(`^\w+ \[(?<pid>\d+)\]: for (?P<user>[^ ]+?) from (?:\d{1,3}\.){3}\d{1,3}$`)
	var parts []string
	for _, p := range e.Parts {
		parts = append(parts, p.Words)
	}
	text := strings.Join(parts, " | ")
	for _, want := range []string{
		"the start of the event",
		"one or more letters, digits or underscores",
		`the text " ["`,
		"the value of pid: one or more digits",
		`the value of user: one or more characters other than spaces, as few as possible`,
		"(one to three",
		"the end of the event",
	} {
		if want == "(one to three" {
			want = "(1 to 3 digits, then the text \".\"), 3 times"
		}
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// The tokens put the regex back together, and know their group.
	var b strings.Builder
	fields := map[string]bool{}
	for _, tk := range e.Tokens {
		b.WriteString(tk.Text)
		if tk.Field != "" {
			fields[tk.Field] = true
		}
	}
	if b.String() != e.Regex || !fields["pid"] || !fields["user"] {
		t.Errorf("tokens %q", b.String())
	}
	// Alternation, classes, flags, escapes.
	for re, want := range map[string]string{
		`(?i)user=(?<u>alice|bob)`:    "letters match in any case",
		`[A-Za-z]+`:                   "one or more letters",
		`[0-9a-fA-F]{8}`:              "exactly 8 hex digits",
		`(?<a>x|)`:                    "either the text \"x\", or nothing",
		`\s*=\s*`:                     "any number of spaces, tabs or line breaks",
		`(?s)a.*b`:                    "any number of any characters",
		`a.b`:                         "any character but a line break",
		`\bport\B`:                    "a place that is not a word boundary",
		`[^"\n]+`:                     `characters other than "\"" or line breaks`,
		`\t`:                          "a tab",
		`x?`:                          "optionally \"x\"",
		`(?:ab)+`:                     "(the text \"ab\"), one or more times",
		`\d{2,}`:                      "at least 2 digits",
		`\d{2,4}`:                     "2 to 4 digits",
		`(?<f>[\w.-]+)`:               `one or more characters among letters, digits, underscores, "." or "-"`,
		`(?<f>a)(?<g>b)`:              "the value of g",
		`\p{Greek}+`:                  "one or more characters of the class p{Greek}",
		`(?:x|y)*`:                    ", any number of times",
		`(?<v>"[^"]*"|[^"\s,;)\]}]*)`: "either the text",
	} {
		var all []string
		for _, p := range Explain(re).Parts {
			all = append(all, p.Words)
		}
		if got := strings.Join(all, " | "); !strings.Contains(got, want) {
			t.Errorf("%s: %q lacks %q", re, got, want)
		}
	}
	// What it cannot follow is one part.
	if e := Explain(`(unclosed`); len(e.Parts) != 1 || len(e.Tokens) != 1 {
		t.Errorf("unclosed %+v", e)
	}
}

func TestCostWarnings(t *testing.T) {
	codes := func(re string) string {
		var out []string
		for _, w := range regexWarnings(re, 0) {
			out = append(out, w.Code)
		}
		return strings.Join(out, ",")
	}
	for re, want := range map[string]string{
		`\bfor (?<user>\S+) from`:             "",
		`from (?<ip>\d{1,3}(?:\.\d{1,3}){3})`: "",
		`.*user=(?<u>\S+)`:                    "leading-wildcard",
		`(?<a>\d+)\s(?<b>\w+)`:                "no-literal",
		`^(?<a>[^,]*),(?<b>[^,]*)`:            "",
		`a=(?<a>.*) b=(?<b>.*) c=(?<c>.*)`:    "many-wildcards",
		`id=(?<a>\d{1,500})`:                  "big-repeat",
		`ab(?<a>(?:\w+\s?)+)`:                 "nested-repeat",
		`(?s)msg=(?<m>.*)end`:                 "dotall-wildcard",
	} {
		if got := codes(re); got != want {
			t.Errorf("%s: %q, want %q", re, got, want)
		}
	}
	x := Extraction{Sourcetype: "s", Regex: `\bfor (?<user>\S+) from`}
	c, err := Prepare(x)
	if err != nil {
		t.Fatal(err)
	}
	// The measured time depends on the host and its load, so it is only
	// checked for being a time; the levels are checked at fixed times.
	cost := EstimateCost(c, sshdLines, 2_000_000)
	if cost.NsPerEvent <= 0 || math.IsInf(cost.NsPerEvent, 0) || cost.CPUPerDay <= 0 || !strings.Contains(cost.Words, "2.0 million events a day") {
		t.Errorf("cost %+v", cost)
	}
	for ns, want := range map[float64]string{300: "low", costMedium: "medium", costHigh - 1: "medium", costHigh: "high"} {
		got := costAt(Cost{Regexes: 1, NsPerEvent: ns, EventsPerDay: 2_000_000})
		if got.Level != want || got.CPUPerDay != ns*2_000_000/1e9 || (want == "high") != strings.Contains(fmt.Sprint(got.Warnings), "slow-measured") {
			t.Errorf("at %v ns: %+v, want %s", ns, got, want)
		}
	}
	if got := costAt(Cost{Regexes: 1, NsPerEvent: 300, Warnings: regexWarnings(`.*user=(?<u>\S+)`, 0)}); got.Level != "medium" {
		t.Errorf("a cheap regex with a warning: %+v", got)
	}
	many := Extraction{Sourcetype: "s", Method: MethodKV}
	for _, k := range strings.Fields("a b c d e f g h i j") {
		many.Fields = append(many.Fields, Field{Name: k, Key: k})
	}
	c, _ = Prepare(many)
	if cost := EstimateCost(c, kvLines, 0); cost.Level == "low" || !strings.Contains(fmt.Sprint(cost.Warnings), "many-regexes") {
		t.Errorf("many %+v", cost)
	}
}

func TestSuggestCIM(t *testing.T) {
	first := func(name string, vals ...string) string {
		s := SuggestCIM(name, vals)
		if len(s) == 0 {
			return ""
		}
		return s[0].Field
	}
	for _, c := range []struct {
		name, want string
		vals       []string
	}{
		{"username", "user", []string{"alice"}},
		{"clientip", "src", []string{"10.0.0.5"}},
		{"peer", "src", []string{"10.0.0.5", "192.0.2.1"}},
		{"verb", "http_method", []string{"GET"}},
		{"rc", "status", []string{"200", "404"}},
		{"sport", "src_port", []string{"51234"}},
		{"to_port", "dest_port", []string{"443"}},
		{"page", "uri_path", []string{"/index.html"}},
		{"outcome", "action", []string{"success"}},
		{"result_word", "action", []string{"failure", "success"}},
		{"lvl", "severity", []string{"info", "error"}},
		{"hw", "mac", []string{"00:1a:2b:3c:4d:5e"}},
		{"user", "", []string{"alice"}},
		{"thing", "", []string{"x y"}},
	} {
		if got := first(c.name, c.vals...); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.name, c.vals, got, c.want)
		}
	}
	s := SuggestCIM("src_ip", []string{"10.0.0.5"})
	if len(s) == 0 || s[0].Field != "src" || len(s[0].Models) == 0 || s[0].Why == "" {
		t.Errorf("%+v", s)
	}
}

func TestPreview(t *testing.T) {
	x := Extraction{Sourcetype: "linux_secure", Regex: `password for (?<user>[\w.-]+)`}
	labels := &Labels{
		Fields: []FieldExamples{
			{Name: "user", Examples: []Example{span(t, sshdLines, 0, "alice")}, Wrong: []Example{span(t, sshdLines, 2, "invalid")}},
		},
		Negatives: []int{4},
	}
	res, err := Preview(x, sshdLines, labels, 0)
	if err != nil {
		t.Fatal(err)
	}
	status := make([]string, len(res.Events))
	for i, e := range res.Events {
		status[i] = e.Status
	}
	// Line 1 says publickey; line 2 gives "invalid", marked wrong; line 4
	// does not match at all, as wanted.
	if strings.Join(status, ",") != "match,miss,wrong,match,excluded,match" {
		t.Errorf("status %v", status)
	}
	if res.Matched != 4 || res.Counts["match"] != 3 || res.Total != 6 {
		t.Errorf("counts %+v", res)
	}
	h := res.Events[0].Hits[0]
	if h.Field != "user" || h.Value != "alice" || sshdLines[0][h.Start:h.End] != "alice" {
		t.Errorf("hit %+v", h)
	}
	var user FieldStat
	for _, f := range res.Fields {
		if f.Name == "user" {
			user = f
		}
	}
	if user.Matched != 4 || user.Distinct != 4 || user.Rate < 0.66 || user.Numeric {
		t.Errorf("user stat %+v", user)
	}
	if len(res.Explain) != 1 || res.SearchTime == nil || res.Cost.Level == "" {
		t.Errorf("explain/cost %+v", res)
	}
	// An example the regex misses shows where it was.
	missLabels := &Labels{Fields: []FieldExamples{{Name: "user", Examples: []Example{span(t, sshdLines, 4, "root")}}}}
	res, _ = Preview(x, sshdLines, missLabels, 0)
	ev := res.Events[4]
	if ev.Status != "wrong" || len(ev.Hits) != 1 || ev.Hits[0].Status != "expected" || ev.Hits[0].Value != "root" {
		t.Errorf("missed example %+v", ev)
	}
	// JSON values are found in the text.
	j := Extraction{Sourcetype: "s", Method: MethodJSON, Fields: []Field{{Name: "user", Path: "user"}, {Name: "id", Path: "id"}}}
	res, err = Preview(j, jsonTextLines, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	h = res.Events[2].Hits[0]
	if h.Value != "svc.deploy" || jsonTextLines[2][h.Start:h.End] != "svc.deploy" {
		t.Errorf("json hit %+v", h)
	}
	for _, f := range res.Fields {
		if f.Name == "id" && !f.Numeric {
			t.Errorf("id numeric %+v", f)
		}
	}
	// A quoted key=value has its span without the quotes.
	k := Extraction{Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "reason", Key: "reason"}}}
	res, _ = Preview(k, kvLines, nil, 0)
	h = res.Events[1].Hits[0]
	if h.Value != "too slow" || kvLines[1][h.Start:h.End] != "too slow" {
		t.Errorf("kv hit %+v", h)
	}
	if _, err := Preview(Extraction{Sourcetype: "s", Regex: `(?<a>`}, sshdLines, nil, 0); err == nil {
		t.Error("a bad regex previewed")
	}
}
