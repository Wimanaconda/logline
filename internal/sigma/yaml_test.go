// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"encoding/json"
	"strings"
	"testing"
)

// plain turns a parsed document into JSON-shaped values for comparing:
// a Map becomes a list of [key, value] pairs so the order shows.
func plain(v any) any {
	switch x := v.(type) {
	case *Map:
		out := []any{}
		for _, k := range x.Keys {
			out = append(out, []any{k, plain(x.Values[k])})
		}
		return map[string]any{"map": out}
	case []any:
		out := []any{}
		for _, e := range x {
			out = append(out, plain(e))
		}
		return out
	case Num:
		return map[string]any{"num": string(x)}
	}
	return v
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(plain(v))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestYAMLShapes(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"block map and nesting", "a: 1\nb:\n  c: x\n  d: 'y z'\n",
			`{"map":[["a",{"num":"1"}],["b",{"map":[["c","x"],["d","y z"]]}]]}`},
		{"list at the key's indentation", "a:\n- x\n- y\nb: 2\n",
			`{"map":[["a",["x","y"]],["b",{"num":"2"}]]}`},
		{"list of maps", "sel:\n  - Image|endswith: '\\a.exe'\n    User: bob\n  - EventID: 4688\n",
			`{"map":[["sel",[{"map":[["Image|endswith","\\a.exe"],["User","bob"]]},{"map":[["EventID",{"num":"4688"}]]}]]]}`},
		{"flow collections", "a: [1, 'two', \"three\", four]\nb: {x: 1, y: [a, b]}\nc: []\n",
			`{"map":[["a",[{"num":"1"},"two","three","four"]],["b",{"map":[["x",{"num":"1"}],["y",["a","b"]]]}],["c",[]]]}`},
		{"scalars", "a: true\nb: ~\nc: null\nd: -12\ne: 1.10\nf: 0x10\ng: 2026-11-17\nh:\n",
			`{"map":[["a",true],["b",null],["c",null],["d",{"num":"-12"}],["e",{"num":"1.10"}],["f","0x10"],["g","2026-11-17"],["h",null]]}`},
		{"comments", "# head\na: x # trailing\nb: 'q # not a comment'\n  # an indented comment\nc: y#not\n",
			`{"map":[["a","x"],["b","q # not a comment"],["c","y#not"]]}`},
		{"quoting", "a: 'it''s'\nb: \"tab\\there \\\"q\\\" \\u00e9\"\nc: C:\\Windows\\System32\n",
			`{"map":[["a","it's"],["b","tab\there \"q\" é"],["c","C:\\Windows\\System32"]]}`},
		{"a quoted key with a colon", "'a: b|contains': x\n\"c\": y\n",
			`{"map":[["a: b|contains","x"],["c","y"]]}`},
		{"multi-line plain scalar", "description: one\n  two\n\n  three\nnext: z\n",
			`{"map":[["description","one two\nthree"],["next","z"]]}`},
		{"multi-line quoted scalar", "d: 'one\n  two'\n",
			`{"map":[["d","one two"]]}`},
		{"literal block", "d: |\n  line one\n    indented\n\n  last\nn: 1\n",
			`{"map":[["d","line one\n  indented\n\nlast\n"],["n",{"num":"1"}]]}`},
		{"literal block, strip and keep", "a: |-\n  x\n  y\n\nb: |+\n  z\n\nc: 1\n",
			`{"map":[["a","x\ny"],["b","z\n\n"],["c",{"num":"1"}]]}`},
		{"folded block", "d: >\n  one\n  two\n\n  three\n",
			`{"map":[["d","one two\nthree\n"]]}`},
		{"folded block with more-indented lines", "d: >-\n  one\n    code\n  two\n",
			`{"map":[["d","one\n  code\ntwo"]]}`},
		{"explicit indentation", "d: |2\n    four spaces\n",
			`{"map":[["d","  four spaces\n"]]}`},
		{"nested lists", "a:\n  - - x\n    - y\n  - z\n",
			`{"map":[["a",[["x","y"],"z"]]]}`},
		{"list item that is a map with a list", "a:\n  - k:\n      - 1\n    j: 2\n",
			`{"map":[["a",[{"map":[["k",[{"num":"1"}]],["j",{"num":"2"}]]}]]]}`},
		{"empty list item", "a:\n  -\n  - x\n",
			`{"map":[["a",[null,"x"]]]}`},
		{"a value starting with an asterisk", "a: *\\cmd.exe\n",
			`{"map":[["a","*\\cmd.exe"]]}`},
	}
	for _, c := range cases {
		v, err := ParseYAML(c.src, 1)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := asJSON(t, v); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestYAMLRefuses(t *testing.T) {
	cases := []struct{ src, want string }{
		{"a: 1\na: 2\n", `line 2: the key "a" appears twice`},
		{"a:\n\tb: 1\n", "line 2: a tab in the indentation"},
		{"a: &x 1\n", "anchors and tags are not supported"},
		{"a: !!str 1\n", "anchors and tags are not supported"},
		{"? a\n: b\n", "complex keys"},
		{"a: 'open\n", "not closed"},
		{"a: [1, 2\n", "not closed"},
		{"a: b\n  c: d\n", "a key inside a multi-line value"},
		{"a:\n  - x\n  y: 1\n", "line 3"},
		{"a: \"bad \\q\"\n", "unknown escape"},
	}
	for _, c := range cases {
		_, err := ParseYAML(c.src, 1)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.src, err, c.want)
		}
	}
	if _, err := ParseYAML(strings.Repeat("x", MaxDocBytes+1), 1); err == nil {
		t.Error("an oversized document read")
	}
	deep := ""
	for i := 0; i < 60; i++ {
		deep += strings.Repeat(" ", i) + "k:\n"
	}
	if _, err := ParseYAML(deep+strings.Repeat(" ", 60)+"v\n", 1); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Errorf("a deep document: %v", err)
	}
}

func TestSplitDocuments(t *testing.T) {
	docs, starts := SplitDocuments("\ufeff# only a comment\n---\ntitle: a\n---\n# nothing\n---\ntitle: b\n...\n")
	if len(docs) != 2 || starts[0] != 3 || starts[1] != 7 {
		t.Fatalf("got %q %v", docs, starts)
	}
	got := ReadFile("title: x\nlogsource: {product: windows}\ndetection:\n  s: {a: 1}\n  condition: s\n---\ntitle: [1\n")
	if len(got) != 2 || got[0].Rule == nil || !strings.Contains(got[1].Err, "not closed") || got[1].Line != 7 {
		t.Fatalf("got %+v", got)
	}
}

func TestParseRuleFields(t *testing.T) {
	r, err := ParseRule("title: T\nid: abc\nlevel: High\nstatus: test\ntags: [attack.t1003, ATTACK.Credential-Access, cve.2021-1]\n"+
		"falsepositives: one\nlogsource:\n  product: Windows\n  service: Security\n  definition: needs auditing\n"+
		"detection:\n  a: {EventID: 1}\n  condition:\n    - a\n    - not a\n", 1)
	if err != nil {
		t.Fatal(err)
	}
	if r.Level != "high" || r.Logsource.Product != "windows" || r.Logsource.Service != "security" || r.Logsource.Definition != "needs auditing" ||
		len(r.Conditions) != 2 || len(r.FalsePositives) != 1 || strings.Join(r.Attack(), ",") != "attack.t1003,attack.credential-access" {
		t.Fatalf("got %+v attack %v", r, r.Attack())
	}
	for src, want := range map[string]string{
		"title: T\nlevel: severe\ndetection: {a: {x: 1}, condition: a}\n": "level",
		"title: T\n":                         "no detection",
		"title: T\ndetection: {a: {x: 1}}\n": "no condition",
		"- a\n- b\n":                         "a mapping",
		"title: T\nfilter:\n  rules: [a]\n  selection: {x: 1}\n": "filter rule",
	} {
		if _, err := ParseRule(src, 1); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", src, err, want)
		}
	}
}
