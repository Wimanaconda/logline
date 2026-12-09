// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"reflect"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

const catalogXML = `<?xml version="1.0"?>
<!-- a comment -->
<catalog>
  <book id="b1" lang='en'><title>Rivers &amp; Hills</title><price>10.5</price></book>
  <book id="b2"><title><![CDATA[a <b> c]]></title><price/></book>
</catalog>`

func TestIsXML(t *testing.T) {
	for src, want := range map[string]bool{
		catalogXML:                 true,
		"  <a>x</a>\n":             true,
		`{"a":1}`:                  false,
		"<34>Oct 11 host sshd: hi": false, // a syslog priority, not an element
		"<a>unterminated":          false,
		"text <a>x</a>":            false,
	} {
		if got := isXML(src); got != want {
			t.Errorf("isXML(%q) = %v, want %v", src, got, want)
		}
	}
}

func TestSpathXMLValue(t *testing.T) {
	cases := []struct {
		path string
		want any
	}{
		{"catalog.book.title", "Rivers & Hills"},
		{"book.title", "Rivers & Hills"}, // below the root too
		{"catalog.book{}.title", []any{"Rivers & Hills", "a <b> c"}},
		{"catalog.book{2}.title", "a <b> c"},
		{"catalog.book{1}{@lang}", "en"},
		{"catalog.book{}{@id}", []any{"b1", "b2"}},
		{"catalog.book{@id}", "b1"},
		{"catalog.book{3}.title", nil},
		{"catalog.book{0}.title", nil},
		{"catalog.book{}.price", []any{"10.5"}}, // an empty element is no value
		{"catalog.book{@nosuch}", nil},
		{"catalog.nosuch", nil},
		{"catalog.book{}.nosuch", []any{}},
	}
	for _, c := range cases {
		steps, err := spl.ParseSpathPath(c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		if got := spathXMLValue(catalogXML, steps); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.path, got, c.want)
		}
	}
}

func TestSpathXMLFields(t *testing.T) {
	fields := map[string][]any{}
	var order []string
	spathXMLFields(catalogXML, fields, &order)
	wantOrder := []string{"catalog.book{@id}", "catalog.book{@lang}", "catalog.book.title", "catalog.book.price"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("order = %v, want %v", order, wantOrder)
	}
	want := map[string][]any{
		"catalog.book{@id}":   {"b1", "b2"},
		"catalog.book{@lang}": {"en"},
		"catalog.book.title":  {"Rivers & Hills", "a <b> c"},
		"catalog.book.price":  {"10.5"},
	}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("fields = %v, want %v", fields, want)
	}
}

func TestSpathApplyXMLAndJSON(t *testing.T) {
	tab := &Table{Columns: []string{"_raw"}, Rows: []Row{
		{"_raw": `<e kind="a"><user>u1</user></e>`},
		{"_raw": `{"user":"u2"}`},
	}}
	out, err := (&Spath{Input: "_raw"}).Apply(tab)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.Rows[0]["e.user"]; got != "u1" {
		t.Errorf("XML e.user = %v", got)
	}
	if got := out.Rows[0]["e{@kind}"]; got != "a" {
		t.Errorf("XML e{@kind} = %v", got)
	}
	if got := out.Rows[1]["user"]; got != "u2" {
		t.Errorf("JSON user = %v", got)
	}
}

func TestDecodeXML(t *testing.T) {
	for in, want := range map[string]string{
		"a &lt; b &amp;amp; &quot;q&quot; &apos;x&#39; &#65;&#x42;": `a < b &amp; "q" 'x' AB`,
		"&foo; &#xZZ; & tail": "&foo; &#xZZ; & tail",
		"plain":               "plain",
	} {
		if got := decodeXML(in); got != want {
			t.Errorf("decodeXML(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFieldsummary(t *testing.T) {
	tab := &Table{Columns: []string{"n", "kind", "size", "tags", "_raw"}, Rows: []Row{
		{"n": int64(1), "kind": "a", "size": "10", "tags": []any{"p", "q"}, "_raw": "x"},
		{"n": int64(2), "kind": "a", "size": "20", "tags": []any{"p", "q"}, "_raw": "y"},
		{"n": int64(3), "kind": "b", "size": "x", "tags": []any{"p", "q"}, "_raw": "z"},
		{"n": int64(4), "kind": "b", "size": nil, "tags": []any{"p", "q"}, "_raw": "w"},
	}}
	out, err := (&Fieldsummary{Cmd: &spl.FieldsummaryCmd{MaxVals: 2}}).Apply(tab)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Rows) != 4 {
		t.Fatalf("rows = %d, want 4 (no _raw): %v", len(out.Rows), out.Rows)
	}
	byField := map[string]Row{}
	for _, r := range out.Rows {
		byField[r["field"].(string)] = r
	}
	size := byField["size"]
	if size["count"] != int64(3) || size["distinct_count"] != int64(3) || size["numeric_count"] != int64(2) || size["mean"] != 15.0 || size["min"] != 10.0 || size["max"] != 20.0 {
		t.Errorf("size = %v", size)
	}
	if got := size["values"]; got != `[{"value":"10","count":1},{"value":"20","count":1}]` {
		t.Errorf("size values = %v", got)
	}
	if got := byField["tags"]["values"]; got != `[{"value":"p","count":4},{"value":"q","count":4}]` {
		t.Errorf("tags values = %v", got)
	}
	if byField["tags"]["count"] != int64(4) || byField["kind"]["mean"] != nil {
		t.Errorf("tags = %v, kind = %v", byField["tags"], byField["kind"])
	}
	one, err := (&Fieldsummary{Cmd: &spl.FieldsummaryCmd{MaxVals: 0, Fields: []string{"k*"}}}).Apply(tab)
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Rows) != 1 || one.Rows[0]["field"] != "kind" || one.Rows[0]["stdev"] != nil {
		t.Errorf("k* = %v", one.Rows)
	}
}
