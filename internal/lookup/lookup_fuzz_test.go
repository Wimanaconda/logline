// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"bytes"
	"reflect"
	"testing"
)

// FuzzLookupCSV reads a lookup file as an upload (lookups.write) or a
// URL lookup's fetch gives it. Nothing may panic, every row has the
// header's width, and the table written back reads as the same fields.
func FuzzLookupCSV(f *testing.F) {
	for _, s := range []string{
		"host,owner\nweb-01,ops\nweb-02,\"dev, qa\"\n",
		"\xEF\xBB\xBFa,b,c\n1\n1,2,3\n\n",
		"a\n\"\"\n",
		"a,a\n1,2\n",
		"a\n\"x\ny\"\n\"z\r\nw\"\n",
		"1bad\nx\n",
		"",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		tab, err := Parse("fuzz", bytes.NewReader(data))
		if err != nil {
			return
		}
		for i, r := range tab.Rows {
			if len(r) != len(tab.Fields) {
				t.Fatalf("row %d has %d values for %d fields", i, len(r), len(tab.Fields))
			}
		}
		back, err := Parse("fuzz", bytes.NewReader(tab.CSV()))
		if err != nil {
			t.Fatalf("the table written back does not read: %v\n%q", err, tab.CSV())
		}
		if !reflect.DeepEqual(back.Fields, tab.Fields) {
			t.Fatalf("fields %v became %v", tab.Fields, back.Fields)
		}
	})
}

// FuzzLookupJSON reads a lookup given as a JSON array of objects.
func FuzzLookupJSON(f *testing.F) {
	for _, s := range []string{
		`[{"host":"web-01","n":1,"ok":true,"tags":["a","b"]},{"host":"web-02","extra":null}]`,
		`[]`,
		`[{"a":{"b":{"c":1}}}]`,
		`{"a":1}`,
		`[1,2]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		tab, err := ParseJSON("fuzz", data)
		if err != nil {
			return
		}
		for i, r := range tab.Rows {
			if len(r) != len(tab.Fields) {
				t.Fatalf("row %d has %d values for %d fields", i, len(r), len(tab.Fields))
			}
		}
	})
}
