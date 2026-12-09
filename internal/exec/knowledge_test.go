// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

func rows(t *Table, cols ...string) string {
	var out []string
	for _, r := range t.Rows {
		var parts []string
		for _, c := range cols {
			parts = append(parts, Format(r[c]))
		}
		out = append(out, strings.Join(parts, "/"))
	}
	return strings.Join(out, " ")
}

func TestJoinMax(t *testing.T) {
	left := func() *Table {
		return &Table{Columns: []string{"host", "n"}, Rows: []Row{{"host": "a", "n": "1"}, {"host": "b", "n": "2"}, {"host": "c", "n": "3"}}}
	}
	right := &Table{Columns: []string{"host", "team"}, Rows: []Row{{"host": "a", "team": "x"}, {"host": "a", "team": "y"}, {"host": "b", "team": "z"}}}
	for _, c := range []struct {
		max  int
		typ  string
		want string
	}{
		{1, "inner", "a/1/x b/2/z"},
		{2, "inner", "a/1/x a/1/y b/2/z"},
		{0, "inner", "a/1/x a/1/y b/2/z"},
		{0, "left", "a/1/x a/1/y b/2/z c/3/"},
	} {
		out, err := (&Join{Type: c.typ, Overwrite: true, Max: c.max, Fields: []string{"host"}, Right: right}).Apply(left())
		if err != nil {
			t.Fatal(err)
		}
		if got := rows(out, "host", "n", "team"); got != c.want {
			t.Errorf("max=%d type=%s: %s, want %s", c.max, c.typ, got, c.want)
		}
	}
}

func TestJoinUseTime(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 11, 1, h, 0, 0, 0, time.UTC) }
	left := func() *Table {
		return &Table{Columns: []string{"_time", "user"}, Rows: []Row{{"_time": at(10), "user": "alice"}}}
	}
	right := &Table{Columns: []string{"_time", "user", "event"}, Rows: []Row{
		{"_time": at(9), "user": "alice", "event": "before"},
		{"_time": at(11), "user": "alice", "event": "after"},
	}}
	earlier, err := (&Join{Type: "inner", Overwrite: false, Max: 0, UseTime: true, Earlier: true, Fields: []string{"user"}, Right: right}).Apply(left())
	if err != nil || rows(earlier, "event") != "before" {
		t.Errorf("earlier: %v %s", err, rows(earlier, "event"))
	}
	later, err := (&Join{Type: "inner", Overwrite: false, Max: 0, UseTime: true, Earlier: false, Fields: []string{"user"}, Right: right}).Apply(left())
	if err != nil || rows(later, "event") != "after" {
		t.Errorf("later: %v %s", err, rows(later, "event"))
	}
	// overwrite=false keeps the result's own _time.
	if got := Format(later.Rows[0]["_time"]); got != Format(at(10)) {
		t.Errorf("overwrite=false replaced _time: %s", got)
	}
}

func TestFormatOptions(t *testing.T) {
	in := func() *Table {
		return &Table{Columns: []string{"host", "port", "_raw"}, Rows: []Row{
			{"host": "a", "port": []any{"80", "443"}, "_raw": "x"},
			{"host": "b", "port": "22"},
			{"host": "c"},
		}}
	}
	for _, c := range []struct {
		step FormatStep
		want string
	}{
		{FormatStep{}, `((host="a" AND (port="80" OR port="443")) OR (host="b" AND port="22") OR host="c")`},
		{FormatStep{MvSep: "AND", MaxResults: 1}, `(host="a" AND (port="80" AND port="443"))`},
		{FormatStep{Seps: []string{"[", "{", ",", "}", ";", "]"}, MaxResults: 2}, `[ { host="a" , (port="80" OR port="443") } ; { host="b" , port="22" } ]`},
	} {
		out, err := c.step.Apply(in())
		if err != nil {
			t.Fatal(err)
		}
		if got := out.Rows[0]["search"]; got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.step.Describe(), got, c.want)
		}
	}
	empty, _ := FormatStep{EmptyStr: "none"}.Apply(&Table{Columns: []string{"host"}})
	if empty.Rows[0]["search"] != "none" {
		t.Errorf("emptystr: %v", empty.Rows[0]["search"])
	}
	none, _ := FormatStep{}.Apply(&Table{Columns: []string{"host"}})
	if none.Rows[0]["search"] != "NOT ()" {
		t.Errorf("no rows: %v", none.Rows[0]["search"])
	}
}

func TestReturnMultivalue(t *testing.T) {
	in := &Table{Columns: []string{"user", "src"}, Rows: []Row{{"user": []any{"alice", "bob"}, "src": "10.0.0.1"}}}
	for _, c := range []struct {
		items []spl.ReturnItem
		want  string
	}{
		{[]spl.ReturnItem{{Field: "user"}}, `(user="alice" OR user="bob")`},
		{[]spl.ReturnItem{{Field: "user", Value: true}}, `("alice" OR "bob")`},
		{[]spl.ReturnItem{{Field: "user", Alias: "who"}, {Field: "src"}}, `((who="alice" OR who="bob") AND src="10.0.0.1")`},
	} {
		out, err := (&Return{Count: 1, Items: c.items}).Apply(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(out.Rows[0]["search"]); got != c.want {
			t.Errorf("%v: %s, want %s", c.items, got, c.want)
		}
	}
}
