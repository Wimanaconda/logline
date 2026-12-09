// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

func TestSearchTimeFields(t *testing.T) {
	in := &Table{
		Columns: []string{"_time", "host", "clientip", "src_ip", "trace_id"},
		Rows: []Row{
			{"_time": 1, "host": "web-01", "clientip": "10.0.0.5", "src_ip": "old", "trace_id": "abc"},
			{"_time": 2, "host": "web-02", "src_ip": "kept"},
			{"_time": 3, "host": "web-03", "clientip": nil, "src_ip": "kept too"},
		},
	}
	step := &SearchTimeFields{
		Columns: []string{"_time", "host"},
		Ops: []FieldOp{
			{Remove: "trace*"},
			{From: "client*", To: "src_*"},
			{From: "src_*", To: "*_addr"},
		},
	}
	out, err := step.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"_time", "host", "ip_addr"}; !reflect.DeepEqual(out.Columns, want) {
		t.Errorf("columns = %q, want %q", out.Columns, want)
	}
	want := []Row{
		{"_time": 1, "host": "web-01", "ip_addr": "10.0.0.5"},
		{"_time": 2, "host": "web-02", "ip_addr": "kept"},
		{"_time": 3, "host": "web-03", "ip_addr": "kept too"},
	}
	if !reflect.DeepEqual(out.Rows, want) {
		t.Errorf("rows = %v, want %v", out.Rows, want)
	}
}

func TestSearchTimeFieldsMaterializedWins(t *testing.T) {
	in := &Table{
		Columns: []string{"host", "data.host"},
		Rows:    []Row{{"host": "web-01", "data.host": "inner"}},
	}
	step := &SearchTimeFields{Columns: []string{"host"}, Ops: []FieldOp{{From: "data.*", To: "*"}}}
	out, err := step.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host"}; !reflect.DeepEqual(out.Columns, want) {
		t.Errorf("columns = %q, want %q", out.Columns, want)
	}
	if got := out.Rows[0]["host"]; got != "web-01" {
		t.Errorf("host = %v, want the query's column to win", got)
	}
}

func TestRenameWildcard(t *testing.T) {
	in := &Table{
		Columns: []string{"_time", "web-01", "web-02", "server02"},
		Rows: []Row{
			{"_time": 1, "web-01": int64(3), "web-02": int64(4), "server02": int64(9)},
		},
	}
	step := &Rename{Pairs: []spl.RenamePair{{From: "web-*", To: "server*"}, {From: "_time", To: "day"}}}
	out, err := step.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	// web-02 takes over server02, keeping web-02's place.
	if want := []string{"day", "server01", "server02"}; !reflect.DeepEqual(out.Columns, want) {
		t.Errorf("columns = %q, want %q", out.Columns, want)
	}
	if want := (Row{"day": 1, "server01": int64(3), "server02": int64(4)}); !reflect.DeepEqual(out.Rows[0], want) {
		t.Errorf("row = %v, want %v", out.Rows[0], want)
	}
}

// RunTimed tells, step by step, how long each took and how many rows
// it left; Run is the same without the telling.
func TestRunTimed(t *testing.T) {
	in := &Table{Columns: []string{"a"}, Rows: []Row{{"a": int64(1)}, {"a": int64(2)}, {"a": int64(3)}}}
	steps := []Step{&Head{N: 2}, &Rename{Pairs: []spl.RenamePair{{From: "a", To: "b"}}}}
	var names []string
	var rows []int
	out, err := RunTimed(in, steps, func(s Step, n int, d time.Duration) {
		names = append(names, s.Describe())
		rows = append(rows, n)
		if d < 0 {
			t.Errorf("negative time for %s", s.Describe())
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"head 2", "rename a AS b"}; !reflect.DeepEqual(names, want) {
		t.Errorf("steps = %q, want %q", names, want)
	}
	if want := []int{2, 2}; !reflect.DeepEqual(rows, want) {
		t.Errorf("rows = %v, want %v", rows, want)
	}
	if len(out.Rows) != 2 || out.Columns[0] != "b" {
		t.Errorf("result = %+v", out)
	}
}

func TestPivotLimit(t *testing.T) {
	long := func() *Table {
		return &Table{Columns: []string{"_time", "s", "count"}, Rows: []Row{
			{"_time": "t1", "s": "a", "count": int64(5)},
			{"_time": "t1", "s": "b", "count": int64(1)},
			{"_time": "t1", "s": "c", "count": int64(2)},
			{"_time": "t2", "s": "a", "count": int64(1)},
			{"_time": "t2", "s": "c", "count": int64(4)},
			{"_time": "t2", "s": "d", "count": int64(1)},
		}}
	}
	cases := []struct {
		pivot Pivot
		cols  []string
		rows  []Row
	}{
		// Totals: a 6, c 6, b 1, d 1. Ties go by name.
		{Pivot{Limit: 1, UseOther: true, OtherStr: "OTHER"},
			[]string{"_time", "a", "OTHER"},
			[]Row{{"_time": "t1", "a": int64(5), "OTHER": int64(3)}, {"_time": "t2", "a": int64(1), "OTHER": int64(5)}}},
		{Pivot{Limit: 2, UseOther: false},
			[]string{"_time", "a", "c"},
			[]Row{{"_time": "t1", "a": int64(5), "c": int64(2)}, {"_time": "t2", "a": int64(1), "c": int64(4)}}},
		{Pivot{Limit: 2, Bottom: true, UseOther: true, OtherStr: "rest"},
			[]string{"_time", "b", "d", "rest"},
			[]Row{{"_time": "t1", "b": int64(1), "d": int64(0), "rest": int64(7)}, {"_time": "t2", "b": int64(0), "d": int64(1), "rest": int64(5)}}},
		// Within the limit nothing changes, and no OTHER appears.
		{Pivot{Limit: 4, UseOther: true, OtherStr: "OTHER"},
			[]string{"_time", "a", "b", "c", "d"}, nil},
		{Pivot{Limit: 0, UseOther: true, OtherStr: "OTHER"},
			[]string{"_time", "a", "b", "c", "d"}, nil},
	}
	for i, c := range cases {
		p := c.pivot
		p.RowField, p.SeriesField, p.Values = "_time", "s", []string{"count"}
		p.Zero = p.Values // a timechart's count reads 0 in an empty bucket
		out, err := p.Apply(long())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out.Columns, c.cols) {
			t.Errorf("case %d: columns = %q, want %q", i, out.Columns, c.cols)
		}
		if c.rows != nil && !reflect.DeepEqual(out.Rows, c.rows) {
			t.Errorf("case %d: rows = %v, want %v", i, out.Rows, c.rows)
		}
	}
}

func TestPivotOtherIsNotARealSeries(t *testing.T) {
	in := &Table{Columns: []string{"_time", "s", "count"}, Rows: []Row{
		{"_time": "t1", "s": "x", "count": int64(1)},
		{"_time": "t1", "s": "OTHER", "count": int64(9)},
	}}
	p := &Pivot{RowField: "_time", SeriesField: "s", Values: []string{"count"}, Limit: 1, UseOther: true, OtherStr: "OTHER"}
	out, err := p.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	// The kept series named OTHER and the folded rest share a column, as in
	// Splunk; the kept one is not counted twice.
	if got := out.Rows[0]["OTHER"]; got != int64(10) {
		t.Errorf("OTHER = %v, want 10", got)
	}
}

func TestFillNull(t *testing.T) {
	in := func() *Table {
		return &Table{
			Columns: []string{"host", "a", "b", "mv"},
			Rows: []Row{
				{"host": "web-01", "a": int64(3), "b": nil, "mv": []any{"x"}},
				{"host": "web-02", "mv": []any{}},
			},
		}
	}
	out, err := (&FillNull{Value: "0"}).Apply(in())
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{
		{"host": "web-01", "a": int64(3), "b": int64(0), "mv": []any{"x"}},
		{"host": "web-02", "a": int64(0), "b": int64(0), "mv": []any{int64(0)}},
	}
	if !reflect.DeepEqual(out.Rows, want) {
		t.Errorf("every column: rows = %v, want %v", out.Rows, want)
	}

	// Listed fields only; one that does not exist is created.
	out, err = (&FillNull{Value: "n/a", Fields: []string{"b", "c"}}).Apply(in())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host", "a", "b", "mv", "c"}; !reflect.DeepEqual(out.Columns, want) {
		t.Errorf("columns = %q, want %q", out.Columns, want)
	}
	want = []Row{
		{"host": "web-01", "a": int64(3), "b": "n/a", "c": "n/a", "mv": []any{"x"}},
		{"host": "web-02", "b": "n/a", "c": "n/a", "mv": []any{}},
	}
	if !reflect.DeepEqual(out.Rows, want) {
		t.Errorf("listed: rows = %v, want %v", out.Rows, want)
	}
	if v := fillValue("2.5"); v != 2.5 {
		t.Errorf("fillValue(2.5) = %#v", v)
	}
	if v := fillValue("1e3"); v != "1e3" {
		t.Errorf("fillValue(1e3) = %#v, want a string", v)
	}
}

func TestPivotChart(t *testing.T) {
	in := &Table{Rows: []Row{
		{"host": "web-01", "status": "200", "count": int64(5)},
		{"host": "web-01", "status": "404", "count": int64(2)},
		{"host": "web-02", "status": "200", "count": int64(4)},
		{"host": "web-02", "status": "500", "count": int64(1)},
	}}
	p := &Pivot{RowField: "host", SeriesField: "status", Values: []string{"count"}, Limit: 2, UseOther: true, OtherStr: "OTHER"}
	out, err := p.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host", "200", "404", "OTHER"}; !reflect.DeepEqual(out.Columns, want) {
		t.Errorf("columns = %q, want %q", out.Columns, want)
	}
	want := []Row{
		{"host": "web-01", "200": int64(5), "404": int64(2), "OTHER": nil},
		{"host": "web-02", "200": int64(4), "404": nil, "OTHER": int64(1)},
	}
	if !reflect.DeepEqual(out.Rows, want) {
		t.Errorf("rows = %v, want %v", out.Rows, want)
	}
	if got := p.Describe(); got != `pivot host by status: count; top 2 series by sum of count, the rest as "OTHER"; empty cells null` {
		t.Errorf("describe = %s", got)
	}
}

func TestSpath(t *testing.T) {
	raw := `{"a": {"b": "x", "n": 1.50}, "list": [1, "two", {"k": true}], "objs": [{"k": 1}, {"k": 2}, {"j": 3}], "nul": null}`
	in := func() *Table {
		return &Table{Columns: []string{"_raw"}, Rows: []Row{{"_raw": raw}, {"_raw": "not json"}, {"_raw": nil}}}
	}
	out, err := (&Spath{Input: "_raw"}).Apply(in())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"_raw", "a.b", "a.n", "list{}", "list{}.k", "objs{}.j", "objs{}.k"}; !reflect.DeepEqual(out.Columns, want) {
		t.Errorf("columns = %q, want %q", out.Columns, want)
	}
	want := Row{"_raw": raw, "a.b": "x", "a.n": "1.50", "list{}": []any{"1", "two"}, "list{}.k": "true", "objs{}.k": []any{"1", "2"}, "objs{}.j": "3"}
	if !reflect.DeepEqual(out.Rows[0], want) {
		t.Errorf("row = %v, want %v", out.Rows[0], want)
	}
	if len(out.Rows[1]) != 1 || len(out.Rows[2]) != 1 {
		t.Errorf("non-JSON rows changed: %v, %v", out.Rows[1], out.Rows[2])
	}

	cases := []struct {
		path string
		want any
	}{
		{"a.b", "x"},
		{"a", `{"b":"x","n":1.50}`},
		{"a.n", "1.50"},
		{"list", `[1,"two",{"k":true}]`},
		{"list{}", []any{"1", "two", `{"k":true}`}},
		{"objs{}.k", []any{"1", "2"}},
		{"nul", nil},
		{"missing", nil},
		{"missing{}", []any{}},
		{"objs{0}.k", "1"},
		{"objs{2}.k", nil},
		{"objs{3}.k", nil},
		{"list{1}", "two"},
		{"objs{}.k{0}", []any{}},
	}
	for _, c := range cases {
		steps, err := spl.ParseSpathPath(c.path)
		if err != nil {
			t.Fatal(err)
		}
		out, err := (&Spath{Input: "_raw", Output: "v", Path: c.path, Steps: steps}).Apply(in())
		if err != nil {
			t.Fatal(err)
		}
		if got := out.Rows[0]["v"]; !reflect.DeepEqual(got, c.want) {
			t.Errorf("path %s = %#v, want %#v", c.path, got, c.want)
		}
		// Not JSON: nothing there, which for a {} path is an empty
		// multivalue, as in SQL.
		var none any
		if strings.Contains(c.path, "{}") {
			none = []any{}
		}
		if got := out.Rows[1]["v"]; !reflect.DeepEqual(got, none) {
			t.Errorf("path %s on non-JSON = %#v, want %#v", c.path, got, none)
		}
	}
	// No input column: nothing changes.
	out, _ = (&Spath{Input: "payload", Output: "v", Path: "a", Steps: []spl.PathStep{{Key: "a"}}}).Apply(in())
	if len(out.Columns) != 1 {
		t.Errorf("missing input: columns = %q", out.Columns)
	}
}

func TestMvExpand(t *testing.T) {
	in := &Table{Columns: []string{"id", "v"}, Rows: []Row{
		{"id": 1, "v": []any{"a", "b", "c"}},
		{"id": 2, "v": []any{}},
		{"id": 3, "v": "solo"},
		{"id": 4},
	}}
	out, err := (&MvExpand{Field: "v", Limit: 2}).Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{
		{"id": 1, "v": "a"},
		{"id": 1, "v": "b"},
		{"id": 2, "v": nil},
		{"id": 3, "v": "solo"},
		{"id": 4},
	}
	if !reflect.DeepEqual(out.Rows, want) {
		t.Errorf("rows = %v, want %v", out.Rows, want)
	}
}
