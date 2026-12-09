// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

func TestAppendCols(t *testing.T) {
	left := func() *Table {
		return &Table{Columns: []string{"host", "n"}, Rows: []Row{{"host": "a", "n": "1"}, {"host": "b"}}}
	}
	right := &Table{Columns: []string{"n", "team"}, Rows: []Row{{"n": "9", "team": "x"}, {"n": "8", "team": "y"}, {"n": "7", "team": "z"}}}
	keep, _ := (&AppendCols{Right: right}).Apply(left())
	if got := rows(keep, "host", "n", "team"); got != "a/1/x b/8/y /7/z" {
		t.Errorf("override=false: %s", got)
	}
	over, _ := (&AppendCols{Override: true, Right: right}).Apply(left())
	if got := rows(over, "host", "n", "team"); got != "a/9/x b/8/y /7/z" {
		t.Errorf("override=true: %s", got)
	}
	if len(over.Columns) != 3 {
		t.Errorf("columns: %v", over.Columns)
	}
}

func TestAppendPipe(t *testing.T) {
	in := &Table{Columns: []string{"host", "n"}, Rows: []Row{{"host": "a", "n": "1"}, {"host": "b", "n": "2"}}}
	steps := []Step{
		&Stats{Aggs: []spl.Agg{{Func: "sum", Field: "n"}}, Env: &Env{}},
		&Eval{Assigns: []spl.Assign{{Field: "host", Expr: &spl.StrLit{Value: "all"}}}, Env: &Env{}},
	}
	out, err := (&AppendPipe{Steps: steps}).Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := rows(out, "host", "n", "sum(n)"); got != "a/1/ b/2/ all//3" {
		t.Errorf("appendpipe: %s", got)
	}
	if !Transforms([]Step{&AppendPipe{Steps: steps}}) || Transforms([]Step{&AppendPipe{Steps: steps[1:]}}) {
		t.Error("appendpipe transforms only when its steps do")
	}
}

func TestUnionByTime(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 11, 1, h, 0, 0, 0, time.UTC) }
	a := &Table{Columns: []string{"_time", "src"}, Rows: []Row{{"_time": at(5), "src": "a"}, {"_time": at(1), "src": "a"}}, Events: true}
	b := &Table{Columns: []string{"_time", "kind"}, Rows: []Row{{"_time": at(3), "kind": "b"}}, Events: true}
	out, _ := (&Union{Name: "multisearch", Datasets: []*Table{a, b}, ByTime: true}).Apply(&Table{})
	if got := rows(out, "src", "kind"); got != "a/ /b a/" {
		t.Errorf("by time: %s", got)
	}
	plain, _ := (&Union{Name: "union", Datasets: []*Table{a, b}}).Apply(&Table{})
	if got := rows(plain, "src", "kind"); got != "a/ a/ /b" {
		t.Errorf("in order: %s", got)
	}
}

func TestSelfJoin(t *testing.T) {
	in := func() *Table {
		return &Table{Columns: []string{"id", "a", "b"}, Rows: []Row{
			{"id": "1", "a": "x"},
			{"id": "2", "a": "solo"},
			{"id": "1", "b": "y"},
			{"id": "1", "a": "z", "b": "w"},
			{"a": "noid"},
		}}
	}
	for _, c := range []struct {
		step SelfJoin
		want string
	}{
		{SelfJoin{Overwrite: true, Max: 1, Fields: []string{"id"}}, "1/x/y 1/z/w"},
		{SelfJoin{Overwrite: true, Max: 0, Fields: []string{"id"}}, "1/x/y 1/z/w 1/z/w"},
		{SelfJoin{Overwrite: false, Max: 0, Fields: []string{"id"}}, "1/x/y 1/x/w 1/z/y"},
		{SelfJoin{Overwrite: true, Max: 1, KeepSingle: true, Fields: []string{"id"}}, "1/x/y 2/solo/ 1/z/w /noid/"},
	} {
		out, err := c.step.Apply(in())
		if err != nil {
			t.Fatal(err)
		}
		if got := rows(out, "id", "a", "b"); got != c.want {
			t.Errorf("%s: %s, want %s", c.step.Describe(), got, c.want)
		}
	}
}
