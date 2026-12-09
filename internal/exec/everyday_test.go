// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// step parses one command and turns it into its in-process step.
func step(t *testing.T, cmd string, env *Env) Step {
	t.Helper()
	p, err := spl.Parse("search * | " + cmd)
	if err != nil {
		t.Fatalf("parse %q: %v", cmd, err)
	}
	s, err := FromCommand(p.Commands[1], env)
	if err != nil {
		t.Fatalf("step %q: %v", cmd, err)
	}
	return s
}

func apply(t *testing.T, s Step, in *Table) *Table {
	t.Helper()
	out, err := s.Apply(in)
	if err != nil {
		t.Fatalf("%s: %v", s.Describe(), err)
	}
	return out
}

func numbers() *Table {
	return &Table{Columns: []string{"k", "v"}, Rows: []Row{
		{"k": "a", "v": float64(1)}, {"k": "a", "v": "x"}, {"k": "b", "v": float64(4)},
		{"k": "b", "v": nil}, {"k": "a", "v": "10"},
	}}
}

func TestTailReverse(t *testing.T) {
	env := &Env{}
	if got := rows(apply(t, step(t, "tail 2", env), numbers()), "k", "v"); got != "a/10 b/" {
		t.Errorf("tail 2: %s", got)
	}
	if got := rows(apply(t, step(t, "tail 9", env), numbers()), "v"); got != "10  4 x 1" {
		t.Errorf("tail 9: %q", got)
	}
	if got := rows(apply(t, step(t, "reverse", env), numbers()), "k"); got != "a b b a a" {
		t.Errorf("reverse: %s", got)
	}
}

// delta and accum count the rows where the field is a number only.
func TestDeltaAccum(t *testing.T) {
	env := &Env{}
	out := apply(t, step(t, "delta v AS d", env), numbers())
	if got := rows(out, "d"); got != " "+" 3  6" {
		t.Errorf("delta: %q", got)
	}
	out = apply(t, step(t, "delta v p=2", env), numbers())
	if got := rows(out, "delta(v)"); got != "    9" {
		t.Errorf("delta p=2: %q", got)
	}
	out = apply(t, step(t, "accum v AS total", env), numbers())
	if got := rows(out, "total"); got != "1  5  15" {
		t.Errorf("accum AS: %q", got)
	}
	out = apply(t, step(t, "accum v", env), numbers())
	if got := rows(out, "v"); got != "1 x 5  15" {
		t.Errorf("accum: %q", got)
	}
}

func TestMakemv(t *testing.T) {
	in := func() *Table {
		return &Table{Columns: []string{"s"}, Rows: []Row{{"s": "a,b,,c"}, {"s": nil}, {"s": []any{"x", "y"}}}}
	}
	out := apply(t, step(t, `makemv delim="," s`, &Env{}), in())
	if got := rows(out, "s"); got != "a\nb\nc  x\ny" {
		t.Errorf("delim: %q", got)
	}
	out = apply(t, step(t, `makemv delim="," allowempty=t s`, &Env{}), in())
	if n := len(out.Rows[0]["s"].([]any)); n != 4 {
		t.Errorf("allowempty kept %d values", n)
	}
	out = apply(t, step(t, `makemv tokenizer="([a-c])," s`, &Env{}), in())
	if got := Format(out.Rows[0]["s"]); got != "a\nb" {
		t.Errorf("tokenizer: %q", got)
	}
}

func TestAddtotals(t *testing.T) {
	in := func() *Table {
		return &Table{Columns: []string{"host", "GET", "POST", "_time"}, Rows: []Row{
			{"host": "a", "GET": int64(3), "POST": float64(1), "_time": time.Unix(100, 0)},
			{"host": "b", "GET": "2", "POST": "n/a", "_time": time.Unix(200, 0)},
		}}
	}
	out := apply(t, step(t, "addtotals", &Env{}), in())
	if got := rows(out, "host", "Total"); got != "a/4 b/2" {
		t.Errorf("row: %s", got)
	}
	out = apply(t, step(t, "addtotals row=f col=t labelfield=host label=all GET", &Env{}), in())
	if got := rows(out, "host", "GET", "POST"); got != "a/3/1 b/2/n/a all/5/" {
		t.Errorf("col: %s", got)
	}
	out = apply(t, step(t, "addcoltotals labelfield=what", &Env{}), in())
	if got := rows(out, "what", "GET", "POST"); got != "/3/1 /2/n/a Total/5/1" {
		t.Errorf("addcoltotals: %s", got)
	}
	if out.Columns[len(out.Columns)-1] != "what" {
		t.Errorf("label field not added: %v", out.Columns)
	}
}

func TestDedupOptions(t *testing.T) {
	in := func() *Table {
		return &Table{Columns: []string{"k", "n"}, Rows: []Row{
			{"k": "a", "n": 1}, {"k": "a", "n": 2}, {"n": 3}, {"k": "b", "n": 4}, {"k": "a", "n": 5}, {"k": "a", "n": 6},
		}}
	}
	for _, c := range []struct{ cmd, want string }{
		{"dedup k", "1 4"},
		{"dedup k keepempty=t", "1 3 4"},
		{"dedup k consecutive=t", "1 4 5"},
		{"dedup 2 k consecutive=t", "1 2 4 5 6"},
		{"dedup k keepevents=t", "1/a 2/ 3/ 4/b 5/ 6/"},
	} {
		cols := []string{"n"}
		if strings.Contains(c.cmd, "keepevents") {
			cols = []string{"n", "k"}
		}
		if got := rows(apply(t, step(t, c.cmd, &Env{}), in()), cols...); got != c.want {
			t.Errorf("%s: %s, want %s", c.cmd, got, c.want)
		}
	}
}

func TestStreamstatsAllnum(t *testing.T) {
	out := apply(t, step(t, "streamstats allnum=t sum(v) AS s, count(v) AS c", &Env{}), numbers())
	if got := rows(out, "s", "c"); got != "1/1 /2 /3 /3 /4" {
		t.Errorf("allnum: %s", got)
	}
}

func TestChartBins(t *testing.T) {
	in := &Table{Columns: []string{"bytes"}, Rows: []Row{{"bytes": float64(5)}, {"bytes": "95"}, {"bytes": float64(120)}}}
	out := apply(t, step(t, "chart bins=10 count over bytes", &Env{}), in)
	if got := rows(out, "bytes", "count"); got != "0/2 100/1" {
		t.Errorf("bins=10: %s", got)
	}
	env := &Env{Earliest: time.Unix(0, 0), Latest: time.Unix(0, 0).Add(30 * 24 * time.Hour)}
	times := &Table{Columns: []string{"_time"}, Rows: []Row{{"_time": time.Unix(3600, 0).UTC()}, {"_time": time.Unix(9*86400, 0).UTC()}}}
	out = apply(t, step(t, "chart bins=5 count over _time", env), times)
	if len(out.Rows) != 2 || !out.Rows[1]["_time"].(time.Time).Equal(time.Unix(7*86400, 0)) {
		t.Errorf("bins=5 over _time: %v", out.Rows)
	}
}

func TestTimewrap(t *testing.T) {
	end := time.Date(2026, 11, 4, 0, 0, 0, 0, time.UTC)
	env := &Env{Latest: end, Now: end.Add(time.Hour)}
	in := &Table{Columns: []string{"_time", "count"}}
	for i := 0; i < 6; i++ {
		in.Rows = append(in.Rows, Row{"_time": end.Add(-time.Duration(72-12*i) * time.Hour), "count": int64(i)})
	}
	out := apply(t, step(t, "timewrap 1d", env), in)
	if got := strings.Join(out.Columns, " "); got != "_time count_2days_before count_1day_before count_latest_day" {
		t.Errorf("columns: %s", got)
	}
	if got := rows(out, "count_2days_before", "count_1day_before", "count_latest_day"); got != "0/2/4 1/3/5" {
		t.Errorf("rows: %s", got)
	}
	out = apply(t, step(t, "timewrap 1d series=exact time_format=%d", env), in)
	if got := strings.Join(out.Columns, " "); got != "_time count_01 count_02 count_03" {
		t.Errorf("exact: %s", got)
	}
	if _, err := FromCommand(&spl.TimewrapCmd{Span: "1mon"}, env); err == nil {
		t.Errorf("a month span should be refused")
	}
}

func TestExpandEval(t *testing.T) {
	in := func() *Table {
		return &Table{Columns: []string{"a_ms", "b_ms", "_c_ms", "x"}, Rows: []Row{{"a_ms": "1,500", "b_ms": "2000", "_c_ms": "1", "x": "10k"}}}
	}
	out := apply(t, step(t, "foreach *_ms [eval <<MATCHSTR>>_s = tonumber(replace(<<FIELD>>, \",\", \"\")) / 1000]", &Env{}), in())
	if got := rows(out, "a_s", "b_s"); got != "1.5/2" {
		t.Errorf("foreach: %s", got)
	}
	if hasColumn(out, "_c_s") {
		t.Errorf("a wildcard reached an internal field")
	}
	out = apply(t, step(t, "convert rmcomma(*_ms) memk(x) AS kb none(b_ms)", &Env{}), in())
	if got := rows(out, "a_ms", "b_ms", "kb"); got != "1500/2000/10" {
		t.Errorf("convert: %s", got)
	}
}
