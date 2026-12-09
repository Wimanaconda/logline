// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/exec"
)

func TestToTableFlattensFields(t *testing.T) {
	res := &ch.Result{
		Columns: []string{"_time", "_raw", "fields"},
		Rows: [][]any{
			{time.Unix(0, 0), "a", map[string]any{"status": int64(200), "req": map[string]any{"path": "/x"}}},
			{time.Unix(1, 0), "b", map[string]any{"user": "alice"}},
		},
	}
	tab := ToTable(res, true)
	want := []string{"_time", "_raw", "req.path", "status", "user"}
	if len(tab.Columns) != len(want) {
		t.Fatalf("columns = %v", tab.Columns)
	}
	for i, c := range want {
		if tab.Columns[i] != c {
			t.Errorf("column %d = %q, want %q", i, tab.Columns[i], c)
		}
	}
	if tab.Rows[0]["req.path"] != "/x" || tab.Rows[1]["user"] != "alice" {
		t.Errorf("rows = %v", tab.Rows)
	}
	// A non-event result keeps the fields column as is.
	tab = ToTable(res, false)
	if len(tab.Columns) != 3 || tab.Columns[2] != "fields" {
		t.Errorf("non-event columns = %v", tab.Columns)
	}
}

func TestSummarize(t *testing.T) {
	res := &Result{
		Columns: []string{"_time", "_raw", "host", "status"},
		Rows: []exec.Row{
			{"_time": time.Now(), "_raw": "x", "host": "a", "status": int64(200)},
			{"_time": time.Now(), "_raw": "y", "host": "a", "status": int64(500)},
			{"_time": time.Now(), "_raw": "z", "host": "b"},
		},
	}
	fs := Summarize(res, 1)
	if len(fs) != 2 || fs[0].Name != "host" || fs[1].Name != "status" {
		t.Fatalf("fields = %+v", fs)
	}
	if fs[0].Count != 3 || fs[0].Total != 2 || len(fs[0].Values) != 1 || fs[0].Values[0].Value != "a" || fs[0].Values[0].Count != 2 {
		t.Errorf("host = %+v", fs[0])
	}
	if fs[1].Count != 2 || fs[1].Values[0].Value != "200" {
		t.Errorf("status = %+v", fs[1])
	}
}

// TestSummarizeMultivalue: the field list counts each value of a field
// with several (a JSON array, a multivalue column), an event once per
// value, and lists the keys of objects inside an array as name{}.key.
func TestSummarizeMultivalue(t *testing.T) {
	res := &ch.Result{
		Columns: []string{"_time", "_raw", "fields", "seg"},
		Rows: [][]any{
			{time.Unix(0, 0), "a", map[string]any{
				"tags":  []any{"a", "b", "a"},
				"items": []any{map[string]any{"id": int64(1), "kind": "x", "where": map[string]any{"zone": "z1"}}, map[string]any{"id": int64(2), "ports": []any{int64(80), int64(443)}}},
				"event": map[string]any{"tag": []any{"a", "c"}},
				"grid":  []any{[]any{"p", "q"}, []any{"r"}},
				"empty": []any{},
			}, []any{"x"}},
			{time.Unix(1, 0), "b", map[string]any{"tags": "a", "items": []any{map[string]any{"id": int64(1)}}}, []any{"x", "y"}},
		},
	}
	tab := ToTable(res, true)
	fs := Summarize(&Result{Columns: tab.Columns, Rows: tab.Rows}, 10)
	got := map[string]FieldSummary{}
	for _, f := range fs {
		got[f.Name] = f
	}
	values := func(name string) map[string]int {
		out := map[string]int{}
		for _, v := range got[name].Values {
			out[v.Value] = v.Count
		}
		return out
	}
	check := func(name string, count int, want map[string]int) {
		t.Helper()
		f, ok := got[name]
		if !ok {
			t.Errorf("%s is not listed; fields = %+v", name, fs)
			return
		}
		if f.Count != count || f.Total != len(want) {
			t.Errorf("%s: count %d distinct %d, want %d and %d", name, f.Count, f.Total, count, len(want))
		}
		v := values(name)
		for k, n := range want {
			if v[k] != n {
				t.Errorf("%s: value %q counted %d, want %d (values %v)", name, k, v[k], n, v)
			}
		}
	}
	check("tags", 2, map[string]int{"a": 2, "b": 1})
	check("event.tag", 1, map[string]int{"a": 1, "c": 1})
	check("items{}.id", 2, map[string]int{"1": 2, "2": 1})
	check("items{}.kind", 1, map[string]int{"x": 1})
	check("items{}.where.zone", 1, map[string]int{"z1": 1})
	check("items{}.ports", 1, map[string]int{"80": 1, "443": 1})
	check("grid{}", 1, map[string]int{"p": 1, "q": 1, "r": 1})
	check("seg", 2, map[string]int{"x": 2, "y": 1})
	for _, name := range []string{"items", "grid", "empty"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s is listed: %+v", name, got[name])
		}
	}
}

// TestQuerySettingsOnShards: a search on a cluster of shards carries the
// two settings that make every shard's replica choice follow one rule;
// a one-host search carries the caller's settings alone.
func TestQuerySettingsOnShards(t *testing.T) {
	if got := querySettings(Options{Settings: map[string]string{"use_skip_indexes": "0"}}); len(got) != 1 || got["use_skip_indexes"] != "0" {
		t.Errorf("one host: %v", got)
	}
	got := querySettings(Options{Cluster: "logline", Settings: map[string]string{"use_skip_indexes": "0"}})
	if len(got) != 3 || got["use_skip_indexes"] != "0" || got["prefer_localhost_replica"] != "0" || got["max_replica_delay_for_distributed_queries"] != "30" {
		t.Errorf("shards: %v", got)
	}
	if got := querySettings(Options{Cluster: "logline"}); len(got) != 2 {
		t.Errorf("shards, no caller settings: %v", got)
	}
}
