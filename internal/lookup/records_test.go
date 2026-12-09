// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"errors"
	"strings"
	"testing"
)

func TestParseJSON(t *testing.T) {
	tab, err := ParseJSON("Assets", []byte("\xEF\xBB\xBF"+`[{"host":"web-01","port":443,"tags":["a","b"],"up":true},{"owner":"ops","host":"db-01","port":null}]`))
	if err != nil {
		t.Fatal(err)
	}
	if tab.Name != "assets" || strings.Join(tab.Fields, ",") != "host,port,tags,up,owner" {
		t.Fatalf("fields: %v", tab.Fields)
	}
	if strings.Join(tab.Rows[0], "|") != `web-01|443|["a","b"]|true|` || strings.Join(tab.Rows[1], "|") != "db-01||||ops" {
		t.Errorf("rows: %q", tab.Rows)
	}
	back, err := ParseJSON("assets", tab.JSON())
	if err != nil || strings.Join(back.Fields, ",") != strings.Join(tab.Fields, ",") || len(back.Rows) != 2 || back.Rows[0][2] != `["a","b"]` {
		t.Errorf("round trip: %v %v", back, err)
	}
	if string((&Table{Fields: []string{"a"}}).JSON()) != "[]\n" {
		t.Error("no rows is an empty array")
	}
	for _, bad := range []string{``, `{}`, `[1]`, `[{"bad key":1}]`, `[]`, `[{"a":1}`} {
		if _, err := ParseJSON("x", []byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestCheckReplace(t *testing.T) {
	old := &Meta{Fields: []string{"net", "zone", "owner"}, Rows: 9, Definition: &Definition{Match: map[string]string{"net": MatchCIDR}}}
	c := CheckReplace(old, &Table{Fields: []string{"net", "zone", "site"}, Rows: [][]string{{"10.0.0.0/8", "lan", "x"}}})
	if !c.Exists || c.OldRows != 9 || strings.Join(c.Added, ",") != "site" || strings.Join(c.Removed, ",") != "owner" || c.Definition != "" || len(c.Preview) != 1 {
		t.Errorf("check: %+v", c)
	}
	c = CheckReplace(old, &Table{Fields: []string{"zone"}})
	if c.Definition == "" {
		t.Error("a replace without the definition's field should say so")
	}
	if c := CheckReplace(nil, &Table{Fields: []string{"a"}}); c.Exists || len(c.Added) != 1 || c.Preview == nil {
		t.Errorf("new: %+v", c)
	}
}

func TestEdit(t *testing.T) {
	tab := &Table{Name: "t", Fields: []string{"a", "b"}, Rows: [][]string{{"1", "x"}, {"2", "y"}, {"3", "z"}}}
	out, err := tab.Apply(Edit{Set: []CellEdit{{Row: 2, Field: "b", Value: "Z"}}, Delete: []int{0}, Add: []map[string]string{{"a": "4"}}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range out.Rows {
		got = append(got, strings.Join(r, ":"))
	}
	if strings.Join(got, " ") != "2:y 3:Z 4:" || tab.Rows[2][1] != "z" || len(tab.Rows) != 3 {
		t.Errorf("edit: %v; original: %v", got, tab.Rows)
	}
	for _, bad := range []Edit{{Set: []CellEdit{{Row: 3, Field: "a"}}}, {Set: []CellEdit{{Row: 0, Field: "c"}}}, {Delete: []int{-1}}, {Add: []map[string]string{{"c": "1"}}}} {
		if _, err := tab.Apply(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}

	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := st.Put(tab, "", "pat")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Edit("t", Edit{Hash: "stale", Delete: []int{0}}, "pat"); !errors.Is(err, ErrChanged) {
		t.Errorf("a stale hash: %v", err)
	}
	nm, nt, err := st.Edit("t", Edit{Hash: m.Hash, Delete: []int{0}}, "pat")
	if err != nil || nm.Rows != 2 || len(nt.Rows) != 2 || nm.Hash == m.Hash {
		t.Errorf("stored edit: %+v %v", nm, err)
	}
}
