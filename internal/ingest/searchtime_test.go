// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"strings"
	"testing"
)

func TestSearchTimeValidate(t *testing.T) {
	good := &SearchTime{Extract: []string{`(?<level>\w+)`}, Aliases: map[string]string{"sev": "level"}, Calculated: map[string]string{"bad": `if(level=="ERROR", 1, 0)`}}
	if err := (&Sourcetype{Name: "app", Decoder: "none", SearchTime: good}).Validate(); err != nil {
		t.Fatalf("good: %v", err)
	}
	if got, want := strings.Join(good.Fields(), ","), "bad,level,sev"; got != want {
		t.Errorf("Fields = %s, want %s", got, want)
	}
	bad := map[string]*SearchTime{
		"no group":       {Extract: []string{`\w+`}},
		"bad regex":      {Extract: []string{`(?<x>`}},
		"bad alias name": {Aliases: map[string]string{"1x": "level"}},
		"self alias":     {Aliases: map[string]string{"level": "level"}},
		"bad calc name":  {Calculated: map[string]string{"a-b": "1"}},
		"empty calc":     {Calculated: map[string]string{"a": " "}},
		"calc pipe":      {Calculated: map[string]string{"a": "1 | stats count"}},
		"calc syntax":    {Calculated: map[string]string{"a": "if("}},
	}
	for name, st := range bad {
		if err := (&Sourcetype{Name: "app", Decoder: "none", SearchTime: st}).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var none *SearchTime
	if !none.Empty() || !(&SearchTime{}).Empty() || good.Empty() {
		t.Error("Empty")
	}
}

func TestAutoLookups(t *testing.T) {
	st := &SearchTime{Lookups: []string{"hosts host OUTPUT team AS owner, tier", "geo ip AS clientip OUTPUTNEW country"}}
	if err := st.Validate("web"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(st.Fields(), ","); got != "country,owner,tier" {
		t.Errorf("fields: %s", got)
	}
	if st.Empty() {
		t.Error("a search-time half with only lookups is empty")
	}
	for _, bad := range []string{"", "hosts host", "hosts host OUTPUT team | stats count", "hosts", "bad*name x OUTPUT y"} {
		if err := (&SearchTime{Lookups: []string{bad}}).Validate("web"); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSearchTimeExtracted(t *testing.T) {
	st := &SearchTime{Extract: []string{`(?<level>INFO|ERROR) (?<msg>.*)`, `user=(?<user>\w+)`}, Aliases: map[string]string{"sev": "level", "who": "user", "h": "host"}}
	got := st.Extracted("ERROR disk full user=pat", map[string]any{"host": "web-01"})
	want := map[string]any{"level": "ERROR", "msg": "disk full user=pat", "user": "pat", "sev": "ERROR", "who": "pat", "h": "web-01"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	// No match, no field; an alias of a missing field is missing too.
	if got := st.Extracted("nothing here", nil); len(got) != 0 {
		t.Errorf("no match: %v", got)
	}
}
