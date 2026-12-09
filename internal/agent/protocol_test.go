// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	good := Config{Inputs: []Input{
		{ID: "linux/syslog", Type: InputFile, Paths: []string{"/var/log/**/*.log"}, Exclude: []string{"*.gz"}, Multiline: `^\d`, Index: "os"},
		{ID: "journal", Type: InputJournald, Units: []string{"sshd.service", "user@1000.service"}, Priority: "warning"},
		{ID: "win", Type: InputWinEventLog, Channels: []string{"Security", "Microsoft-Windows-Sysmon/Operational"}},
	}, Settings: Settings{CheckinSeconds: 30, CPUPercent: 10, Indexes: []string{"os", "main"}, Upgrade: "auto"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Config{
		{Inputs: []Input{{ID: "Bad ID", Type: InputFile, Paths: []string{"/x"}}}},
		{Inputs: []Input{{ID: "a", Type: InputFile}}},
		{Inputs: []Input{{ID: "a", Type: InputFile, Paths: []string{"/x["}}}},
		{Inputs: []Input{{ID: "a", Type: InputFile, Paths: []string{"/x"}, Multiline: "("}}},
		{Inputs: []Input{{ID: "a", Type: InputFile, Paths: []string{"/x"}}, {ID: "a", Type: InputFile, Paths: []string{"/y"}}}},
		{Inputs: []Input{{ID: "a", Type: InputJournald, Units: []string{"bad unit"}}}},
		{Inputs: []Input{{ID: "a", Type: InputJournald, Priority: "loud"}}},
		{Inputs: []Input{{ID: "a", Type: InputWinEventLog}}},
		{Inputs: []Input{{ID: "a", Type: "syslog"}}},
		{Inputs: []Input{{ID: "a", Type: InputFile, Paths: []string{"/x"}, Index: "Bad"}}},
		{Settings: Settings{CheckinSeconds: 5}},
		{Settings: Settings{MemoryMB: 8}},
		{Settings: Settings{Upgrade: "always"}},
		{Settings: Settings{MaxLineBytes: 1 << 20}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestConfigHash(t *testing.T) {
	a := Config{Inputs: []Input{{ID: "b", Type: InputFile, Paths: []string{"/b"}}, {ID: "a", Type: InputFile, Paths: []string{"/a"}}}}
	b := Config{Inputs: []Input{a.Inputs[1], a.Inputs[0]}}
	if a.Hash() != b.Hash() || len(a.Hash()) != 64 {
		t.Error("the hash depends on the inputs' order")
	}
	b.Inputs[0].Paths = []string{"/c"}
	if a.Hash() == b.Hash() {
		t.Error("a change kept the hash")
	}
	if s := (Settings{}).WithDefaults(); s.CheckinSeconds != 60 || s.Upgrade != "manual" || s.MaxLineBytes != 64<<10 {
		t.Errorf("defaults: %+v", s)
	}
	if !strings.HasPrefix(PathPrefix, "/api/agent/") {
		t.Error(PathPrefix)
	}
}

func TestOlder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.1.0", "1.2.0", true}, {"1.2.0", "1.1.0", false}, {"1.2.0", "1.2.0", false},
		{"1.2.0-dev", "1.2.0", true}, {"1.2.0", "1.2.0-dev", false}, {"1.10.0", "1.9.0", false},
		{"1.2.0-rc.1", "1.2.0-rc.2", true}, {"1.2.0-rc.10", "1.2.0-rc.2", false}, {"1.2.0-alpha", "1.2.0-beta", true},
		{"", "1.2.0", true}, {"garbage", "1.2.0", true}, {"1.2.0", "garbage", false}, {"1.1.0-dev", "1.1.1-test", true},
	} {
		if got := Older(c.a, c.b); got != c.want {
			t.Errorf("Older(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestInputProblems(t *testing.T) {
	in := Input{ID: "Bad", Type: InputFile, Paths: []string{"/x[", "/ok/*.log"}, Exclude: []string{"["}, Multiline: "(", Encoding: "ebcdic", Index: "Bad"}
	got := map[string]int{}
	for _, p := range in.Problems() {
		got[p.Field]++
	}
	for _, f := range []string{"id", "paths", "exclude", "multiline", "encoding", "index"} {
		if got[f] == 0 {
			t.Errorf("no problem for %s: %v", f, in.Problems())
		}
	}
	ok := Input{ID: "app", Type: InputFile, Paths: []string{"/var/log/app/**/*.log"}, Encoding: EncodingUTF16LE}
	if ps := ok.Problems(); len(ps) != 0 {
		t.Errorf("a good input: %v", ps)
	}
	j := Input{ID: "j", Type: InputJournald, Encoding: EncodingLatin1}
	if ps := j.Problems(); len(ps) != 1 || ps[0].Field != "encoding" {
		t.Errorf("encoding on a journal: %v", ps)
	}
	// Validate keeps its first-problem messages.
	c := Config{Inputs: []Input{{ID: "Bad ID", Type: InputFile, Paths: []string{"/x"}}}}
	if err := c.Validate(); err == nil || !strings.HasPrefix(err.Error(), "input 1: id ") {
		t.Errorf("validate: %v", err)
	}
	if !(Facts{Capabilities: []string{CapActions}}).Has(CapActions) || (Facts{}).Has(CapActions) {
		t.Error("Has")
	}
}
