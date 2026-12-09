// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package detections

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

const rule = `title: Shadow file read
id: 11111111-2222-4333-8444-555555555555
logsource: {product: linux, service: auditd}
detection:
  sel: {type: PATH, name: /etc/shadow}
  condition: sel
level: critical
tags: [attack.credential-access, attack.t1003.008, cve.2020-1]
`

func TestEffectiveSchedules(t *testing.T) {
	for every, want := range map[int][3]string{
		0:    {"*/15 * * * *", "-16m@m", "-1m@m"},
		5:    {"*/5 * * * *", "-6m@m", "-1m@m"},
		60:   {"0 * * * *", "-61m@m", "-1m@m"},
		240:  {"0 */4 * * *", "-241m@m", "-1m@m"},
		1440: {"0 0 * * *", "-1441m@m", "-1m@m"},
	} {
		d := Detection{Level: "critical", Settings: Settings{Every: every}}
		e := d.Effective()
		if e.Cron != want[0] || e.Earliest != want[1] || e.Latest != want[2] || e.Severity != "critical" || e.ThrottleS != DefaultThrottle || strings.Join(e.ThrottleFields, ",") != "host" {
			t.Errorf("every %d: %+v", every, e)
		}
		if _, err := saved.ParseCron(e.Cron); err != nil {
			t.Errorf("every %d: %v", every, err)
		}
	}
	zero, none := 0, []string{}
	e := (&Detection{Level: "informational", Settings: Settings{ThrottleS: &zero, ThrottleFields: &none}}).Effective()
	if e.Severity != "info" || e.ThrottleS != 0 || len(e.ThrottleFields) != 0 {
		t.Errorf("explicit zero and none: %+v", e)
	}
}

func TestSettingsCheck(t *testing.T) {
	bad := []Settings{{Every: 7}, {Severity: "urgent"}, {Index: "Web Logs"}, {Fields: map[string]string{"a": "b c"}}}
	big := 31 * 24 * 3600
	bad = append(bad, Settings{ThrottleS: &big})
	six := []string{"a", "b", "c", "d", "e", "f"}
	bad = append(bad, Settings{ThrottleFields: &six})
	for _, s := range bad {
		if err := s.Check(); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	dup := []string{" host ", "host", ""}
	s := Settings{Severity: " HIGH ", ThrottleFields: &dup, Fields: map[string]string{"x": " "}}
	if err := s.Check(); err != nil || s.Severity != "high" || len(*s.ThrottleFields) != 1 || s.Fields != nil {
		t.Errorf("normalized: %v %+v", err, s)
	}
}

func TestStoreAndSavedSearch(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sv, err := saved.OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := Open(st, sv)
	res, err := s.Import([]Rule{{YAML: rule, Source: "pasted"}, {YAML: "title: x\n"}, {YAML: rule + "---\n" + rule}}, "ann", "")
	if err != nil || len(res) != 3 || res[0].Action != "created" || res[1].Action != "failed" || !strings.Contains(res[2].Error, "one rule at a time") {
		t.Fatalf("import: %v %+v", err, res)
	}
	d, err := s.Get(res[0].ID)
	if err != nil || d.ID != "shadow-file-read" || d.Enabled || strings.Join(d.Attack, ",") != "attack.credential-access,attack.t1003.008" || d.Source != "pasted" || d.CreatedBy != "ann" {
		t.Fatalf("stored: %v %+v", err, d)
	}
	on := true
	if d, err = s.Update(d.ID, Change{Enabled: &on, UpdatedAt: d.UpdatedAt}, "bob"); err != nil {
		t.Fatal(err)
	}
	got, err := sv.Get("sigma-shadow-file-read")
	if err != nil || got.Owner != "bob" || got.Query != `index=* sourcetype="auditd" type="PATH" name="/etc/shadow"` || got.Alert.Severity != "critical" {
		t.Fatalf("saved: %v %+v", err, got)
	}
	// A stale version is refused.
	if _, err := s.Update(d.ID, Change{Enabled: &on, UpdatedAt: d.UpdatedAt.Add(-1)}, "bob"); err != ErrConflict {
		t.Errorf("stale: %v", err)
	}
	// Notes too long, a text that is another document kind.
	long := strings.Repeat("x", MaxNotes+1)
	if _, err := s.Update(d.ID, Change{Notes: &long}, "bob"); err == nil {
		t.Error("long notes accepted")
	}
	corr := "title: c\ncorrelation: {type: event_count}\n"
	if _, err := s.Update(d.ID, Change{YAML: &corr}, "bob"); err == nil {
		t.Error("a correlation rule replaced the text")
	}
	// An app's copy of the rule under the same id keeps the settings.
	if err := s.InstallFromApp(d.ID, strings.Replace(rule, "/etc/shadow", "/etc/gshadow", 1), "acme", "carl"); err != nil {
		t.Fatal(err)
	}
	if got, _ = sv.Get("sigma-shadow-file-read"); !strings.Contains(got.Query, "/etc/gshadow") || !got.Schedule.Enabled || got.Owner != "bob" {
		t.Errorf("after the app's text: %+v", got)
	}
	if err := s.Delete(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := sv.Get("sigma-shadow-file-read"); err != saved.ErrNotFound {
		t.Errorf("the saved search outlived its rule: %v", err)
	}
	if all, _ := s.List(); len(all) != 0 {
		t.Errorf("list: %+v", all)
	}
}
