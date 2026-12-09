// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package detections

import (
	"errors"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sigma"
	"github.com/Wimanaconda/logline/internal/state"
)

const failedSSH = `title: Failed SSH password
id: 7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e03
name: failed_ssh_login
logsource: {product: linux, service: sshd}
detection:
  selection: {action: failure}
  condition: selection
level: low
`

const sshGuessing = `title: SSH password guessing from one address
id: 7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e04
correlation:
  type: event_count
  rules: failed_ssh_login
  group-by: src
  timespan: 30m
  condition: {gte: 5}
level: high
tags: [attack.t1110]
`

func openStores(t *testing.T) (*Store, *saved.Store) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sv, err := saved.OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	return Open(st, sv), sv
}

func TestCorrelationRule(t *testing.T) {
	s, sv := openStores(t)
	// The correlation first: it finds the rule it names however the
	// file orders them.
	res, err := s.Import([]Rule{{YAML: sshGuessing}, {YAML: failedSSH}}, "ann", "")
	if err != nil || len(res) != 2 || res[0].Action != "created" || res[1].Action != "created" {
		t.Fatalf("import: %v %+v", err, res)
	}
	c, err := s.Get(res[0].ID)
	if err != nil || c.Correlation == nil || c.Correlation.Seconds != 1800 || len(c.Logsource.Product) != 0 {
		t.Fatalf("stored: %v %+v", err, c)
	}
	base, _ := s.Get(res[1].ID)
	if base.Name != "failed_ssh_login" || !c.Names(base) {
		t.Fatalf("the correlation does not name %+v", base)
	}
	// Every 15 minutes it reads its 30-minute window before them, and
	// it is held and grouped in the inbox per its own group.
	e := c.Effective()
	if e.Earliest != "-46m@m" || e.Latest != "-1m@m" || strings.Join(e.ThrottleFields, ",") != "src" || strings.Join(e.InboxGroupBy, ",") != "src" {
		t.Errorf("effective: %+v", e)
	}
	on := true
	if _, err := s.Update(c.ID, Change{Enabled: &on}, "bob"); err != nil {
		t.Fatal(err)
	}
	got, err := sv.Get(SearchID(c.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got.Query, `index=* sourcetype="linux_secure" app="sshd" action="failure" | sort 0 _time | streamstats time_window=1800s count AS event_count by src | addinfo | where _time>=info_max_time-900 AND event_count>=5`) {
		t.Errorf("query: %s", got.Query)
	}
	if got.Correlation == nil || got.Correlation.Events != `index=* sourcetype="linux_secure" app="sshd" action="failure"` || got.Correlation.Metric != "event_count" ||
		strings.Join(got.Correlation.GroupBy, ",") != "src" || got.Correlation.Timespan != "30m" {
		t.Errorf("correlation: %+v", got.Correlation)
	}
	if got.Alert.Inbox == nil || strings.Join(got.Alert.Inbox.GroupBy, ",") != "src" || strings.Join(got.Alert.ThrottleFields, ",") != "src" || got.Earliest != "-46m@m" {
		t.Errorf("alert: %+v %+v", got.Alert, got.Alert.Inbox)
	}
	// The rule it names is on or off on its own; a change to it reaches
	// the correlation's search.
	idx := "os"
	if _, err := s.Update(base.ID, Change{Settings: &Settings{Index: idx}}, "bob"); err != nil {
		t.Fatal(err)
	}
	if got, _ = sv.Get(SearchID(c.ID)); !strings.HasPrefix(got.Query, "index=os ") || !strings.HasPrefix(got.Correlation.Events, "index=os ") {
		t.Errorf("after the named rule's change: %s", got.Query)
	}
	// A change that leaves the correlation unable to run is refused
	// while it is on, and so is deleting the rule it names.
	other := strings.Replace(failedSSH, "name: failed_ssh_login", "name: renamed", 1)
	_, err = s.Update(base.ID, Change{YAML: &other}, "bob")
	var ve *ValidationError
	if !errors.As(err, &ve) || !strings.Contains(err.Error(), "SSH password guessing from one address") {
		t.Errorf("rename: %v", err)
	}
	if err := s.Delete(base.ID); !errors.As(err, &ve) {
		t.Errorf("delete: %v", err)
	}
	// Off, the correlation lets the rule go, and then says why it cannot
	// run.
	off := false
	if _, err := s.Update(c.ID, Change{Enabled: &off}, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(base.ID); err != nil {
		t.Fatal(err)
	}
	all, _ := s.List()
	c, _ = s.Get(c.ID)
	if r := Convert(c, mustTable(t, s), all); len(r.Problems) != 1 || !strings.Contains(r.Problems[0], `no imported rule has the name or id "failed_ssh_login"`) {
		t.Errorf("problems: %v", r.Problems)
	}
	if _, err := s.Update(c.ID, Change{Enabled: &on}, "bob"); err == nil {
		t.Error("a correlation without its rule was turned on")
	}
	// Importing the rule again brings the correlation back in step.
	if _, err := s.Import([]Rule{{YAML: failedSSH}}, "ann", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(c.ID, Change{Enabled: &on}, "bob"); err != nil {
		t.Errorf("after the rule came back: %v", err)
	}
}

func TestCorrelationImportReplacesNamedRule(t *testing.T) {
	s, _ := openStores(t)
	res, err := s.Import([]Rule{{YAML: failedSSH}, {YAML: sshGuessing}}, "ann", "")
	if err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := s.Update(res[1].ID, Change{Enabled: &on}, "bob"); err != nil {
		t.Fatal(err)
	}
	// A new text of the named rule that no longer converts turns the
	// correlation off, and the import says so.
	broken := strings.Replace(failedSSH, "action: failure", "action|sounds_like: failure", 1)
	out, err := s.Import([]Rule{{YAML: broken}}, "ann", "")
	if err != nil || len(out) != 2 || out[0].Action != "replaced" || out[1].Action != "disabled" || out[1].Title != "SSH password guessing from one address" {
		t.Fatalf("import: %v %+v", err, out)
	}
	if c, _ := s.Get(res[1].ID); c.Enabled {
		t.Error("the correlation is still on")
	}
}

func mustTable(t *testing.T, s *Store) sigma.Table {
	t.Helper()
	tb, err := s.Table()
	if err != nil {
		t.Fatal(err)
	}
	return tb
}
