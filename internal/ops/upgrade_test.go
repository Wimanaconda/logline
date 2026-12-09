// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"strings"
	"testing"
)

// TestUpgradeSteps: the upgrade's steps become the CLI's arguments; a
// version, an upload's id and the typed confirm are checked; the upgrade
// and the rollback follow a check of the same version (and force) that
// passed.
func TestUpgradeSteps(t *testing.T) {
	for _, c := range []struct {
		op     string
		params Params
		want   string
	}{
		{"upgrade-fetch", Params{}, "logline upgrade fetch"},
		{"upgrade-fetch", Params{"version": "latest"}, "logline upgrade fetch"},
		{"upgrade-fetch", Params{"version": "1.4.1"}, "logline upgrade fetch --version=1.4.1"},
		{"upgrade-stage", Params{"upload": "20261120T120000Z-a1b2c3", "version": "1.4.1"}, "logline upgrade stage --upload=20261120T120000Z-a1b2c3 --version=1.4.1"},
		{"upgrade-staged-check", Params{"version": "1.4.1"}, "logline upgrade --staged=1.4.1 --check --json"},
		{"upgrade-staged-check", Params{"version": "1.4.1", "force": "true"}, "logline upgrade --staged=1.4.1 --check --json --force"},
		{"upgrade", Params{"version": "1.4.1", "confirm": "1.4.1"}, "logline upgrade --staged=1.4.1 --yes"},
		{"upgrade", Params{"version": "1.4.1", "confirm": "1.4.1", "accept_license": "true", "force": "true"}, "logline upgrade --staged=1.4.1 --yes --accept-license --force"},
		{"upgrade-rollback-check", Params{"version": "1.4.0"}, "logline upgrade --rollback --check --json --expect=1.4.0"},
		{"upgrade-rollback-check", Params{}, "logline upgrade --rollback --check --json"},
		{"upgrade-rollback", Params{"version": "1.4.0", "confirm": "1.4.0"}, "logline upgrade --rollback --yes --expect=1.4.0"},
	} {
		op, ok := Lookup(c.op)
		if !ok {
			t.Fatalf("no step %s", c.op)
		}
		got, err := op.Command(c.params)
		if err != nil || got != c.want {
			t.Errorf("%s %v:\n got %q %v\nwant %q", c.op, c.params, got, err, c.want)
		}
	}
	for _, c := range []struct {
		op     string
		params Params
		says   string
	}{
		{"upgrade-fetch", Params{"version": "--root=/tmp"}, "not a release version"},
		{"upgrade-stage", Params{"upload": "../../etc/shadow"}, "not an upload's id"},
		{"upgrade-stage", Params{"upload": "20261120T120000Z-a1b2c3", "version": "1.4"}, "not a release version"},
		{"upgrade-staged-check", Params{"version": ""}, "not a release version"},
		{"upgrade", Params{"version": "1.4.1", "confirm": "1.4.0"}, "type the version, 1.4.1"},
		{"upgrade", Params{"version": "1.4.1"}, "type the version"},
		{"upgrade-rollback", Params{"version": "1.4.0", "confirm": "yes"}, "type the version, 1.4.0"},
		{"upgrade-rollback", Params{"confirm": ""}, "not a release version"},
	} {
		op, _ := Lookup(c.op)
		if err := op.Check(c.params); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s %v: %v, want %q", c.op, c.params, err, c.says)
		}
	}

	r, wg := fakeHost(t)
	up := Params{"version": "1.4.1", "confirm": "1.4.1"}
	if _, err := r.Start(Request{Op: "upgrade", Actor: "alice", Params: up}); err == nil || !strings.Contains(err.Error(), "check it first") {
		t.Fatalf("an upgrade without its check: %v", err)
	}
	j, err := r.Start(Request{Op: "upgrade-staged-check", Actor: "alice", Params: Params{"version": "1.4.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitJob(t, r, j.ID); got.State != "done" || got.Stdout == "" {
		t.Fatalf("check: %+v", got)
	}
	if _, err := r.Start(Request{Op: "upgrade", Actor: "alice", Params: Params{"version": "1.4.2", "confirm": "1.4.2"}}); err == nil {
		t.Error("1.4.2's upgrade went on 1.4.1's check")
	}
	if _, err := r.Start(Request{Op: "upgrade", Actor: "alice", Params: Params{"version": "1.4.1", "confirm": "1.4.1", "force": "true"}}); err == nil || !strings.Contains(err.Error(), "with force") {
		t.Errorf("a forced upgrade went on a check without force: %v", err)
	}
	j, err = r.Start(Request{Op: "upgrade", Actor: "alice", Params: up})
	if err != nil {
		t.Fatalf("the upgrade after its check: %v", err)
	}
	if got := waitJob(t, r, j.ID); got.Command != "logline upgrade --staged=1.4.1 --yes" || got.Params["confirm"] != "" {
		t.Errorf("upgrade job: %+v", got)
	}
	wg.Wait()

	if _, err := r.Start(Request{Op: "upgrade-rollback", Actor: "alice", Params: Params{"version": "1.4.0", "confirm": "1.4.0"}}); err == nil || !strings.Contains(err.Error(), "check it first") {
		t.Fatalf("a rollback without its check: %v", err)
	}
	// A check that did not name the version does not count for one that does.
	j, _ = r.Start(Request{Op: "upgrade-rollback-check", Actor: "alice", Params: Params{}})
	waitJob(t, r, j.ID)
	if _, err := r.Start(Request{Op: "upgrade-rollback", Actor: "alice", Params: Params{"version": "1.4.0", "confirm": "1.4.0"}}); err == nil {
		t.Error("the rollback went on a check that did not name its version")
	}
	j, _ = r.Start(Request{Op: "upgrade-rollback-check", Actor: "alice", Params: Params{"version": "1.4.0"}})
	waitJob(t, r, j.ID)
	j, err = r.Start(Request{Op: "upgrade-rollback", Actor: "alice", Params: Params{"version": "1.4.0", "confirm": "1.4.0"}})
	if err != nil {
		t.Fatalf("the rollback after its check: %v", err)
	}
	waitJob(t, r, j.ID)
	wg.Wait()
}
