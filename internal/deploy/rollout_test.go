// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// clock is a registry's time, moved by the test.
type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func rolloutOf(t *testing.T, r *Registry) Rollout {
	t.Helper()
	all, err := r.Rollouts()
	if err != nil || len(all) == 0 {
		t.Fatalf("rollouts: %v %v", all, err)
	}
	return all[0]
}

func stepOf(ro Rollout, name string) RolloutAgent {
	for _, a := range ro.Agents {
		if a.Name == name {
			return a
		}
	}
	return RolloutAgent{}
}

func newRollout(t *testing.T, names []string, opt RolloutOptions) (*Registry, *clock, map[string]string) {
	t.Helper()
	r := newRegistry(t)
	c := &clock{t: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)}
	r.Now = c.now
	if _, err := r.PutGroup(Group{Name: "web"}, "t"); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	var list []RolloutAgent
	for _, n := range names {
		ids[n] = "id-" + n
		list = append(list, RolloutAgent{ID: ids[n], Name: n, From: "1.2.0"})
	}
	list = append(list, RolloutAgent{ID: "id-old", Name: "aaa-old", State: StepSkipped, Why: "silent"})
	if _, err := r.StartRollout("web", "1.3.0", list, opt, "pat"); err != nil {
		t.Fatal(err)
	}
	return r, c, ids
}

// TestRolloutOrderAndPace: agents are offered in name order, a batch at
// a time; the next batch waits for every agent of the last to pass its
// health check and for the wait; the rollout ends done.
func TestRolloutOrderAndPace(t *testing.T) {
	r, c, ids := newRollout(t, []string{"web-03", "web-01", "web-02"}, RolloutOptions{Batch: 2, WaitS: 60, HealthS: 60})
	ro := rolloutOf(t, r)
	if ro.State != RolloutRunning || stepOf(ro, "web-01").State != StepOffered || stepOf(ro, "web-02").State != StepOffered || stepOf(ro, "web-03").State != StepPending {
		t.Fatalf("first batch: %+v", ro.Agents)
	}
	if s := stepOf(ro, "aaa-old"); s.State != StepSkipped || s.Why != "silent" {
		t.Errorf("skipped: %+v", s)
	}
	old := Report{Version: "1.2.0"}
	nu := Report{Version: "1.3.0", EventsSent: 5}
	// Offered at the check-in; not to the agent of the next batch.
	if act, _ := r.RolloutCheckin(ids["web-01"], old); act.Offer != "1.3.0" {
		t.Errorf("web-01 not offered: %+v", act)
	}
	if act, _ := r.RolloutCheckin(ids["web-03"], old); act.Offer != "" {
		t.Errorf("web-03 offered early: %+v", act)
	}
	// Both upgrade; the health window runs.
	c.add(10 * time.Second)
	r.RolloutCheckin(ids["web-01"], nu)
	r.RolloutCheckin(ids["web-02"], nu)
	if s := stepOf(rolloutOf(t, r), "web-01"); s.State != StepUpgraded {
		t.Errorf("web-01 upgraded: %+v", s)
	}
	if act, _ := r.RolloutCheckin(ids["web-01"], nu); act.Offer != "" {
		t.Errorf("offered at the new version: %+v", act)
	}
	c.add(61 * time.Second)
	r.RolloutCheckin(ids["web-01"], nu)
	if s := stepOf(rolloutOf(t, r), "web-03"); s.State != StepPending {
		t.Errorf("web-03 offered before web-02 passed: %+v", s)
	}
	r.RolloutCheckin(ids["web-02"], nu)
	ro = rolloutOf(t, r)
	if stepOf(ro, "web-01").State != StepHealthy || stepOf(ro, "web-02").State != StepHealthy || stepOf(ro, "web-03").State != StepPending {
		t.Fatalf("after the health window: %+v", ro.Agents)
	}
	// The wait between batches.
	c.add(30 * time.Second)
	if act, _ := r.RolloutCheckin(ids["web-03"], old); act.Offer != "" {
		t.Errorf("offered during the wait: %+v", act)
	}
	c.add(31 * time.Second)
	if act, _ := r.RolloutCheckin(ids["web-03"], old); act.Offer != "1.3.0" {
		t.Errorf("not offered after the wait: %+v", act)
	}
	if s := stepOf(rolloutOf(t, r), "web-03"); s.Batch != 2 {
		t.Errorf("web-03's batch: %+v", s)
	}
	r.RolloutCheckin(ids["web-03"], nu)
	c.add(61 * time.Second)
	r.RolloutCheckin(ids["web-03"], nu)
	if ro := rolloutOf(t, r); ro.State != RolloutDone || ro.Ended.IsZero() {
		t.Errorf("done: %+v", ro)
	}
	// Another may start now; not two at once.
	if _, err := r.StartRollout("web", "1.3.1", []RolloutAgent{{ID: "x", Name: "x"}}, RolloutOptions{}, "pat"); err != nil {
		t.Errorf("after the first ended: %v", err)
	}
	if _, err := r.StartRollout("web", "1.3.1", []RolloutAgent{{ID: "x", Name: "x"}}, RolloutOptions{}, "pat"); !errors.Is(err, ErrRolloutRunning) {
		t.Errorf("two at once: %v", err)
	}
}

// TestRolloutRollback: an agent whose health check fails is asked to go
// back, the rollout stops, the rest are not offered the build, and the
// agent is recorded as rolled back once it reports its old version.
func TestRolloutRollback(t *testing.T) {
	r, c, ids := newRollout(t, []string{"web-01", "web-02", "web-03"}, RolloutOptions{Batch: 1, HealthS: 60, RequireEvents: true})
	quiet := Report{Version: "1.3.0", EventsSent: 0}
	r.RolloutCheckin(ids["web-01"], Report{Version: "1.2.0", Failing: []string{"web/old"}})
	c.add(5 * time.Second)
	r.RolloutCheckin(ids["web-01"], quiet)
	c.add(61 * time.Second)
	if act, _ := r.RolloutCheckin(ids["web-01"], quiet); !act.Rollback {
		t.Fatalf("no rollback asked: %+v", act)
	}
	ro := rolloutOf(t, r)
	if ro.State != RolloutFailed || !strings.Contains(ro.Why, "no events") || stepOf(ro, "web-01").State != StepRollingBack {
		t.Fatalf("failed: %+v", ro)
	}
	if act, _ := r.RolloutCheckin(ids["web-02"], Report{Version: "1.2.0"}); act.Offer != "" {
		t.Errorf("offered after the failure: %+v", act)
	}
	if s := stepOf(rolloutOf(t, r), "web-02"); s.State != StepPending {
		t.Errorf("web-02: %+v", s)
	}
	// Back on the old build: rolled back, and not asked again.
	if act, _ := r.RolloutCheckin(ids["web-01"], Report{Version: "1.2.0", UpgradeState: "upgrade to 1.3.0 was undone"}); act.Rollback {
		t.Errorf("asked again: %+v", act)
	}
	if s := stepOf(rolloutOf(t, r), "web-01"); s.State != StepRolledBack {
		t.Errorf("rolled back: %+v", s)
	}

	// A new input failing after the upgrade fails it too; one that failed
	// before does not.
	r2, c2, ids2 := newRollout(t, []string{"db-01"}, RolloutOptions{HealthS: 60})
	r2.RolloutCheckin(ids2["db-01"], Report{Version: "1.2.0", Failing: []string{"db/old"}})
	c2.add(5 * time.Second)
	r2.RolloutCheckin(ids2["db-01"], Report{Version: "1.3.0", Failing: []string{"db/old"}})
	if s := stepOf(rolloutOf(t, r2), "db-01"); s.State != StepUpgraded {
		t.Fatalf("an input failing before: %+v", s)
	}
	if act, _ := r2.RolloutCheckin(ids2["db-01"], Report{Version: "1.3.0", Failing: []string{"db/old", "db/new"}}); !act.Rollback {
		t.Errorf("a new failing input: %+v", act)
	}
	if ro := rolloutOf(t, r2); !strings.Contains(ro.Why, "db/new") {
		t.Errorf("why: %s", ro.Why)
	}

	// An agent that never takes the build fails at the timeout, with
	// nothing to roll back.
	r3, c3, ids3 := newRollout(t, []string{"app-01", "app-02"}, RolloutOptions{HealthS: 60, TimeoutS: 300})
	r3.RolloutCheckin(ids3["app-01"], Report{Version: "1.2.0"})
	c3.add(301 * time.Second)
	act, _ := r3.RolloutCheckin(ids3["app-01"], Report{Version: "1.2.0"})
	ro = rolloutOf(t, r3)
	if act.Rollback || act.Offer != "" || ro.State != RolloutFailed || stepOf(ro, "app-01").State != StepFailed {
		t.Errorf("timeout: %+v %+v", act, ro)
	}

	// The agent's state from an earlier, undone upgrade is not this one's
	// verdict; the agent saying it will not take the version is.
	r5, _, ids5 := newRollout(t, []string{"y-01"}, RolloutOptions{})
	stale := Report{Version: "1.2.0", UpgradeState: "upgrade to 1.3.0 was undone: the engine's group upgrade found this build unhealthy"}
	if act, _ := r5.RolloutCheckin(ids5["y-01"], stale); act.Offer != "1.3.0" {
		t.Errorf("a stale state failed the offer: %+v %+v", act, rolloutOf(t, r5))
	}
	r5.RolloutCheckin(ids5["y-01"], Report{Version: "1.2.0", UpgradeState: "offered 1.3.0: not taken, it failed on this host within the last day"})
	if ro := rolloutOf(t, r5); ro.State != RolloutFailed || stepOf(ro, "y-01").State != StepFailed {
		t.Errorf("not taken: %+v", ro)
	}

	// Stopped: the agent offered the build and not upgraded is not
	// offered it any more.
	r4, _, ids4 := newRollout(t, []string{"x-01", "x-02"}, RolloutOptions{})
	ro, err := r4.StopRollout(rolloutOf(t, r4).ID, "pat")
	if err != nil || ro.State != RolloutStopped || stepOf(ro, "x-01").State != StepCancelled {
		t.Fatalf("stop: %+v %v", ro, err)
	}
	if act, _ := r4.RolloutCheckin(ids4["x-01"], Report{Version: "1.2.0"}); act.Offer != "" {
		t.Errorf("offered after the stop: %+v", act)
	}
	if _, err := r4.StopRollout(ro.ID, "pat"); err == nil {
		t.Error("stopped twice")
	}
}

func TestRolloutOptions(t *testing.T) {
	o, err := RolloutOptions{}.WithDefaults()
	if err != nil || o.Batch != 1 || o.WaitS != 60 || o.HealthS != 120 || o.TimeoutS != 900 {
		t.Errorf("defaults: %+v %v", o, err)
	}
	for _, bad := range []RolloutOptions{{Batch: 101}, {WaitS: -1}, {HealthS: 10}, {HealthS: 600, TimeoutS: 610}} {
		if _, err := bad.WithDefaults(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	r := newRegistry(t)
	if _, err := r.StartRollout("nope", "1.3.0", []RolloutAgent{{ID: "a", Name: "a"}}, RolloutOptions{}, "pat"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such group: %v", err)
	}
	r.PutGroup(Group{Name: "g"}, "t")
	if _, err := r.StartRollout("g", "1.3.0", []RolloutAgent{{ID: "a", Name: "a", State: StepSkipped}}, RolloutOptions{}, "pat"); err == nil {
		t.Error("a rollout with nothing to do")
	}
}
