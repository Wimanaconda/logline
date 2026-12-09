// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestRestoreAgentGroups: the agents' groups are exported one file each
// with their place in the order and without the agents or the keys, and
// a restore puts a deleted group back where it was and a changed one
// back as it was.
func TestRestoreAgentGroups(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	reg := deploy.New(st)
	for _, g := range []deploy.Group{
		{Name: "all", Inputs: []agent.Input{{ID: "syslog", Type: agent.InputFile, Paths: []string{"/var/log/syslog"}}}},
		{Name: "web", Match: deploy.Match{Names: []string{"web-*"}}, Settings: agent.Settings{CheckinSeconds: 30}},
		{Name: "windows", Match: deploy.Match{OS: []string{"windows"}}, Inputs: []agent.Input{{ID: "sec", Type: agent.InputWinEventLog, Channels: []string{"Security"}}}},
	} {
		if _, err := reg.PutGroup(g, "pat"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := reg.CreateKey("fleet", nil, 0, 0, "pat"); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	web := string(tree["agent-groups/web.json"])
	if !strings.Contains(web, `"order": 2`) || !strings.Contains(web, `"checkin_s": 30`) || strings.Contains(web, "updated") {
		t.Errorf("agent-groups/web.json = %s", web)
	}
	for p := range tree {
		if strings.Contains(p, "agent-keys") || strings.HasPrefix(p, "agents") {
			t.Errorf("%s is in the history", p)
		}
	}
	if err := Scan(tree); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "agent.group.update", Target: "windows", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, err := r.Log(ctx, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	base := first[0].SHA

	// Delete the middle group and change the last, then restore the
	// deleted one alone: it comes back second, the change stays.
	if err := reg.DeleteGroup("web"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.PutGroup(deploy.Group{Name: "windows", Match: deploy.Match{OS: []string{"windows"}}, Settings: agent.Settings{CheckinSeconds: 120}}, "pat"); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "agent.group.delete", Target: "web", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, Stores{}, RestoreOptions{Ref: base, Paths: []string{"agent-groups/"}, Actor: "admin"}); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Errorf("restore without the registry: %v", err)
	}
	stores := Stores{Deploy: reg}
	res, err := r.Restore(ctx, stores, RestoreOptions{Ref: base, Paths: []string{"agent-groups/web.json"}, Actor: "admin"})
	if err != nil || !res.Applied {
		t.Fatalf("restore web: %+v %v", res, err)
	}
	groups, _ := reg.Groups()
	var names []string
	for _, g := range groups {
		names = append(names, g.Name)
	}
	if strings.Join(names, ",") != "all,web,windows" || groups[1].Settings.CheckinSeconds != 30 || groups[2].Settings.CheckinSeconds != 120 {
		t.Errorf("after restoring web: %v %+v", names, groups)
	}
	// The kind whole: the windows group as it was too.
	if _, err := r.Restore(ctx, stores, RestoreOptions{Ref: base, Paths: []string{"agent-groups/"}, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	groups, _ = reg.Groups()
	if len(groups) != 3 || groups[2].Settings.CheckinSeconds != 0 || len(groups[2].Inputs) != 1 {
		t.Errorf("after restoring the kind: %+v", groups)
	}
	// The keys were not touched.
	if keys, _ := reg.Keys(); len(keys) != 1 {
		t.Errorf("keys: %v", keys)
	}
}

func TestAgentEventsCommit(t *testing.T) {
	// Since #310 the agents' records are in the history (agents/<id>.json,
	// D310-5): an enrollment, a rename, a removal and every action are
	// commits; the keys are still not.
	for ev, want := range map[string]bool{"agent.group.update": true, "agent.group.order": true, "agents.setup": true, "agent.key.create": false, "agent.enroll": true,
		"agent.update": true, "agent.action.restart": true, "agent.config.update": true, "agent.config.rollout.done": true, "agent.filter.save": false, "agent.cert.issue": false} {
		if IsConfigEvent(ev) != want {
			t.Errorf("%s: %v", ev, !want)
		}
	}
}

// TestAgentConfigsAndRecords: the agents' configurations are exported
// with their versions and restored; each agent's record is exported
// with what operators set on it and nothing of its secret, facts or
// certificate.
func TestAgentConfigsAndRecords(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	reg := deploy.New(st)
	in := []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{"/var/log/app/*.log"}}}
	if _, _, err := reg.SaveConfig("app", "the app", in, "first", 0, "pat"); err != nil {
		t.Fatal(err)
	}
	_, key, _ := reg.CreateKey("fleet", []string{"prod"}, 0, 0, "pat")
	a, _, err := reg.Enroll(key, agent.EnrollRequest{Facts: agent.Facts{Hostname: "web-01", OS: "linux", Version: "1.3.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.StartJob(deploy.JobPin, nil, []string{a.ID}, "", deploy.JobEnv{}, "pat"); err != nil {
		t.Fatal(err)
	}
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(tree["agent-configs/app.json"])
	if !strings.Contains(cfg, `"version": 1`) || !strings.Contains(cfg, `"note": "first"`) || strings.Contains(cfg, "updated") {
		t.Errorf("agent-configs/app.json = %s", cfg)
	}
	rec := string(tree["agents/"+a.ID+".json"])
	if !strings.Contains(rec, `"pin": "1.3.0"`) || !strings.Contains(rec, `"kind": "pin"`) || strings.Contains(rec, "secret") || strings.Contains(rec, "facts") {
		t.Errorf("agents/%s.json = %s", a.ID, rec)
	}
	if err := Scan(tree); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	if err := r.CommitNow(ctx, Change{Event: "agent.config.update", Target: "app", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, _ := r.Log(ctx, 1, "")
	if _, _, err := reg.SaveConfig("app", "", append(in, agent.Input{ID: "err", Type: agent.InputFile, Paths: []string{"/e"}}), "", 1, "pat"); err != nil {
		t.Fatal(err)
	}
	if err := reg.DeleteConfig("app"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, Stores{Deploy: reg}, RestoreOptions{Ref: first[0].SHA, Paths: []string{"agent-configs/app.json"}, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	c, err := reg.Config("app")
	if err != nil || len(c.Versions) != 1 || c.Description != "the app" {
		t.Errorf("restored: %+v %v", c, err)
	}
}
