// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
)

// TestPlanTune: the dry run of a tune compares what the host runs with
// what the tune would write: nothing changes on the same RAM and
// profile, another profile moves the limits, and an override in
// engine.local.env stays; the nightly count changes the unit and
// install.json, and the engine reads it back from the unit.
func TestPlanTune(t *testing.T) {
	root := t.TempDir()
	out := io.MultiWriter(&bytes.Buffer{}, testWriter{t})
	inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, Out: out, Profile: "small"}, "0.1.0")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := inst.Paths()
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanTune(p, st.Profile.RAM, st.Profile.CPUs, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Changed != 0 || plan.Profile != "small" || !plan.Forced {
		var b bytes.Buffer
		plan.Print(&b)
		t.Fatalf("same host, same profile:\n%s", b.String())
	}
	if err := WriteLimitOverrides(p, map[string]string{"LOGLINE_SEARCH_PER_USER": "9"}); err != nil {
		t.Fatal(err)
	}
	plan, err = PlanTune(p, st.Profile.RAM, st.Profile.CPUs, "medium")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]TuneChange{}
	for _, c := range plan.Changes {
		byName[c.Name] = c
	}
	if c := byName["LOGLINE_SEARCH_CONCURRENCY"]; c.Now != "3" || c.Next != "8" || !c.Changed {
		t.Errorf("concurrency: %+v", c)
	}
	if c := byName["LOGLINE_SEARCH_PER_USER"]; c.Next != "9" {
		t.Errorf("the override: %+v", c)
	}
	if c := byName["profile"]; c.Now != "small" || c.Next != "medium" {
		t.Errorf("profile: %+v", c)
	}
	if len(plan.Overrides) != 1 || plan.Overrides[0] != "LOGLINE_SEARCH_PER_USER" {
		t.Errorf("overrides: %v", plan.Overrides)
	}
	var b bytes.Buffer
	plan.Print(&b)
	if !strings.Contains(b.String(), "* Searches at once on the host") || !strings.Contains(b.String(), "values change (marked *)") {
		t.Errorf("printed:\n%s", b.String())
	}

	// The nightly count.
	if got := UnitBackupKeep(p); got != DefaultBackupKeep {
		t.Fatalf("the unit keeps %d", got)
	}
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	if err := SetBackupKeep(context.Background(), p, sys, 14); err != nil {
		t.Fatal(err)
	}
	if UnitBackupKeep(p) != 14 || InstalledBackupKeep(p) != 14 {
		t.Errorf("after keep 14: unit %d, install.json %d", UnitBackupKeep(p), InstalledBackupKeep(p))
	}
	var after State
	if err := readJSON(p.State(), &after); err != nil || after.CHPassword != st.CHPassword || after.Profile.Name != st.Profile.Name {
		t.Errorf("install.json lost something: %v", err)
	}
	for _, bad := range []int{0, -1, MaxBackupKeep + 1} {
		if err := SetBackupKeep(context.Background(), p, sys, bad); err == nil {
			t.Errorf("keep %d accepted", bad)
		}
	}
}

// TestUpgradeOrder: the witness, the data nodes a replica of every shard
// at a time with the leader last, the ingest nodes; a node on the newest
// version is done.
func TestUpgradeOrder(t *testing.T) {
	m := cluster.Membership{Nodes: []cluster.Node{
		{Name: "a", Roles: cluster.FullNode, Shard: 1},
		{Name: "b", Roles: cluster.FullNode, Shard: 1},
		{Name: "c", Roles: cluster.FullNode, Shard: 2},
		{Name: "d", Roles: cluster.FullNode, Shard: 2},
		{Name: "w", Roles: []cluster.Role{cluster.RoleWitness}},
		{Name: "i", Roles: []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}},
	}}
	now := time.Now()
	vs := map[string]cluster.NodeVersions{
		"a": {Engine: "1.3.0", Seen: now}, "b": {Engine: "1.2.0", Seen: now}, "c": {Engine: "1.2.0", Seen: now},
		"d": {Engine: "1.2.0", Seen: now}, "w": {Engine: "1.3.0", Seen: now},
	}
	order := UpgradeOrder(m, "a", vs)
	var names []string
	for _, s := range order {
		names = append(names, s.Node)
	}
	if got := strings.Join(names, " "); got != "w c b d a i" {
		t.Fatalf("order %s, want w c b d a i", got)
	}
	if !order[0].Done || order[1].Done || !order[4].Done || !order[4].Leader || order[5].Done || order[5].Role != "ingest" || order[2].Shard != 1 {
		t.Errorf("%+v", order)
	}
}
