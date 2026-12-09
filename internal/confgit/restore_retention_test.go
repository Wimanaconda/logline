// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/retention"
)

// TestRestoreRetention: the retention policy is exported as
// retention.json, restored by path or with everything, and the result
// says the engine has a policy to apply.
func TestRestoreRetention(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	store, err := retention.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Set("web", 7); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(tree["retention.json"]); got != "{\n  \"default_days\": 0,\n  \"indexes\": {\n    \"_metrics\": 30,\n    \"web\": 7\n  }\n}\n" {
		t.Fatalf("retention.json = %q", got)
	}
	if err := r.CommitNow(ctx, Change{Event: "retention.update", Target: "web", Actor: "admin", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, err := r.Log(ctx, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	base := first[0].SHA
	if _, err := store.Set(retention.Default, 90); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "retention.update", Target: "default", Actor: "admin", Via: "session"}); err != nil {
		t.Fatal(err)
	}

	st := Stores{Retention: store}
	plan, err := r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"retention.json"}, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Path != "retention.json" || plan.Changes[0].Status != "M" || !plan.Retention || plan.ApplyNeeded {
		t.Fatalf("plan: %+v", plan)
	}
	if p, _ := store.Policy(); p.DefaultDays != 90 {
		t.Fatal("the dry run changed the policy")
	}
	res, err := r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"retention.json"}, Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Applied || !res.Retention {
		t.Fatalf("result: %+v", res)
	}
	if p, _ := store.Policy(); p.DefaultDays != 0 || p.Indexes["web"] != 7 || p.Indexes["_metrics"] != 30 {
		t.Errorf("policy after restore: %+v", p)
	}

	// A whole restore covers it too, and a store that is not open refuses.
	if _, err := store.Set(retention.Default, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, Stores{}, RestoreOptions{Ref: base, Actor: "admin"}); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("restore without the store: %v", err)
	}
	if p, _ := store.Policy(); p.DefaultDays != 30 {
		t.Error("a failed restore changed the policy")
	}
	if _, err := r.Restore(ctx, st, RestoreOptions{Ref: base, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	if p, _ := store.Policy(); p.DefaultDays != 0 {
		t.Errorf("policy after the whole restore: %+v", p)
	}
	if !IsConfigEvent("retention.update") {
		t.Error("retention.update is not a configuration event")
	}
}
