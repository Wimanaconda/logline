// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

func newBaselineEnv(t *testing.T) *detectEnv {
	t.Helper()
	d := &detectEnv{}
	d.testEnv = newTest(t, lookupCH, func(c *Config) {
		var err error
		if d.st, err = state.OpenFiles(c.Root); err != nil {
			t.Fatal(err)
		}
		if d.saved, err = saved.OpenStore(d.st, nil); err != nil {
			t.Fatal(err)
		}
		c.Saved = d.saved
		c.Baselines = &baseline.Manager{State: d.st, DB: "logline"}
	})
	return d
}

// TestBaselinesAPI: a reader sees the alerts, templates and presets; a
// user without the alert capabilities cannot make one; the owner makes,
// changes, suppresses and removes one, previewed first; someone else's
// is not theirs to change; the saved search it runs as follows it and
// keeps its link when edited on the Saved searches page.
func TestBaselinesAPI(t *testing.T) {
	env := newBaselineEnv(t)
	viewer := env.login(t, "viewer", testPassword)
	pat := env.account(t, "pat", auth.RolePower)

	code, body := call(t, viewer, env.srv, "GET", "/api/baselines", "")
	if code != 200 || len(rulesOf(t, body, "rules")) != 0 || body["can_edit"] != false || len(body["templates"].([]any)) < 8 || len(body["presets"].([]any)) != 3 {
		t.Fatalf("empty list: %d %v", code, body)
	}
	rule := `{"rule":{"title":"Failures per user","query":"index=auth action=failure","by":["user"],"severity":"high","throttle_s":3600,"enabled":false}}`
	if code, body := call(t, viewer, env.srv, "POST", "/api/baselines", rule); code != 403 {
		t.Errorf("viewer creates: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/baselines", `{"rule":{"title":"x","query":"index=auth","by":[]}}`); code != 400 || !strings.Contains(body["error"].(string), "entity") {
		t.Errorf("no entity: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/baselines", rule)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	v := body["rule"].(map[string]any)
	id := v["id"].(string)
	if id != "failures-per-user" || v["owner"] != "admin" || v["alert_query"] != "index=auth action=failure | baseline model=failures-per-user only=true" ||
		v["resolved"].(map[string]any)["threshold"].(float64) != 3.5 || v["search"].(map[string]any)["cron"] != "5 * * * *" {
		t.Errorf("created: %v", v)
	}
	sv, err := env.saved.Get("baseline-" + id)
	if err != nil || sv.Baseline != id || sv.Schedule.Enabled || sv.Alert.Inbox == nil || strings.Join(sv.Alert.Inbox.GroupBy, ",") != "user" {
		t.Fatalf("the saved search: %+v %v", sv, err)
	}
	// Edited on the Saved searches page, the search keeps its link.
	code, body = call(t, env.admin, env.srv, "GET", "/api/saved/baseline-"+id, "")
	if code != 200 {
		t.Fatalf("get saved: %d %v", code, body)
	}
	sv.Alert.Actions = append(sv.Alert.Actions, saved.Action{Type: saved.ActionEmail, To: []string{"soc@example.com"}})
	if _, err := env.saved.Update(sv, sv.UpdatedAt); err != nil {
		t.Fatal(err)
	}

	// Someone else's is not pat's to change.
	if code, body := call(t, pat, env.srv, "PUT", "/api/baselines/"+id, `{"enabled":true}`); code != 403 {
		t.Errorf("pat changes admin's: %d %v", code, body)
	}
	// A change of shape asks for a build; the actions added stay.
	upd := `{"rule":{"title":"Failures per user","query":"index=auth action=failure","by":["user"],"weeks":6,"sensitivity":"high","severity":"critical","enabled":false}}`
	code, body = call(t, env.admin, env.srv, "PUT", "/api/baselines/"+id, upd)
	if code != 200 || body["rebuild"] != true {
		t.Fatalf("update: %d %v", code, body)
	}
	sv, _ = env.saved.Get("baseline-" + id)
	if sv.Alert.Severity != "critical" || len(sv.Alert.Actions) != 2 || !strings.Contains(sv.Description, "6 weeks") {
		t.Errorf("after the update: %+v %+v", sv, sv.Alert)
	}

	// Entities: previewed, then made.
	ents := `{"action":"suppress","entities":[{"key":"mallory"}],"note":"pen test","hours":24`
	code, body = call(t, env.admin, env.srv, "POST", "/api/baselines/"+id+"/entities", ents+`,"dry_run":true}`)
	if code != 200 || body["change"].(float64) != 1 {
		t.Errorf("suppress preview: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/baselines/"+id+"/entities", ents+`}`); code != 200 || body["changed"].(float64) != 1 {
		t.Errorf("suppress: %d %v", code, body)
	}
	r, _ := env.server.cfg.Baselines.Get(id)
	if len(r.Suppressed) != 1 || r.Suppressed[0].Until.Before(time.Now().Add(23*time.Hour)) || r.Suppressed[0].Note != "pen test" {
		t.Errorf("suppressed: %+v", r.Suppressed)
	}
	if code, body := call(t, pat, env.srv, "POST", "/api/baselines/"+id+"/entities", `{"action":"unsuppress","entities":[{"key":"mallory"}]}`); code != 403 {
		t.Errorf("pat unsuppresses: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/baselines/"+id+"/entities", `{"action":"bless","entities":[{"key":"x"}]}`); code != 400 {
		t.Errorf("an unknown action: %d %v", code, body)
	}

	// The list shows it to everyone; the reader cannot change it.
	code, body = call(t, viewer, env.srv, "GET", "/api/baselines/"+id, "")
	if code != 200 || body["rule"].(map[string]any)["can_edit"] != false {
		t.Errorf("viewer reads: %d %v", code, body)
	}

	// Removal: previewed, then made in the background.
	code, body = call(t, env.admin, env.srv, "DELETE", "/api/baselines/"+id+"?preview=1", "")
	if code != 200 || body["preview"].(map[string]any)["search"] != "baseline-"+id {
		t.Fatalf("delete preview: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/baselines/"+id, ""); code != 202 {
		t.Fatalf("delete: %d %v", code, body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if p := env.server.cfg.Baselines.Progress(id); p != nil && p.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the removal did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := env.server.cfg.Baselines.Get(id); err == nil {
		t.Error("the rule is still there")
	}
	if _, err := env.saved.Get("baseline-" + id); err == nil {
		t.Error("its saved search is still there")
	}
}

// A firing of a baseline's saved search is an inbox item of the source
// baseline, grouped by the entity.
func TestBaselineFiringSource(t *testing.T) {
	env := newBaselineEnv(t)
	in := inbox.Open(env.st)
	env.server.cfg.Inbox = in
	sv := saved.Search{ID: "baseline-x", Title: "x", Owner: "admin", Query: "index=auth | baseline model=x only=true", Baseline: "x",
		Alert: &saved.Alert{Condition: saved.CondResults, Severity: "high", Inbox: &saved.InboxOptions{GroupBy: []string{"user"}}}}
	refs := inboxSink{s: env.server}.Firing(t.Context(), sv, saved.Run{At: time.Now(), Via: "schedule", Fired: true}, saved.Result{Count: 1, Columns: []string{"user", "unusual"},
		Rows: []map[string]any{{"user": "mallory", "unusual": 1}}})
	if len(refs) != 1 || refs[0].Entity["user"] != "mallory" {
		t.Fatalf("refs: %+v", refs)
	}
	it, err := in.Item(refs[0].ID)
	if err != nil || it.Source != inbox.SourceBaseline {
		t.Errorf("item: %+v %v", it, err)
	}
}
