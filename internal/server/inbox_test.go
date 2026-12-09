// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

type inboxEnv struct {
	*detectEnv
	in *inbox.Store
}

func newInboxEnv(t *testing.T) *inboxEnv {
	t.Helper()
	e := &inboxEnv{}
	e.detectEnv = newDetectEnv(t, lookupCH, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		e.in = inbox.Open(st)
		c.Inbox = e.in
	})
	return e
}

func (e *inboxEnv) fire(t *testing.T, indexes []string, rows ...map[string]any) inbox.Recorded {
	t.Helper()
	rec, err := e.in.Record(inbox.Firing{Source: inbox.SourceAlert, Rule: "sudo-alert", RuleTitle: "Sudo", Severity: "high", Query: "index=linux app=sudo",
		Earliest: "-15m", Latest: "now", Indexes: indexes, Columns: []string{"user", "host"}, Rows: rows})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestInboxPermissions: a read-only account has no inbox; a power user
// reads and triages; settings and deletes are the admin's; the rows are
// hidden from a reader whose indexes do not cover the rule's.
func TestInboxPermissions(t *testing.T) {
	env := newInboxEnv(t)
	if _, err := env.auth.CreateUser("pat", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	pat := env.login(t, "pat", testPassword)
	viewer := env.login(t, "viewer", testPassword)
	rec := env.fire(t, []string{"*", "_*"}, map[string]any{"user": "alice", "host": "web-1"})
	id := rec.Created[0]

	if code, _ := call(t, viewer, env.srv, "GET", "/api/inbox", ""); code != 403 {
		t.Errorf("viewer reads the inbox: %d", code)
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/notifications", ""); code != 200 || body["unread"].(float64) != 0 {
		t.Errorf("viewer's bell: %d %v", code, body)
	}
	code, body := call(t, pat, env.srv, "GET", fmt.Sprintf("/api/inbox/%d", id), "")
	if code != 200 || body["rows_hidden"] != true || body["item"].(map[string]any)["rows"] != nil {
		t.Errorf("pat sees rows the rule read with every index: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", fmt.Sprintf("/api/inbox/%d", id), "")
	if code != 200 || body["rows_hidden"] == true {
		t.Errorf("admin: %d %v", code, body)
	}
	// Rows from one ordinary index are pat's to read.
	rec = env.fire(t, []string{"*", "_*"}, map[string]any{"user": "bob", "host": "db-1", "index": "linux"})
	if code, body := call(t, pat, env.srv, "GET", fmt.Sprintf("/api/inbox/%d", rec.Created[0]), ""); code != 200 || body["rows_hidden"] == true {
		t.Errorf("pat and rows from index=linux: %d %v", code, body)
	}

	if code, body := call(t, pat, env.srv, "PUT", "/api/inbox/settings", `{"retention_days":10,"case_retention_days":10,"max_open":500,"email":false}`); code != 403 {
		t.Errorf("pat changed the settings: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inbox/settings", `{"retention_days":10,"case_retention_days":10,"max_open":500,"email":false}`); code != 200 {
		t.Errorf("admin settings: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", fmt.Sprintf("/api/inbox/%d", id), ""); code != 403 {
		t.Errorf("pat deleted an item: %d", code)
	}
	// Assignees: a person who reads the inbox, or a role.
	for _, tc := range []struct {
		who  string
		code int
	}{{"pat", 200}, {"role:power", 200}, {"viewer", 400}, {"ghost", 400}, {"role:ghosts", 400}, {"", 200}} {
		if code, body := call(t, pat, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", id), fmt.Sprintf(`{"assignee":%q}`, tc.who)); code != tc.code {
			t.Errorf("assign %q: %d %v", tc.who, code, body)
		}
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", fmt.Sprintf("/api/inbox/%d", id), ""); code != 200 {
		t.Errorf("admin delete: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "GET", fmt.Sprintf("/api/inbox/%d", id), ""); code != 404 {
		t.Errorf("deleted item: %d", code)
	}
}

// TestInboxNotifiesAssignee: an item given to someone reaches their
// bell; a team assignment reaches every holder of the role but the one
// who made it; a mention reaches the one named.
func TestInboxNotifiesAssignee(t *testing.T) {
	env := newInboxEnv(t)
	for _, n := range []string{"pat", "sam"} {
		if _, err := env.auth.CreateUser(n, "", auth.RolePower, testPassword, false); err != nil {
			t.Fatal(err)
		}
	}
	pat, sam := env.login(t, "pat", testPassword), env.login(t, "sam", testPassword)
	id := env.fire(t, nil, map[string]any{"user": "alice", "host": "web-1"}).Created[0]
	if code, body := call(t, env.admin, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", id), `{"assignee":"role:power"}`); code != 200 {
		t.Fatalf("assign: %d %v", code, body)
	}
	for _, c := range []*http.Client{pat, sam} {
		if code, body := call(t, c, env.srv, "GET", "/api/notifications", ""); code != 200 || body["unread"].(float64) != 1 || body["inbox_new"].(float64) != 1 {
			t.Errorf("team notice: %d %v", code, body)
		}
	}
	if code, body := call(t, pat, env.srv, "POST", fmt.Sprintf("/api/inbox/%d/comments", id), `{"text":"@sam yours?"}`); code != 200 {
		t.Fatalf("comment: %d %v", code, body)
	}
	_, body := call(t, sam, env.srv, "GET", "/api/notifications", "")
	if body["unread"].(float64) != 2 || !strings.Contains(fmt.Sprint(body["items"]), "mentioned you") {
		t.Errorf("sam's bell: %v", body)
	}
	_, body = call(t, pat, env.srv, "GET", "/api/notifications", "")
	if body["unread"].(float64) != 1 {
		t.Errorf("pat was told of their own comment: %v", body)
	}
}

// TestInboxListViewsBulk: the list's filters and facets, a view kept
// for oneself and one shared, and a bulk change's preview.
func TestInboxListViewsBulk(t *testing.T) {
	env := newInboxEnv(t)
	if _, err := env.auth.CreateUser("pat", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	pat := env.login(t, "pat", testPassword)
	rec := env.fire(t, nil, map[string]any{"user": "alice", "host": "web-1"}, map[string]any{"user": "bob", "host": "web-2"}, map[string]any{"user": "carol", "host": "db-1"})
	code, body := call(t, pat, env.srv, "GET", "/api/inbox?q=alice", "")
	if code != 200 || body["total"].(float64) != 1 {
		t.Fatalf("q: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "GET", "/api/inbox?sort=bogus", ""); code != 400 {
		t.Errorf("bad sort: %d %v", code, body)
	}
	ids := fmt.Sprintf("[%d,%d,%d]", rec.Created[0], rec.Created[1], rec.Created[2])
	code, body = call(t, pat, env.srv, "POST", "/api/inbox/bulk", `{"ids":`+ids+`,"change":{"assignee":"pat"},"dry_run":true}`)
	if code != 200 || body["changed"].(float64) != 3 {
		t.Fatalf("preview: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/inbox/bulk", `{"ids":`+ids+`,"change":{}}`); code != 400 {
		t.Errorf("an empty change: %d", code)
	}
	call(t, pat, env.srv, "POST", "/api/inbox/bulk", `{"ids":`+ids+`,"change":{"assignee":"pat"}}`)
	code, body = call(t, pat, env.srv, "GET", "/api/inbox?assignee=me", "")
	if body["total"].(float64) != 3 {
		t.Errorf("assignee=me: %v", body["total"])
	}
	if code, body = call(t, pat, env.srv, "GET", "/api/inbox?assignee=none", ""); body["total"].(float64) != 0 {
		t.Errorf("assignee=none: %v", body["total"])
	}
	// Views.
	code, body = call(t, pat, env.srv, "POST", "/api/inbox/views", `{"name":"Mine","filter":"assignee=me","shared":true}`)
	if code != 200 {
		t.Fatalf("view: %d %v", code, body)
	}
	viewID := body["id"].(string)
	if code, body := call(t, env.admin, env.srv, "GET", "/api/inbox/views", ""); code != 200 || len(body["views"].([]any)) != 1 {
		t.Errorf("the shared view: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/inbox/views/"+viewID, ""); code != 200 {
		t.Errorf("admin deletes the view: %d", code)
	}
}

// TestInboxSink: the scheduler's firings, held ones included, become
// items; a report's do not unless asked; an alert kept out stays out.
func TestInboxSink(t *testing.T) {
	env := newInboxEnv(t)
	k := inboxSink{env.server}
	alert := saved.Search{ID: "a", Title: "A", Query: "index=x", Alert: &saved.Alert{Condition: saved.CondResults, Severity: "low"}}
	res := saved.Result{Columns: []string{"user"}, Rows: []map[string]any{{"user": "alice"}}, Count: 1, Indexes: []string{"*"}}
	k.Firing(context.Background(), alert, saved.Run{At: time.Now(), Via: "schedule", Suppressed: true}, res)
	report := alert
	report.ID, report.Alert = "r", &saved.Alert{Condition: saved.CondAlways, Severity: "info"}
	k.Firing(context.Background(), report, saved.Run{At: time.Now(), Fired: true}, res)
	off := alert
	off.ID, off.Alert = "o", &saved.Alert{Condition: saved.CondResults, Severity: "low", Inbox: &saved.InboxOptions{Off: true}}
	k.Firing(context.Background(), off, saved.Run{At: time.Now(), Fired: true}, res)
	whole := alert
	whole.ID, whole.Detection, whole.Alert = "w", "w-rule", &saved.Alert{Condition: saved.CondResults, Severity: "high", Inbox: &saved.InboxOptions{Whole: true}}
	k.Firing(context.Background(), whole, saved.Run{At: time.Now(), Fired: true}, res)
	items, err := env.in.Items()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]inbox.Item{}
	for _, it := range items {
		got[it.Rule] = it
	}
	if len(items) != 2 || got["a"].EntityLabel != "user=alice" || got["w"].Entity != nil || got["w"].Source != inbox.SourceDetection {
		t.Errorf("items: %+v", items)
	}
}
