// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

const inboxDB = "logline_inbox_test"

// A rule written for this test: sudo on a Linux host.
const ruleSudo = `title: Sudo use on a Linux host
logsource: {product: linux, service: sudo}
detection:
  selection:
    app: sudo
  condition: selection
level: high
tags: [attack.privilege-escalation, attack.t1548.003]
`

// TestInboxOnClickHouse runs a Sigma detection over real events the way
// the scheduler does and works what it fired end to end: one item per
// user and host, a second run counted on the same items (the throttle
// held its actions), the rows shown to a power user whose indexes cover
// them, triage by that user with a mention that reaches the admin's
// bell, a bulk close after its preview, a case with a note, a linked
// search and the export in both formats, the matching events searched
// again, the metrics, and a firing after the close opening a new item
// that names the old one.
func TestInboxOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+inboxDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+inboxDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(inboxDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(ago time.Duration, user, host, command string) {
		at := time.Now().UTC().Add(-ago).Format("2006-01-02 15:04:05.000")
		f := map[string]any{"app": "sudo", "user": user, "command": command}
		row := map[string]any{"_time": at, "_indextime": at, "index": "linux", "host": host, "source": "/var/log/auth.log", "sourcetype": "linux_secure",
			"_raw": fmt.Sprintf("sudo: %s : TTY=pts/0 ; PWD=/home/%s ; USER=root ; COMMAND=%s", user, user, command), "fields": f}
		if err := admin.Insert(ctx, "`"+inboxDB+"`.`events`", []map[string]any{row}); err != nil {
			t.Fatal(err)
		}
	}
	insert(5*time.Minute, "alice", "web-1", "/usr/bin/systemctl restart nginx")
	insert(4*time.Minute, "alice", "web-1", "/bin/bash")
	insert(3*time.Minute, "bob", "db-1", "/usr/bin/apt upgrade")
	// Not a sudo line: no match.
	at := time.Now().UTC().Add(-3 * time.Minute).Format("2006-01-02 15:04:05.000")
	if err := admin.Insert(ctx, "`"+inboxDB+"`.`events`", []map[string]any{{"_time": at, "_indextime": at, "index": "linux", "host": "web-1", "source": "/var/log/auth.log",
		"sourcetype": "linux_secure", "_raw": "sshd: accepted", "fields": map[string]any{"app": "sshd", "user": "alice"}}}); err != nil {
		t.Fatal(err)
	}

	var in *inbox.Store
	env := newDetectEnv(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		client, err := ch.Open(dsn, inboxDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, inboxDB
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		in = inbox.Open(st)
		c.Inbox = in
	})
	if _, err := env.auth.CreateUser("pat", "Pat Analyst", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	pat := env.login(t, "pat", testPassword)

	code, body := call(t, env.admin, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s}]}`, jsonString(ruleSudo)))
	if code != 200 {
		t.Fatalf("import: %d %v", code, body)
	}
	rule := rulesOf(t, body, "results")[0]["id"].(string)
	search := "sigma-" + rule
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved/"+search+"/run", "")
	if code != 200 || body["run"].(map[string]any)["fired"] != true {
		t.Fatalf("run: %d %v", code, body)
	}

	code, body = call(t, pat, env.srv, "GET", "/api/inbox", "")
	if code != 200 {
		t.Fatalf("inbox: %d %v", code, body)
	}
	items := rulesOf(t, body, "items")
	if len(items) != 2 || body["open"].(float64) != 2 {
		t.Fatalf("items: %v", items)
	}
	byUser := map[string]map[string]any{}
	for _, it := range items {
		ent := it["entity"].(map[string]any)
		byUser[ent["user"].(string)] = it
		if it["source"] != "detection" || it["severity"] != "high" || it["status"] != "new" || it["detection"] != rule {
			t.Errorf("item: %v", it)
		}
	}
	alice := byUser["alice"]
	if alice == nil || alice["entity_label"] != "user=alice host=web-1" || alice["events"].(float64) != 2 {
		t.Fatalf("alice's item: %v", alice)
	}
	aliceID := int64(alice["id"].(float64))
	bobID := int64(byUser["bob"]["id"].(float64))

	// Again: the throttle holds the actions, the items count it.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved/"+search+"/run", ""); code != 200 || body["run"].(map[string]any)["suppressed"] != true {
		t.Fatalf("second run: %d %v", code, body)
	}
	code, body = call(t, pat, env.srv, "GET", fmt.Sprintf("/api/inbox/%d", aliceID), "")
	if code != 200 {
		t.Fatalf("item: %d %v", code, body)
	}
	it := body["item"].(map[string]any)
	if it["count"].(float64) != 2 || body["rows_hidden"] == true || len(it["rows"].([]any)) != 4 {
		t.Fatalf("item after two runs: count %v rows %v hidden %v", it["count"], len(it["rows"].([]any)), body["rows_hidden"])
	}
	if ix := it["indexes"].([]any); len(ix) != 1 || ix[0] != "linux" {
		t.Errorf("the item's indexes: %v", ix)
	}
	if r := body["rule"].(map[string]any); r["exists"] != true || r["detection"] != rule || r["can_edit"] != true {
		t.Errorf("rule: %v", r)
	}
	if sum := body["entity_summary"].([]any); len(sum) == 0 {
		t.Errorf("no entity summary")
	}

	// The matching events, searched again as the reader.
	code, body = call(t, pat, env.srv, "GET", fmt.Sprintf("/api/inbox/%d/events", aliceID), "")
	if code != 200 || body["count"].(float64) != 2 || !strings.Contains(body["query"].(string), `| search host="web-1" user="alice"`) {
		t.Fatalf("events: %d %v", code, body)
	}

	// Triage: pat takes it, says so and names the admin.
	code, body = call(t, pat, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", aliceID), `{"assignee":"pat","status":"in_progress","add_tags":["change-1042"]}`)
	if code != 200 || body["changes"].(float64) != 3 {
		t.Fatalf("triage: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "POST", fmt.Sprintf("/api/inbox/%d/comments", aliceID), `{"text":"Planned restart, @admin please confirm."}`); code != 200 {
		t.Fatalf("comment: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", aliceID), `{"assignee":"nobody"}`); code != 400 {
		t.Errorf("assigned to no account: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/notifications", "")
	if code != 200 || body["unread"].(float64) != 1 || !strings.Contains(fmt.Sprint(body["items"]), "mentioned you") {
		t.Fatalf("the admin's bell: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/notifications/read", `{"all":true}`); code != 200 || body["unread"].(float64) != 0 {
		t.Errorf("mark read: %d %v", code, body)
	}

	// A case with both items, a note and a linked search; exported.
	code, body = call(t, pat, env.srv, "POST", "/api/cases", fmt.Sprintf(`{"title":"Sudo on web and db","items":[%d,%d],"owner":"pat"}`, aliceID, bobID))
	if code != 201 {
		t.Fatalf("case: %d %v", code, body)
	}
	caseID := int64(body["id"].(float64))
	for _, e := range []string{`{"kind":"note","title":"Change ticket","text":"CHG-1042: nginx restarts approved."}`,
		`{"kind":"search","title":"Every sudo today","query":"index=linux app=sudo | stats count by user, host","earliest":"-24h"}`} {
		if code, body := call(t, pat, env.srv, "POST", fmt.Sprintf("/api/cases/%d/entries", caseID), e); code != 200 {
			t.Fatalf("entry: %d %v", code, body)
		}
	}
	for _, f := range []string{"md", "pdf"} {
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/cases/%d/export?format=%s", env.srv.URL, caseID, f), nil)
		resp, err := pat.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || (f == "md" && !strings.Contains(string(b), "CHG-1042")) || (f == "pdf" && !bytes.HasPrefix(b, []byte("%PDF"))) {
			t.Fatalf("export %s: %d %q", f, resp.StatusCode, b[:min(len(b), 120)])
		}
	}

	// A bulk close after its preview.
	ids := fmt.Sprintf("[%d,%d]", aliceID, bobID)
	code, body = call(t, pat, env.srv, "POST", "/api/inbox/bulk", `{"ids":`+ids+`,"change":{"status":"benign","resolution":"Approved changes."},"dry_run":true}`)
	if code != 200 || body["changed"].(float64) != 2 {
		t.Fatalf("preview: %d %v", code, body)
	}
	if it, _ := in.Item(aliceID); it.Status != inbox.StatusInProgress {
		t.Fatalf("the preview changed the item: %s", it.Status)
	}
	code, body = call(t, pat, env.srv, "POST", "/api/inbox/bulk", `{"ids":`+ids+`,"change":{"status":"benign","resolution":"Approved changes."}}`)
	if code != 200 || body["changed"].(float64) != 2 || body["failed"].(float64) != 0 {
		t.Fatalf("bulk: %d %v", code, body)
	}
	code, body = call(t, pat, env.srv, "GET", "/api/inbox/metrics?days=7", "")
	if code != 200 || body["closed"].(float64) != 2 || body["benign"].(float64) != 2 || body["open"].(float64) != 0 {
		t.Fatalf("metrics: %d %v", code, body)
	}
	if ack := body["acknowledge"].(map[string]any); ack["n"].(float64) != 2 {
		t.Errorf("acknowledged: %v", ack)
	}

	// Fired again after the close: a new item, following the old one.
	insert(2*time.Minute, "alice", "web-1", "/bin/bash")
	in.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved/"+search+"/run", ""); code != 200 {
		t.Fatalf("third run: %d %v", code, body)
	}
	code, body = call(t, pat, env.srv, "GET", "/api/inbox?status=open", "")
	again := rulesOf(t, body, "items")
	if len(again) != 2 {
		t.Fatalf("after the close: %v", again)
	}
	for _, x := range again {
		if x["previous"] == nil {
			t.Errorf("a new item without the old one: %v", x)
		}
	}

	// A read-only account sees nothing of it.
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/inbox", ""); code != 403 {
		t.Errorf("viewer: %d", code)
	}
	// The alert's event is still written as it always was.
	res, err := admin.Query(ctx, "SELECT count() FROM `"+inboxDB+"`.`events` WHERE index = '_alerts'")
	if err != nil {
		t.Fatal(err)
	}
	if n := fmt.Sprint(res.Rows[0][0]); n == "0" {
		t.Errorf("no index=_alerts events")
	}
}
