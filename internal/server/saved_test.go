// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
)

// savedCH answers a search with three rows and records the inserts.
type savedCH struct {
	mu       sync.Mutex
	inserted int
}

func (f *savedCH) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	q := string(body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(q, "INSERT INTO"), strings.Contains(r.URL.RawQuery, "INSERT"):
		f.inserted++
	case r.URL.Query().Get("query_id") != "":
		io.WriteString(w, "[\"status\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"200\",\"5\"]\n[\"500\",\"1\"]\n[\"404\",\"2\"]\n")
	default:
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.8\"]\n")
	}
}

func savedEnv(t *testing.T) (*testEnv, *savedCH, map[string]any) {
	t.Helper()
	f := &savedCH{}
	var hook map[string]any
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewDecoder(r.Body).Decode(&hook) }))
	t.Cleanup(hookSrv.Close)
	env := newTest(t, f.handler, func(c *Config) {
		st, err := saved.Open(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		m, err := notify.OpenMail(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Saved, c.Mail = st, m
	})
	return env, f, map[string]any{"hook": hookSrv.URL + "/hook/secret", "got": &hook}
}

// TestSavedSearches: the built-ins are seeded and admin-only to change,
// a user saves and runs their own, sharing, scheduling and alerts need
// their capabilities, webhook URLs never come back, and a run fires the
// actions.
func TestSavedSearches(t *testing.T) {
	env, f, h := savedEnv(t)
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	if _, err := env.auth.CreateUser("pat", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	pat := env.login(t, "pat", testPassword)
	viewer := env.login(t, "viewer", testPassword)

	// Everyone sees the shared built-ins; nobody but an admin changes them.
	code, body := call(t, viewer, env.srv, "GET", "/api/saved", "")
	if code != 200 || len(body["searches"].([]any)) != len(saved.Builtins()) {
		t.Fatalf("viewer list: %d %v", code, body)
	}
	first := body["searches"].([]any)[0].(map[string]any)
	if first["can_edit"] != false || first["kind"] != "alert" || first["schedule_text"] == "" {
		t.Errorf("built-in as the viewer sees it: %v", first)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/saved/disk-space", ""); code != 403 {
		t.Errorf("power deleting a built-in: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/saved/disk-space", ""); code != 200 {
		t.Errorf("admin deleting a built-in: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved/builtins", ""); code != 200 || len(body["added"].([]any)) != 1 {
		t.Errorf("seed: %d %v", code, body)
	}

	// A viewer cannot save; a user saves their own, private by default,
	// and cannot share, schedule or alert.
	plain := `{"title":"My errors","query":"index=web level=error","earliest":"-1h"}`
	if code, body := call(t, viewer, env.srv, "POST", "/api/saved", plain); code != 403 || body["kind"] != "forbidden" {
		t.Fatalf("viewer save: %d %v", code, body)
	}
	code, body = call(t, ann, env.srv, "POST", "/api/saved", plain)
	if code != 201 {
		t.Fatalf("ann save: %d %v", code, body)
	}
	mine := body["search"].(map[string]any)
	if mine["id"] != "my-errors" || mine["owner"] != "ann" || mine["kind"] != "saved" || mine["can_edit"] != true || mine["latest"] != "now" {
		t.Errorf("saved: %v", mine)
	}
	if code, _ := call(t, pat, env.srv, "GET", "/api/saved/my-errors", ""); code != 404 {
		t.Errorf("a private search of another's: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/saved/my-errors", ""); code != 200 {
		t.Errorf("an admin reads anyone's: %d", code)
	}
	for _, c := range []struct{ body, want string }{
		{`{"title":"My errors","query":"index=web","shared":true}`, "searches.share"},
		{`{"title":"My errors","query":"index=web","schedule":{"cron":"0 * * * *","enabled":true}}`, "searches.schedule"},
		{`{"title":"My errors","query":"index=web","schedule":{"cron":"0 * * * *","enabled":true},"alert":{"condition":"results"}}`, "searches.schedule"},
	} {
		code, body := call(t, ann, env.srv, "POST", "/api/saved", c.body)
		if code != 403 || !strings.Contains(body["error"].(string), c.want) {
			t.Errorf("ann with %s: %d %v", c.body, code, body)
		}
	}

	// A power user makes a shared alert with every action; the webhook
	// URL is stored but never returned.
	alert := `{"title":"Web errors","query":"index=web | stats count by status","earliest":"-15m","shared":true,"tags":["web","Errors"],
		"schedule":{"cron":"*/5 * * * *","enabled":true},
		"alert":{"condition":"count","op":">=","value":3,"severity":"high","throttle_s":0,
		"actions":[{"type":"index"},{"type":"webhook","url":"` + h["hook"].(string) + `"},{"type":"email","to":["ops@example.test"]}]}}`
	code, body = call(t, pat, env.srv, "POST", "/api/saved", alert)
	if code != 201 {
		t.Fatalf("pat alert: %d %v", code, body)
	}
	got := body["search"].(map[string]any)
	actions := got["alert"].(map[string]any)["actions"].([]any)
	if got["kind"] != "alert" || got["next_run"] == nil || actions[1].(map[string]any)["url"] != nil || actions[1].(map[string]any)["url_set"] != true {
		t.Errorf("alert as returned: %v", got)
	}
	if tags := got["tags"].([]any); len(tags) != 2 || tags[0] != "errors" {
		t.Errorf("tags = %v", tags)
	}
	// Ann sees it on the list, cannot run or change it.
	code, body = call(t, ann, env.srv, "GET", "/api/saved", "")
	n := 0
	for _, x := range body["searches"].([]any) {
		if x.(map[string]any)["id"] == "web-errors" {
			n++
		}
	}
	if code != 200 || n != 1 {
		t.Errorf("ann's list: %d %d", code, n)
	}
	if code, _ := call(t, ann, env.srv, "POST", "/api/saved/web-errors/run", ""); code != 403 {
		t.Errorf("ann running pat's: %d", code)
	}
	// Pat runs it: three rows meet >= 3, every action runs; the email
	// fails since mail is not set up, the others succeed.
	code, body = call(t, pat, env.srv, "POST", "/api/saved/web-errors/run", "")
	if code != 200 {
		t.Fatalf("run: %d %v", code, body)
	}
	run := body["run"].(map[string]any)
	if run["fired"] != true || run["count"].(float64) != 3 || run["via"] != "manual" || run["by"] != "pat" {
		t.Errorf("run = %v", run)
	}
	results := run["actions"].([]any)
	if len(results) != 3 || results[0].(map[string]any)["error"] != nil || results[1].(map[string]any)["error"] != nil || results[2].(map[string]any)["error"] == nil {
		t.Errorf("actions = %v", results)
	}
	if results[1].(map[string]any)["target"] != "http://"+strings.TrimPrefix(strings.TrimSuffix(h["hook"].(string), "/hook/secret"), "http://") {
		t.Errorf("webhook target = %v", results[1])
	}
	if f.inserted != 1 {
		t.Errorf("inserted %d", f.inserted)
	}
	hook := *(h["got"].(*map[string]any))
	if hook["alert"] != "web-errors" || hook["count"].(float64) != 3 || hook["host"] == nil {
		t.Errorf("webhook payload = %v", hook)
	}
	// The detail carries the run; an update without the URL keeps it,
	// a stale version is refused, and the owner cannot change.
	code, body = call(t, pat, env.srv, "GET", "/api/saved/web-errors", "")
	detail := body["search"].(map[string]any)
	if code != 200 || len(detail["state"].(map[string]any)["runs"].([]any)) != 1 {
		t.Errorf("detail: %d %v", code, body)
	}
	detail["title"], detail["owner"] = "Web errors, renamed", "ann"
	raw, _ := json.Marshal(detail)
	code, body = call(t, pat, env.srv, "PUT", "/api/saved/web-errors", string(raw))
	if code != 200 || body["search"].(map[string]any)["owner"] != "pat" || body["search"].(map[string]any)["title"] != "Web errors, renamed" {
		t.Fatalf("update: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/saved/web-errors", string(raw)); code != 409 || body["kind"] != "conflict" {
		t.Errorf("stale update: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "POST", "/api/saved/web-errors/run", ""); code != 200 || body["run"].(map[string]any)["actions"].([]any)[1].(map[string]any)["error"] != nil {
		t.Errorf("the webhook url was lost on update: %d %v", code, body)
	}
	// Bad bodies are 400 with the reason.
	if code, body := call(t, pat, env.srv, "POST", "/api/saved", `{"title":"x","query":"index=web | stats count by","schedule":{"cron":"bad"}}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("bad body: %d %v", code, body)
	}
	// Delete.
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/saved/web-errors", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "GET", "/api/saved/web-errors", ""); code != 404 {
		t.Errorf("after delete: %d", code)
	}
}

// TestMailSettings: the Email settings are the admin's, the password
// never comes back, and a test send reports the failure.
func TestMailSettings(t *testing.T) {
	env, _, _ := savedEnv(t)
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/mail", ""); code != 403 {
		t.Errorf("viewer: %d", code)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/mail", "")
	if code != 200 || body["mail"].(map[string]any)["configured"] != false {
		t.Fatalf("get: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/mail", `{"host":"smtp.example.test","from":"nobody"}`); code != 400 || !strings.Contains(body["error"].(string), "from") {
		t.Errorf("bad put: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "PUT", "/api/mail", `{"host":"127.0.0.1","port":1,"security":"none","username":"u","password":"secret","from":"logline@example.test"}`)
	m := body["mail"].(map[string]any)
	if code != 200 || m["configured"] != true || m["password_set"] != true || m["password"] != nil {
		t.Fatalf("put: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/saved", "")
	if code != 200 || body["mail_configured"] != true {
		t.Errorf("mail_configured: %d %v", code, body["mail_configured"])
	}
	// Port 1 answers nobody: the test says so.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/mail/test", `{"to":"ops@example.test"}`); code != 502 || !strings.Contains(body["error"].(string), "connecting") {
		t.Errorf("test: %d %v", code, body)
	}
}
