// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
)

// lockedQuery is an alert over account lockouts, its address made by
// eval, as docs/ALERTS.md shows it.
const lockedQuery = `index=auth action=locked | stats count by user | eval email=user."@example.com"`

// lockedRows are n rows as lockedQuery returns them.
func lockedRows(n int) []map[string]any {
	rows := make([]map[string]any, n)
	for i := range rows {
		rows[i] = map[string]any{"user": fmt.Sprintf("u%d", i), "count": i + 1, "email": fmt.Sprintf("u%d@example.com", i)}
	}
	return rows
}

// TestSavedPreview: the preview renders each action over rows given or
// a fresh run and sends nothing; a draft takes the stored webhook URL;
// the warnings come with the preview, the save and the search; who may
// preview.
func TestSavedPreview(t *testing.T) {
	env := newDestEnv(t)
	hook := env.fake.srv.URL + "/hook/SECRET?user=$result.user$"
	body := fmt.Sprintf(`{"title":"Accounts locked","query":%q,"earliest":"-15m","schedule":{"cron":"*/5 * * * *","enabled":false},
		"alert":{"condition":"results","severity":"high","actions":[
			{"type":"email","to":["$result.email$"],"cc":["security@example.com"],"subject":"Your account $result.user$ ($result.mial$)","mode":"each_row","limits":{"max_per_run":3}},
			{"type":"webhook","url":%q,"body_fields":{"n":"$result.count$"}},
			{"type":"index"}]}}`, lockedQuery, hook)
	code, out := call(t, env.admin, env.srv, "POST", "/api/saved", body)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["search"].(map[string]any)["id"].(string)
	warns, _ := json.Marshal(out["warnings"])
	if !strings.Contains(string(warns), "$result.mial$ names a field the search does not return (it returns count, email, user)") {
		t.Errorf("the save's warnings: %s", warns)
	}
	code, out = call(t, env.admin, env.srv, "GET", "/api/saved/"+id, "")
	if code != 200 || len(out["warnings"].([]any)) != 1 || out["sent"] == nil {
		t.Errorf("the search: %d %v", code, out)
	}
	acts := out["search"].(map[string]any)["alert"].(map[string]any)["actions"].([]any)
	if e := acts[0].(map[string]any); e["mode"] != "each_row" || e["limits"].(map[string]any)["max_per_run"] != float64(3) || e["cc"] == nil {
		t.Errorf("the email action reads back %v", e)
	}
	if w := acts[1].(map[string]any); w["url"] != nil || w["url_set"] != true || w["body_fields"] == nil {
		t.Errorf("the webhook reads back %v", w)
	}

	// With rows given: what would be sent, nothing sent.
	rows, _ := json.Marshal(lockedRows(5))
	code, out = call(t, env.admin, env.srv, "POST", "/api/saved/preview", fmt.Sprintf(`{"id":%q,"rows":%s}`, id, rows))
	if code != 200 || out["source"] != "rows" || out["count"] != float64(5) {
		t.Fatalf("preview: %d %v", code, out)
	}
	pv := out["actions"].([]any)
	email, webhook := pv[0].(map[string]any), pv[1].(map[string]any)
	if email["would_send"] != float64(3) || email["limited"] != float64(2) || email["limit"] != "3 per run" || len(email["sends"].([]any)) != 3 {
		t.Errorf("the email: %v", email)
	}
	first := email["sends"].([]any)[0].(map[string]any)
	if first["subject"] != "Your account u0 ()" || first["to"].([]any)[0] != "u0@example.com" || first["cc"].([]any)[0] != "security@example.com" || first["row"] != float64(1) {
		t.Errorf("the first email: %v", first)
	}
	ws := webhook["sends"].([]any)[0].(map[string]any)
	if webhook["would_send"] != float64(1) || ws["url"] != notify.Redact(env.fake.srv.URL)+"/…?user=u0" || ws["fields"].(map[string]any)["n"] != float64(1) {
		t.Errorf("the webhook: %v", webhook)
	}
	if raw, _ := json.Marshal(out); strings.Contains(string(raw), "SECRET") {
		t.Errorf("the preview shows the webhook's secret: %s", raw)
	}
	if len(env.fake.of("hook")) != 0 {
		t.Error("the preview posted to the webhook")
	}

	// A draft from the editor: its webhook URL empty (the editor never
	// has it), the stored one used.
	draft := strings.Replace(body, fmt.Sprintf("%q", hook), `""`, 1)
	code, out = call(t, env.admin, env.srv, "POST", "/api/saved/preview", fmt.Sprintf(`{"id":%q,"search":%s,"rows":%s}`, id, draft, rows))
	if code != 200 || out["actions"].([]any)[1].(map[string]any)["would_send"] != float64(1) {
		t.Errorf("a draft: %d %v", code, out)
	}
	// A new draft without an alert, or without a URL, is refused.
	if code, out := call(t, env.admin, env.srv, "POST", "/api/saved/preview", `{"search":{"title":"x","query":"index=auth"}}`); code != 400 {
		t.Errorf("no alert: %d %v", code, out)
	}
	if code, out := call(t, env.admin, env.srv, "POST", "/api/saved/preview", `{"search":`+draft+`,"rows":[]}`); code != 400 || !strings.Contains(out["error"].(string), "webhook needs a url") {
		t.Errorf("a new draft without its URL: %d %v", code, out)
	}
	// Who may: alerts.write; a viewer may not.
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "POST", "/api/saved/preview", fmt.Sprintf(`{"id":%q,"rows":[]}`, id)); code != 403 {
		t.Errorf("a viewer previews: %d", code)
	}
	if _, err := env.auth.CreateUser("pat", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	pat := env.login(t, "pat", testPassword)
	if code, _ := call(t, pat, env.srv, "POST", "/api/saved/preview", fmt.Sprintf(`{"id":%q,"rows":[]}`, id)); code != 404 {
		t.Errorf("pat previews admin's private search: %d", code)
	}
	if code, out := call(t, pat, env.srv, "POST", "/api/saved/preview", `{"search":{"title":"Mine","query":"index=auth","schedule":{"cron":"*/5 * * * *"},"alert":{"condition":"results","actions":[{"type":"email","to":["$email$"],"mode":"each_row"}]}},"rows":[{"email":"a@example.com"}]}`); code != 200 || out["actions"].([]any)[0].(map[string]any)["would_send"] != float64(1) {
		t.Errorf("pat previews a draft: %d %v", code, out)
	}
	// The destinations' preview draws a chat action's own message, its
	// tokens reading the first row.
	code, out = call(t, env.admin, env.srv, "POST", "/api/destinations", fmt.Sprintf(`{"name":"SOC","type":"slack","url":%q}`, env.fake.srv.URL+"/slack/T0/B0/SECRET"))
	if code != 201 {
		t.Fatalf("destination: %d %v", code, out)
	}
	slack := out["destination"].(map[string]any)["id"].(string)
	code, out = call(t, env.admin, env.srv, "POST", "/api/destinations/preview", fmt.Sprintf(`{"destination":%q,"action":{"message":"$result.user$ from $result.src_ip$ ($alert.severity$)"}}`, slack))
	if code != 200 || out["message"].(map[string]any)["text"] != "alice from 203.0.113.24 (high)" {
		t.Errorf("the destinations' preview: %d %v", code, out["message"])
	}
	// A save that asks past the ceiling is refused.
	over := strings.Replace(body, `"max_per_run":3`, fmt.Sprintf(`"max_per_run":%d`, saved.SendCeiling+1), 1)
	if code, out := call(t, env.admin, env.srv, "POST", "/api/saved", over); code != 400 || !strings.Contains(out["error"].(string), "1 to 1000") {
		t.Errorf("past the ceiling: %d %v", code, out)
	}
}

// serverMail records what the alert mailed, copies included.
type serverMail struct {
	mu   sync.Mutex
	sent [][]string
}

func (m *serverMail) Configured() bool { return true }
func (m *serverMail) Send(ctx context.Context, to []string, subject, body string, atts ...notify.Attachment) error {
	return m.SendCc(ctx, to, nil, subject, body, atts...)
}
func (m *serverMail) SendCc(ctx context.Context, to, cc []string, subject, body string, atts ...notify.Attachment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, append(append([]string{}, to...), cc...))
	return nil
}

// TestActionLimitNotice: a run whose action reached its limit files one
// inbox notice for the alert, whatever the number held back, linking to
// the saved search; the next such run counts on the same item.
func TestActionLimitNotice(t *testing.T) {
	env := newDestEnv(t)
	code, out := call(t, env.admin, env.srv, "POST", "/api/saved", fmt.Sprintf(`{"title":"Accounts locked","query":%q,"schedule":{"cron":"*/5 * * * *","enabled":false},
		"alert":{"condition":"results","severity":"low","inbox":{"group_by":["user"]},"actions":[{"type":"email","to":["$result.email$"],"mode":"each_row","limits":{"max_per_run":4}}]}}`, lockedQuery))
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	sv, err := env.saved.Get(out["search"].(map[string]any)["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	m := &serverMail{}
	sch := saved.New(saved.Options{Store: env.saved, Runner: rowsRunner{rows: lockedRows(10)}, Mail: m, Sink: inboxSink{env.server}, BaseURL: env.server.alertBaseURL, Logger: env.server.cfg.Logger})
	for range 2 {
		run, err := sch.RunNow(context.Background(), sv, saved.Actor{User: "admin", Via: "manual"})
		if err != nil || run.Limited != 6 || run.Actions[0].Sent != 4 {
			t.Fatalf("run: %v %+v", err, run)
		}
	}
	if len(m.sent) != 8 {
		t.Errorf("mailed %d", len(m.sent))
	}
	items, err := env.in.Items()
	if err != nil {
		t.Fatal(err)
	}
	var notices []string
	alertItems := 0
	for _, it := range items {
		if it.Entity["limit"] == "actions" {
			full, _ := env.in.Item(it.ID)
			notices = append(notices, fmt.Sprintf("%s|%d|%s|%s", full.Rule, full.Count, full.Severity, full.Message))
			continue
		}
		alertItems++
	}
	if len(notices) != 1 || alertItems != 10 {
		t.Fatalf("items: %d alert items, notices %v", alertItems, notices)
	}
	want := fmt.Sprintf("%s|2|medium|Action limits held back 6 sends: action 1 (email) sent 4 and held back 6 at 4 per run.", sv.ID)
	if !strings.HasPrefix(notices[0], want) || !strings.HasSuffix(notices[0], "https://logline.example.com/#saved/"+sv.ID) {
		t.Errorf("the notice: %s", notices[0])
	}
}

// TestUIScriptsParse checks every page script parses, with Node when the
// machine has it.
func TestUIScriptsParse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	err = fs.WalkDir(ui, "ui", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".js") || strings.HasPrefix(path, "ui/vendor/") {
			return err
		}
		out, err := exec.Command(node, "--check", filepath.FromSlash(path)).CombinedOutput()
		if err != nil {
			t.Errorf("%s: %v\n%s", path, err, out)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
