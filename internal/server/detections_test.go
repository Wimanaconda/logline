// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// Example rules written for these tests.
const (
	ruleWhoami = `title: Account discovery from a shell
id: 5d7f0c2e-1111-4a2b-9c3d-000000000001
description: A shell starts whoami.
tags: [attack.discovery, attack.t1033]
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\whoami.exe'
    ParentImage|endswith: '\cmd.exe'
  filter:
    User: 'CORP\svc-inventory'
  condition: selection and not filter
falsepositives: [help desk]
level: low
`
	ruleAuth = `title: Password guessing words
logsource: {product: linux, service: auth}
detection:
  keywords: ['Failed password for invalid user']
  condition: keywords
level: medium
`
	ruleUnmapped = `title: Nobody maps this
logsource: {product: plan9}
detection:
  s: {message: hi}
  condition: s
`
)

func jsonString(s string) string {
	b, _ := json.Marshal(s) // cannot fail: a string
	return string(b)
}

type detectEnv struct {
	*testEnv
	st    state.Store
	saved *saved.Store
}

func newDetectEnv(t *testing.T, chHandler http.HandlerFunc, configure ...func(*Config)) *detectEnv {
	t.Helper()
	d := &detectEnv{}
	d.testEnv = newTest(t, chHandler, append([]func(*Config){func(c *Config) {
		var err error
		if d.st, err = state.OpenFiles(c.Root); err != nil {
			t.Fatal(err)
		}
		if d.saved, err = saved.OpenStore(d.st, nil); err != nil {
			t.Fatal(err)
		}
		c.Saved = d.saved
		c.Detections = detections.Open(d.st, d.saved)
	}}, configure...)...)
	return d
}

func rulesOf(t *testing.T, body map[string]any, key string) []map[string]any {
	t.Helper()
	list, ok := body[key].([]any)
	if !ok {
		t.Fatalf("no %s in %v", key, body)
	}
	out := make([]map[string]any, len(list))
	for i, x := range list {
		out[i] = x.(map[string]any)
	}
	return out
}

// TestDetectionsReviewImportEnable: pasted YAML and picked files are
// reviewed with each rule's search or reasons; importing with enable
// makes a saved search with an alert (severity from the level, ATT&CK
// tags kept, the index action, an hour's throttle per host); a rule
// that cannot run is imported but not enabled; disable keeps the saved
// search with its schedule off; delete removes both.
func TestDetectionsReviewImportEnable(t *testing.T) {
	env := newDetectEnv(t, lookupCH)
	code, body := call(t, env.admin, env.srv, "GET", "/api/detections", "")
	if code != 200 || len(rulesOf(t, body, "detections")) != 0 || body["can_edit"] != true {
		t.Fatalf("empty list: %d %v", code, body)
	}
	req := fmt.Sprintf(`{"text":%s,"files":[{"name":"auth.yml","text":%s},{"name":"odd.yml","text":%s},{"name":"broken.yml","text":"title: [1"}]}`,
		jsonString(ruleWhoami), jsonString(ruleAuth), jsonString(ruleUnmapped))
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/preview", req)
	if code != 200 {
		t.Fatalf("preview: %d %v", code, body)
	}
	prev := rulesOf(t, body, "rules")
	if len(prev) != 4 {
		t.Fatalf("preview: %d rules: %v", len(prev), prev)
	}
	want := `index=* sourcetype="windows:event:json" Channel="Microsoft-Windows-Sysmon/Operational" EventID=1 Image="*\\whoami.exe" ParentImage="*\\cmd.exe" NOT User="CORP\\svc-inventory"`
	if prev[0]["query"] != want || prev[0]["action"] != "new" || prev[0]["severity"] != "low" || prev[0]["source"] != "pasted" {
		t.Errorf("the pasted rule: %v", prev[0])
	}
	if prev[2]["problems"] == nil || prev[2]["query"] != nil {
		t.Errorf("an unmapped logsource converted: %v", prev[2])
	}
	if prev[3]["error"] == nil {
		t.Errorf("broken YAML read: %v", prev[3])
	}

	// Import the three rules and enable them: the unmapped one stays off.
	imp := fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s,"source":"pasted"},{"yaml":%s,"source":"file auth.yml"},{"yaml":%s}]}`,
		jsonString(prev[0]["yaml"].(string)), jsonString(prev[1]["yaml"].(string)), jsonString(prev[2]["yaml"].(string)))
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections", imp)
	if code != 200 {
		t.Fatalf("import: %d %v", code, body)
	}
	res := rulesOf(t, body, "results")
	if res[0]["action"] != "created" || res[0]["enabled"] != true || res[1]["enabled"] != true || res[2]["enabled"] != false ||
		!strings.Contains(fmt.Sprint(res[2]["error"]), "no row of the logsource table") {
		t.Fatalf("import results: %v", res)
	}
	id := res[0]["id"].(string)
	if id != "account-discovery-from-a-shell" {
		t.Errorf("id %q", id)
	}
	sv, err := env.saved.Get("sigma-" + id)
	if err != nil {
		t.Fatal(err)
	}
	if sv.Owner != "admin" || !sv.Shared || sv.Detection != id || strings.Join(sv.Attack, ",") != "attack.discovery,attack.t1033" ||
		sv.Query != want || sv.Earliest != "-16m@m" || sv.Latest != "-1m@m" || sv.Schedule.Cron != "*/15 * * * *" || !sv.Schedule.Enabled ||
		sv.Alert.Severity != "low" || sv.Alert.ThrottleS != 3600 || strings.Join(sv.Alert.ThrottleFields, ",") != "host" ||
		len(sv.Alert.Actions) != 1 || sv.Alert.Actions[0].Type != saved.ActionIndex {
		t.Fatalf("the saved search: %+v %+v", sv, sv.Alert)
	}

	// Importing the same text again changes nothing; a new text of the
	// same rule (its Sigma id) replaces the rule and keeps it enabled.
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"rules":[{"yaml":%s}]}`, jsonString(prev[0]["yaml"].(string))))
	if code != 200 || rulesOf(t, body, "results")[0]["action"] != "unchanged" {
		t.Fatalf("again: %d %v", code, body)
	}
	newer := strings.Replace(ruleWhoami, `\cmd.exe`, `\powershell.exe`, 1)
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"text":%s}`, jsonString(newer)))
	if code != 200 || rulesOf(t, body, "rules")[0]["action"] != "replace" || rulesOf(t, body, "rules")[0]["existing"] != id {
		t.Fatalf("review of a newer text: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"rules":[{"yaml":%s}]}`, jsonString(newer)))
	if code != 200 || rulesOf(t, body, "results")[0]["action"] != "replaced" {
		t.Fatalf("replace: %d %v", code, body)
	}
	if sv, _ = env.saved.Get("sigma-" + id); !strings.Contains(sv.Query, "powershell.exe") || !sv.Schedule.Enabled {
		t.Fatalf("the saved search after a replace: %+v", sv)
	}

	// The side panel: schedule, severity, throttle, index scope, a field
	// rename. An action added on the Saved searches page is kept.
	sv.Alert.Actions = append(sv.Alert.Actions, saved.Action{Type: saved.ActionEmail, To: []string{"soc@example.com"}})
	if _, err := env.saved.Update(sv, sv.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "PUT", "/api/detections/"+id,
		`{"settings":{"every":60,"severity":"high","throttle_s":0,"throttle_fields":[],"index":"win, sec-*","fields":{"Image":"process_path"}},"notes":"backup job runs it at 02:00"}`)
	if code != 200 {
		t.Fatalf("settings: %d %v", code, body)
	}
	sv, _ = env.saved.Get("sigma-" + id)
	if sv.Schedule.Cron != "0 * * * *" || sv.Earliest != "-61m@m" || sv.Alert.Severity != "high" || sv.Alert.ThrottleS != 0 || sv.Alert.ThrottleFields != nil ||
		!strings.HasPrefix(sv.Query, "(index=win OR index=sec-*) ") || !strings.Contains(sv.Query, `process_path="*\\whoami.exe"`) || len(sv.Alert.Actions) != 2 {
		t.Fatalf("after the side panel: %+v %+v", sv, sv.Alert)
	}
	d := body["detection"].(map[string]any)
	if d["notes"] != "backup job runs it at 02:00" || d["effective"].(map[string]any)["every"].(float64) != 60 || d["yaml"] == "" {
		t.Errorf("the view: %v", d)
	}
	code, body = call(t, env.admin, env.srv, "PUT", "/api/detections/"+id, `{"settings":{"every":7}}`)
	if code != 400 {
		t.Errorf("every 7 minutes: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "PUT", "/api/detections/"+id, `{"settings":{"fields":{"Image":"bad name"}}}`)
	if code != 400 {
		t.Errorf("a bad rename: %d %v", code, body)
	}

	// The list: each rule with its search or reasons and its state.
	list := rulesOf(t, mustGet(t, env.testEnv, "/api/detections"), "detections")
	if len(list) != 3 {
		t.Fatalf("list: %v", list)
	}
	var ids []string
	for _, d := range list {
		ids = append(ids, d["id"].(string))
		if d["yaml"] != nil {
			t.Errorf("the list carries the text: %v", d["id"])
		}
		if d["id"] == "nobody-maps-this" && (d["problems"] == nil || d["enabled"] != false) {
			t.Errorf("the unmapped rule: %v", d)
		}
	}

	// Bulk: disable all (the saved searches keep their runs, schedule
	// off), enable all (the unmapped one is refused with its reason),
	// delete one.
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/bulk", fmt.Sprintf(`{"action":"disable","ids":%s}`, mustJSON(ids)))
	if code != 200 {
		t.Fatalf("bulk disable: %d %v", code, body)
	}
	if sv, _ = env.saved.Get("sigma-" + id); sv.Schedule.Enabled {
		t.Errorf("disabled, still scheduled: %+v", sv.Schedule)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/bulk", fmt.Sprintf(`{"action":"enable","ids":%s}`, mustJSON(ids)))
	out := rulesOf(t, body, "results")
	okN := 0
	for _, r := range out {
		if r["ok"] == true {
			okN++
		} else if !strings.Contains(fmt.Sprint(r["error"]), "cannot run here") {
			t.Errorf("refusal: %v", r)
		}
	}
	if code != 200 || okN != 2 {
		t.Fatalf("bulk enable: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/bulk", fmt.Sprintf(`{"action":"delete","ids":[%q]}`, id))
	if code != 200 || rulesOf(t, body, "results")[0]["ok"] != true {
		t.Fatalf("bulk delete: %d %v", code, body)
	}
	if _, err := env.saved.Get("sigma-" + id); err == nil {
		t.Error("the deleted rule's saved search is still there")
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/detections/"+id, ""); code != 404 {
		t.Errorf("a deleted rule: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/bulk", `{"action":"explode","ids":["x"]}`)
	if code != 400 {
		t.Errorf("an unknown action: %d %v", code, body)
	}
}

// TestDetectionsAccess: everyone who can search sees the rules; only
// alerts.write with searches.schedule (power, admin) changes them, and
// the Saved searches API cannot take a search's link to a rule.
func TestDetectionsAccess(t *testing.T) {
	env := newDetectEnv(t, lookupCH)
	viewer := env.login(t, "viewer", testPassword)
	pat := env.account(t, "pat", auth.RolePower)
	if code, body := call(t, viewer, env.srv, "GET", "/api/detections", ""); code != 200 || body["can_edit"] != false {
		t.Fatalf("viewer list: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"rules":[{"yaml":%s}]}`, jsonString(ruleAuth))); code != 403 {
		t.Errorf("viewer import: %d", code)
	}
	code, body := call(t, pat, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s}]}`, jsonString(ruleAuth)))
	if code != 200 || rulesOf(t, body, "results")[0]["enabled"] != true {
		t.Fatalf("power import: %d %v", code, body)
	}
	sv, err := env.saved.Get("sigma-password-guessing-words")
	if err != nil || sv.Owner != "pat" {
		t.Fatalf("the power user's rule runs as theirs: %v %+v", err, sv)
	}
	// The Saved searches API keeps the link as it is and never makes one.
	sv.Detection, sv.Title = "something-else", "renamed"
	b, _ := json.Marshal(sv) // cannot fail: a saved search
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/saved/"+sv.ID, string(b)); code != 200 {
		t.Fatalf("update: %d %v", code, body)
	}
	if got, _ := env.saved.Get(sv.ID); got.Detection != "password-guessing-words" || got.Title != "renamed" {
		t.Errorf("the link changed through the saved API: %+v", got)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved", `{"title":"mine","query":"index=x","detection":"password-guessing-words","attack":["attack.t1"]}`)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	if got, _ := env.saved.Get("mine"); got.Detection != "" || got.Attack != nil {
		t.Errorf("a saved search took a link through the API: %+v", got)
	}
}

// TestDetectionsZipAndURL: a zip's rule files wherever they sit (hidden
// files and other files skipped), and a URL: a raw rule, a zip, and a
// GitHub file page fetched as its raw file; a web page is refused with
// the way to the raw link.
func TestDetectionsZipAndURL(t *testing.T) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for name, text := range map[string]string{"rules/windows/whoami.yml": ruleWhoami, "rules/linux/auth.yaml": ruleAuth, "README.md": "# hi", "__MACOSX/rules/._auth.yaml": "junk", "rules/.hidden.yml": "x: 1"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(text))
	}
	zw.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/raw/auth.yml", "/o/r/main/rules/auth.yml":
			w.Write([]byte(ruleAuth))
		case "/rules.zip":
			w.Write(zipBuf.Bytes())
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte("<!doctype html><html></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	env := newDetectEnv(t, lookupCH)
	env.server.fetchAllow = func(netip.Addr) bool { return true }

	code, body := call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"zip":%q,"zip_name":"rules.zip"}`, base64.StdEncoding.EncodeToString(zipBuf.Bytes())))
	if code != 200 || len(rulesOf(t, body, "rules")) != 2 {
		t.Fatalf("zip: %d %v", code, body)
	}
	for _, r := range rulesOf(t, body, "rules") {
		if !strings.HasPrefix(r["source"].(string), "rules.zip: rules/") || r["query"] == nil {
			t.Errorf("zip rule: %v", r)
		}
	}
	for path, n := range map[string]int{"/raw/auth.yml": 1, "/rules.zip": 2} {
		code, body = call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"url":%q}`, site.URL+path))
		if code != 200 || len(rulesOf(t, body, "rules")) != n {
			t.Errorf("url %s: %d %v", path, code, body)
		}
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"url":%q}`, site.URL+"/page"))
	if code != 502 || !strings.Contains(fmt.Sprint(body["error"]), "Raw button") {
		t.Errorf("a web page: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"url":%q}`, site.URL+"/missing.yml"))
	if code != 502 || !strings.Contains(fmt.Sprint(body["error"]), "404") {
		t.Errorf("a missing file: %d %v", code, body)
	}
	if got := githubBlobRe.ReplaceAllString("https://github.com/o/r/blob/main/rules/auth.yml", "https://raw.githubusercontent.com/$1/$2/$3"); got != "https://raw.githubusercontent.com/o/r/main/rules/auth.yml" {
		t.Errorf("blob to raw: %s", got)
	}
	// The default address rule refuses loopback.
	env.server.fetchAllow = nil
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"url":%q}`, site.URL+"/raw/auth.yml"))
	if code != 502 || !strings.Contains(fmt.Sprint(body["error"]), "not fetched from") {
		t.Errorf("loopback: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/detections/preview", `{}`); code != 400 {
		t.Errorf("nothing: %d", code)
	}
}

// TestDetectionsMapping: an operator's row replaces a built-in one and
// the enabled rules' saved searches take the new search; a table under
// which an enabled rule would stop converting is refused.
func TestDetectionsMapping(t *testing.T) {
	env := newDetectEnv(t, lookupCH)
	call(t, env.admin, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s},{"yaml":%s}]}`, jsonString(ruleAuth), jsonString(ruleUnmapped)))
	body := mustGet(t, env.testEnv, "/api/detections/mapping")
	if len(rulesOf(t, body, "own")) != 0 || len(rulesOf(t, body, "rows")) < 40 {
		t.Fatalf("mapping: %v", body["own"])
	}
	code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/mapping", `{"rows":[{"product":"linux","service":"auth","search":"sourcetype=\"secure\"","fields":{"message":"msg"}},{"product":"plan9","search":"sourcetype=\"plan9\""}]}`)
	if code != 200 {
		t.Fatalf("put: %d %v", code, body)
	}
	origins := map[string]string{}
	for _, r := range rulesOf(t, body, "rows") {
		origins[fmt.Sprint(r["product"], "/", r["service"])] = r["origin"].(string)
	}
	if origins["linux/auth"] != "replaces" || origins["plan9/<nil>"] != "own" || origins["windows/sysmon"] != "builtin" {
		t.Errorf("origins: %v", origins)
	}
	if sv, _ := env.saved.Get("sigma-password-guessing-words"); !strings.HasPrefix(sv.Query, `index=* sourcetype="secure" `) {
		t.Errorf("the enabled rule did not take the new row: %q", sv.Query)
	}
	// The unmapped rule converts now and can be enabled.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/nobody-maps-this", `{"enabled":true}`); code != 200 {
		t.Fatalf("enable: %d %v", code, body)
	}
	// Taking its row away again would break it: refused.
	code, body = call(t, env.admin, env.srv, "PUT", "/api/detections/mapping", `{"rows":[]}`)
	if code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "Nobody maps this") {
		t.Errorf("a breaking table: %d %v", code, body)
	}
	for _, bad := range []string{`{"rows":[{"search":"x=1"}]}`, `{"rows":[{"product":"a","search":"index=main"}]}`, `{"rows":[{"product":"a","search":"x | stats count"}]}`,
		`{"rows":[{"product":"a","search":"x=1"},{"product":"a","search":"y=1"}]}`} {
		if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/mapping", bad); code != 400 {
			t.Errorf("%s: %d %v", bad, code, body)
		}
	}
}

// TestDetectionsFromAnApp: an app's Sigma rules arrive on the Detections
// page disabled, an upgrade replaces a rule's text and keeps what the
// operator set, and removing the app removes its rules and their saved
// searches.
func TestDetectionsFromAnApp(t *testing.T) {
	env := newDetectEnv(t, lookupCH, func(c *Config) {
		c.Store = ingest.NewStoreOn(c.Detections.State())
		c.Apps = &apps.Manager{St: c.Detections.State(), Sourcetypes: c.Store, Dashboards: dashboard.OpenStore(c.Detections.State()), Searches: c.Saved, Detections: c.Detections, Version: "1.4.0"}
	})
	app := func(version, rule string) string {
		doc := map[string]any{"format": 1, "name": "acme-detect", "version": version, "title": "Acme detections", "description": "Rules for Acme.", "publisher": "Acme",
			"detections": []string{rule}}
		b, _ := json.Marshal(map[string]any{"document": doc, "unsigned": true}) // cannot fail: plain values
		return string(b)
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/apps/install", app("1.0.0", ruleAuth))
	if code != 200 {
		t.Fatalf("install: %d %v", code, body)
	}
	list := rulesOf(t, mustGet(t, env.testEnv, "/api/detections"), "detections")
	if len(list) != 1 || list[0]["enabled"] != false || list[0]["app"] != "acme-detect" || list[0]["source"] != "app acme-detect" {
		t.Fatalf("after install: %v", list)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/password-guessing-words", `{"enabled":true,"settings":{"severity":"high"}}`); code != 200 {
		t.Fatalf("enable: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/apps/install", app("1.1.0", strings.Replace(ruleAuth, "invalid user", "invalid account", 1)))
	if code != 200 {
		t.Fatalf("upgrade: %d %v", code, body)
	}
	sv, err := env.saved.Get("sigma-password-guessing-words")
	if err != nil || !strings.Contains(sv.Query, "invalid account") || sv.Alert.Severity != "high" || !sv.Schedule.Enabled {
		t.Fatalf("after the upgrade: %v %+v", err, sv)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/apps/acme-detect", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, body)
	}
	if list := rulesOf(t, mustGet(t, env.testEnv, "/api/detections"), "detections"); len(list) != 0 {
		t.Errorf("after removal: %v", list)
	}
	if _, err := env.saved.Get("sigma-password-guessing-words"); err == nil {
		t.Error("the removed rule's saved search is still there")
	}
}

func mustGet(t *testing.T, env *testEnv, path string) map[string]any {
	t.Helper()
	code, body := call(t, env.admin, env.srv, "GET", path, "")
	if code != 200 {
		t.Fatalf("%s: %d %v", path, code, body)
	}
	return body
}

// TestDetectionsCorrelation: a file with a rule and a correlation rule
// over it is reviewed with the correlation's search and the events it
// counts; importing with enable turns the correlation on and leaves the
// rule it names off, since the correlation does not say the rule also
// alerts on its own (generate); the rule's view names the correlation,
// which keeps it from being deleted.
func TestDetectionsCorrelation(t *testing.T) {
	env := newDetectEnv(t, lookupCH)
	file := `title: Failed SSH password
name: failed_ssh_login
logsource: {product: linux, service: sshd}
detection:
  selection: {action: failure}
  condition: selection
level: low
---
title: SSH password guessing
correlation:
  type: event_count
  rules: [failed_ssh_login]
  group-by: [src]
  timespan: 10m
  condition: {gte: 10}
level: high
---
title: Ordered (refused)
correlation:
  type: temporal_ordered
  rules: [failed_ssh_login, failed_ssh_login_2]
  timespan: 10m
`
	code, body := call(t, env.admin, env.srv, "POST", "/api/detections/preview", fmt.Sprintf(`{"files":[{"name":"ssh.yml","text":%s}]}`, jsonString(file)))
	if code != 200 {
		t.Fatalf("preview: %d %v", code, body)
	}
	prev := rulesOf(t, body, "rules")
	if len(prev) != 3 || prev[1]["correlation"] != "event_count >= 10 within 10m by src over failed_ssh_login" ||
		prev[1]["events"] != `index=* sourcetype="linux_secure" app="sshd" action="failure"` ||
		!strings.Contains(fmt.Sprint(prev[1]["query"]), "streamstats time_window=600s count AS event_count by src") {
		t.Fatalf("the correlation's review: %v", prev)
	}
	if !strings.Contains(fmt.Sprint(prev[2]["problems"]), "temporal_ordered") || prev[2]["query"] != nil {
		t.Errorf("an ordered correlation converted: %v", prev[2])
	}
	imp := fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s},{"yaml":%s}]}`, jsonString(prev[0]["yaml"].(string)), jsonString(prev[1]["yaml"].(string)))
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections", imp)
	if code != 200 {
		t.Fatalf("import: %d %v", code, body)
	}
	res := rulesOf(t, body, "results")
	if res[0]["enabled"] != false || res[1]["enabled"] != true {
		t.Fatalf("import results: %v", res)
	}
	sv, err := env.saved.Get("sigma-" + res[1]["id"].(string))
	if err != nil || sv.Correlation == nil || sv.Earliest != "-26m@m" || strings.Join(sv.Alert.ThrottleFields, ",") != "src" {
		t.Fatalf("the correlation's saved search: %v %+v", err, sv)
	}
	d := mustGet(t, env.testEnv, "/api/detections/"+res[0]["id"].(string))["detection"].(map[string]any)
	if fmt.Sprint(d["used_by"]) != "[SSH password guessing]" {
		t.Errorf("the named rule's view: %v", d["used_by"])
	}
	code, body = call(t, env.admin, env.srv, "DELETE", "/api/detections/"+res[0]["id"].(string), "")
	if code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "turn them off first") {
		t.Errorf("deleting the named rule: %d %v", code, body)
	}
}
