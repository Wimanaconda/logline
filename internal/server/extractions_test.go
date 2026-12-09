// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newExtractEnv(t *testing.T, ch http.HandlerFunc, configure ...func(*Config)) (*testEnv, *extract.Store, *saved.Store) {
	t.Helper()
	var xs *extract.Store
	var sv *saved.Store
	env := newTest(t, ch, append([]func(*Config){func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		xs = extract.Open(st)
		c.Extractions = xs
		if sv, err = saved.OpenStore(st, nil); err != nil {
			t.Fatal(err)
		}
		c.Saved = sv
		store := ingest.NewStoreOn(st)
		c.Store = store
	}}, configure...)...)
	return env, xs, sv
}

// TestExtractionsAPI: everyone who may search lists the extractions and
// uses the extractor; fields.write (power and admin) saves, changes,
// turns off and deletes them, each a configuration event; a delete is
// previewed with what names the fields first.
func TestExtractionsAPI(t *testing.T) {
	env, _, sv := newExtractEnv(t, lookupCH)
	viewer := env.login(t, "viewer", testPassword)
	pat := env.account(t, "pat", auth.RolePower)

	code, body := call(t, viewer, env.srv, "GET", "/api/extractions", "")
	if code != 200 || len(body["extractions"].([]any)) != 0 || body["can_edit"] != false {
		t.Fatalf("empty list: %d %v", code, body)
	}
	if sts, _ := body["sourcetypes"].([]any); len(sts) == 0 {
		t.Errorf("no sourcetypes listed: %v", body)
	}
	x := map[string]any{"name": "sudo commands", "sourcetype": "linux_secure", "method": "highlight",
		"regex": `sudo: +(?<sudo_user>[\w.-]+) : .*COMMAND=(?<sudo_command>.+)$`, "fields": []map[string]any{{"name": "sudo_user", "cim": "user"}}}
	if code, body := call(t, viewer, env.srv, "POST", "/api/extractions", jsonBody(t, x)); code != 403 {
		t.Errorf("readonly saves: %d %v", code, body)
	}
	code, body = call(t, pat, env.srv, "POST", "/api/extractions", jsonBody(t, x))
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	got := body["extraction"].(map[string]any)
	id := got["id"].(string)
	if id != "sudo-commands" || len(got["fields"].([]any)) != 2 || got["created_by"] != "pat" {
		t.Errorf("created %v", got)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/extractions/"+id, "")
	if code != 200 || body["search_time"] == nil || len(body["explain"].([]any)) != 1 {
		t.Errorf("get: %d %v", code, body)
	}
	// Bad ones are refused in words.
	for _, bad := range []map[string]any{
		{"sourcetype": "linux_secure", "regex": "no groups here"},
		{"sourcetype": "linux_secure", "regex": `(?<a>x)`, "roles": []string{"nosuchrole"}},
		{"sourcetype": "linux_secure", "method": "kv", "fields": []map[string]any{{"name": "a", "key": "bad key"}}},
	} {
		if code, body := call(t, pat, env.srv, "POST", "/api/extractions", jsonBody(t, bad)); code != 400 || body["error"] == "" {
			t.Errorf("%v: %d %v", bad, code, body)
		}
	}
	// Update with the version read; a stale one conflicts.
	got["description"] = "who ran what with sudo"
	code, body = call(t, pat, env.srv, "PUT", "/api/extractions/"+id, jsonBody(t, got))
	if code != 200 {
		t.Fatalf("update: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "PUT", "/api/extractions/"+id, jsonBody(t, got)); code != 409 {
		t.Errorf("stale update: %d", code)
	}
	if code, body := call(t, pat, env.srv, "POST", "/api/extractions/"+id+"/disable", ""); code != 200 || body["extraction"].(map[string]any)["disabled"] != true {
		t.Errorf("disable: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/extractions/"+id+"/enable", ""); code != 200 {
		t.Errorf("enable: %d", code)
	}
	// A saved search that names a field shows in the delete preview.
	if _, err := sv.Create(saved.Search{Title: "sudo by user", Owner: "pat", Query: "sourcetype=linux_secure | stats count by sudo_user"}); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, pat, env.srv, "DELETE", "/api/extractions/"+id+"?dry_run=1", "")
	if code != 200 || len(body["used_by"].([]any)) != 1 || !strings.Contains(jsonBody(t, body["fields"]), "sudo_command") {
		t.Errorf("delete preview: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/extractions/"+id, ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "GET", "/api/extractions/"+id, ""); code != 404 {
		t.Errorf("deleted one: %d", code)
	}
	// Each change was audited.
	for _, ev := range []string{"extraction.create", "extraction.update", "extraction.disable", "extraction.enable", "extraction.delete"} {
		if lines := auditLines(t, env.dir, ev); len(lines) == 0 || !lines[0].OK {
			t.Errorf("no %s in the audit log", ev)
		}
	}
}

// TestExtractorEndpoints: detect, generate (offsets in UTF-16 code units
// both ways), preview and explain, for anyone who may search.
func TestExtractorEndpoints(t *testing.T) {
	env, _, _ := newExtractEnv(t, lookupCH)
	viewer := env.login(t, "viewer", testPassword)
	// A multi-byte name before the value: the page counts "Zoë" as 3.
	samples := []string{
		"user=Zoë action=login src=10.0.0.5",
		"user=bob action=logout src=10.0.0.9",
		"user=carol action=login src=10.0.0.12",
	}
	code, body := call(t, viewer, env.srv, "POST", "/api/extractions/detect", jsonBody(t, map[string]any{"samples": samples}))
	if code != 200 || body["suggested"] != "kv" {
		t.Errorf("detect: %d %v", code, body)
	}
	k := strings.Index(samples[0], "10.0.0.5")
	u16 := k - 1 // ë is two bytes and one code unit
	code, body = call(t, viewer, env.srv, "POST", "/api/extractions/generate", jsonBody(t, map[string]any{"samples": samples,
		"fields": []map[string]any{{"name": "src_ip", "examples": []map[string]any{{"event": 0, "start": u16, "end": u16 + 8}}}}}))
	if code != 200 {
		t.Fatalf("generate: %d %v", code, body)
	}
	alts := body["alternatives"].([]any)
	best := alts[0].(map[string]any)
	if best["best"] != true || best["score"].(map[string]any)["examples"].(float64) != 1 {
		t.Fatalf("best %v", best)
	}
	re := best["regex"].(string)
	code, body = call(t, viewer, env.srv, "POST", "/api/extractions/preview", jsonBody(t, map[string]any{
		"extraction": map[string]any{"sourcetype": "app", "method": "highlight", "regex": re}, "samples": samples, "events_per_day": 100000}))
	if code != 200 {
		t.Fatalf("preview: %d %v", code, body)
	}
	hit := body["events"].([]any)[0].(map[string]any)["hits"].([]any)[0].(map[string]any)
	if hit["value"] != "10.0.0.5" || int(hit["start"].(float64)) != u16 {
		t.Errorf("hit in UTF-16 offsets: %v (want start %d)", hit, u16)
	}
	if body["matched"].(float64) != 3 || body["cost"].(map[string]any)["level"] == "" {
		t.Errorf("preview %v", body)
	}
	code, body = call(t, viewer, env.srv, "POST", "/api/extractions/explain", jsonBody(t, map[string]any{"regex": `src=(?<src>\S+)`}))
	if code != 200 || body["error"] != nil || len(body["explain"].(map[string]any)["parts"].([]any)) != 2 {
		t.Errorf("explain: %d %v", code, body)
	}
	code, body = call(t, viewer, env.srv, "POST", "/api/extractions/explain", jsonBody(t, map[string]any{"regex": `src=(`}))
	if code != 200 || body["error"] == nil {
		t.Errorf("explain a bad one: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "POST", "/api/extractions/preview", jsonBody(t, map[string]any{"extraction": map[string]any{"sourcetype": "app", "regex": "x"}, "samples": samples})); code != 400 {
		t.Errorf("preview without a group: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "POST", "/api/extractions/detect", `{"samples":[]}`); code != 400 {
		t.Errorf("no samples: %d", code)
	}
}

// TestExtractionsInSearch: a saved extraction reaches the next search's
// SQL as its sourcetype's rex; one limited to a role only for that
// role's accounts, and none once it is turned off.
func TestExtractionsInSearch(t *testing.T) {
	var log sqlLog
	env, xs, _ := newExtractEnv(t, log.handler)
	viewer := env.login(t, "viewer", testPassword)
	if _, err := xs.Create(extract.Extraction{Name: "kv", Sourcetype: "app:kv", Method: extract.MethodKV, Fields: []extract.Field{{Name: "order_id", Key: "order"}}}, "admin"); err != nil {
		t.Fatal(err)
	}
	secret, err := xs.Create(extract.Extraction{Name: "secret", Sourcetype: "app:kv", Regex: `card=(?<card_tail>\d{4})\b`, Roles: []string{"admin"}}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	search := func(c *http.Client, q string) string {
		t.Helper()
		if code, body := call(t, c, env.srv, "POST", "/api/search", jsonBody(t, map[string]any{"query": q})); code != 200 {
			t.Fatalf("%s: %d %v", q, code, body)
		}
		return log.last()
	}
	sql := search(viewer, "sourcetype=app:kv | stats count by order_id")
	if !strings.Contains(sql, "order") || !strings.Contains(sql, "'app:kv'") {
		t.Errorf("the extraction is not in the SQL:\n%s", sql)
	}
	if sql := search(viewer, "sourcetype=app:kv | stats count by card_tail"); strings.Contains(sql, "card=") {
		t.Errorf("a role's extraction reached another role:\n%s", sql)
	}
	if sql := search(env.admin, "sourcetype=app:kv | stats count by card_tail"); !strings.Contains(sql, "card=") {
		t.Errorf("the role's own search lacks it:\n%s", sql)
	}
	if _, err := xs.SetDisabled(secret.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	if sql := search(env.admin, "sourcetype=app:kv | stats count by card_tail"); strings.Contains(sql, "card=") {
		t.Errorf("a disabled extraction applied:\n%s", sql)
	}
}
