// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// casesStub implements the support-cases contract for the handlers:
// it records the fields and the bundle of the last request, answers 201
// with an id, a link and a claim code, or the refusal it is set to.
type casesStub struct {
	mu      sync.Mutex
	status  int
	message string
	lose    bool // drop the uploaded bytes, so complete answers 409
	calls   int
	fields  map[string]any // step one's body
	bundle  int            // the bytes uploaded
	done    bool           // step three succeeded
	ua      string
}

func (c *casesStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ua = r.Header.Get("User-Agent")
	switch {
	case r.Method == "POST" && r.URL.Path == "/cases":
		c.calls++
		c.fields = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&c.fields)
		c.bundle, c.done = 0, false
		if c.status != 0 {
			w.WriteHeader(c.status)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": c.message})
			return
		}
		id := fmt.Sprintf("SC-%04d", c.calls)
		out := map[string]any{"id": id, "url": "https://logline.cloud/account/support/" + id}
		out["claim"] = "CLAIMCODE123"
		if c.fields["bundle_bytes"] != nil {
			out["upload"] = map[string]any{"url": "http://" + r.Host + "/upload/" + id, "method": "PUT", "headers": map[string]string{"Content-Type": "application/gzip"}}
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/upload/"):
		b, _ := io.ReadAll(r.Body)
		if !c.lose {
			c.bundle = len(b)
		}
	case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/complete"):
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if c.bundle == 0 || float64(c.bundle) != body["bundle_bytes"] {
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "the bundle is missing or its size differs"})
			return
		}
		c.done = true
		id := fmt.Sprintf("SC-%04d", c.calls)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "url": "https://logline.cloud/account/support/" + id})
	default:
		w.WriteHeader(404)
	}
}

func (c *casesStub) last() (map[string]any, int, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fields, c.bundle, c.ua
}

// TestSupportAPI: the About page's endpoints on a development host (no
// helper: the engine builds the bundle itself): prepare lists the files
// with their sizes, a text file reads back, a missing one is 404, send
// posts the case with the parts and the archive (no license and no host
// fingerprint since 1.9.0) and answers its claim code, drops the bundle, and audits the id, kind, parts and bytes
// and never the text; a viewer gets 403 everywhere; the service's
// refusals come through with their messages; an expired token is gone.
func TestSupportAPI(t *testing.T) {
	stub := &casesStub{}
	svc := httptest.NewServer(stub)
	defer svc.Close()
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[3]\n")
	}, func(c *Config) { c.SupportServer = svc.URL + "/cases" })
	viewer := env.login(t, "viewer", testPassword)

	for _, call := range []struct{ method, path string }{{"POST", "/api/support/prepare"}, {"GET", "/api/support/bundle/x/file?name=a"}, {"POST", "/api/support/send"}, {"GET", "/api/support/cases"}} {
		if code, _ := call2(t, viewer, env.srv, call.method, call.path, "{}"); code != 403 {
			t.Errorf("a viewer on %s %s: %d", call.method, call.path, code)
		}
	}

	// Prepare: a bad window or part is refused before anything is built.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/support/prepare", `{"since":"soon"}`); code != 400 || !strings.Contains(body["error"].(string), "since") {
		t.Fatalf("bad since: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/support/prepare", `{"parts":["journal"]}`); code != 400 {
		t.Fatal("bad part accepted")
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/support/prepare", `{"since":"6h","parts":["doctor","logs"]}`)
	if code != 200 || body["token"] == "" {
		t.Fatalf("prepare: %d %v", code, body)
	}
	token := body["token"].(string)
	man := body["manifest"].(map[string]any)
	files := man["files"].([]any)
	names := map[string]float64{}
	for _, f := range files {
		m := f.(map[string]any)
		names[m["name"].(string)] = m["size"].(float64)
	}
	if names["doctor.json"] == 0 || names["facts.json"] == 0 || names["bundle.json"] == 0 {
		t.Fatalf("manifest files: %v", names)
	}
	if _, has := names["config/engine.env"]; has {
		t.Fatal("the config part was left out and is in the manifest")
	}
	if man["since"] != "6h0m0s" || man["redaction"] == "" || man["bytes"].(float64) <= 0 {
		t.Fatalf("manifest: %v", man)
	}
	path := env.server.support.bundles[token].res.Path
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}

	// The preview: a text file by name through the token.
	res := getFile(t, env.admin, env.srv.URL+"/api/support/bundle/"+token+"/file?name=doctor.json")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("file: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	text, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(text), `"name"`) {
		t.Fatalf("doctor.json: %q", text)
	}
	if res := getFile(t, env.admin, env.srv.URL+"/api/support/bundle/"+token+"/file?name=nope.txt"); res.StatusCode != 404 {
		t.Fatalf("a missing file: %d", res.StatusCode)
	}
	if res := getFile(t, env.admin, env.srv.URL+"/api/support/bundle/deadbeef/file?name=doctor.json"); res.StatusCode != 404 {
		t.Fatalf("a bad token: %d", res.StatusCode)
	}

	// Send: refused here before the service when the subject is missing.
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"token": token, "kind": "bundle", "subject": "", "text": "x"}))
	if code != 400 || stub.calls != 0 {
		t.Fatalf("no subject: %d %v, %d calls", code, body, stub.calls)
	}
	// The case goes out with the bundle, no license and no host
	// fingerprint, and the claim code comes back.
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"token": token, "kind": "bundle", "subject": "Vector restarts", "text": "Every hour since Tuesday."}))
	if code != 200 || body["id"] != "SC-0001" || body["claim"] != "CLAIMCODE123" || body["claim_sentence"] == "" {
		t.Fatalf("send: %d %v", code, body)
	}
	fields, size, ua := stub.last()
	parts, _ := fields["parts"].([]any)
	if fields["kind"] != "bundle" || fields["subject"] != "Vector restarts" || fields["text"] != "Every hour since Tuesday." || len(parts) != 2 || parts[0] != "doctor" || fields["version"] != "test" || fields["bundle_bytes"] != man["bytes"] {
		t.Fatalf("fields: %v", fields)
	}
	for _, f := range []string{"license", "host"} {
		if _, has := fields[f]; has {
			t.Fatalf("the case carries %s", f)
		}
	}
	if size <= 0 || float64(size) != man["bytes"].(float64) || ua != "logline/test" || !stub.done {
		t.Fatalf("bundle %d bytes (manifest %v), User-Agent %q, completed %v", size, man["bytes"], ua, stub.done)
	}
	// The bundle is gone with its token.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the archive stays after the send: %v", err)
	}
	if res := getFile(t, env.admin, env.srv.URL+"/api/support/bundle/"+token+"/file?name=doctor.json"); res.StatusCode != 404 {
		t.Fatalf("the token after the send: %d", res.StatusCode)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"token": token, "kind": "bundle", "subject": "again", "text": "x"})); code != 404 {
		t.Fatalf("sending a spent token: %d", code)
	}

	// A message, no bundle: a claim code too.
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"kind": "message", "subject": "Hello", "text": "A question about retention."}))
	if code != 200 || body["id"] != "SC-0002" || body["claim"] != "CLAIMCODE123" {
		t.Fatalf("message: %d %v", code, body)
	}
	fields, size, _ = stub.last()
	if _, has := fields["license"]; has || size != 0 || fields["kind"] != "message" {
		t.Fatalf("message fields: %v %d", fields, size)
	}
	if _, has := fields["parts"]; has {
		t.Fatal("a message sent parts")
	}
	if _, has := fields["bundle_bytes"]; has {
		t.Fatal("a message sent bundle_bytes")
	}
	// A bug report with the default parts attached.
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/prepare", `{"since":"24h"}`)
	if code != 200 {
		t.Fatalf("prepare: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"token": body["token"], "kind": "bug", "subject": "Panic answering GET /api/x", "text": "Logline bug report\nrequest_id: abc"}))
	if code != 200 {
		t.Fatalf("bug: %d %v", code, body)
	}
	if fields, size, _ := stub.last(); fields["kind"] != "bug" || len(fields["parts"].([]any)) != 4 || size <= 0 || !stub.done {
		t.Fatalf("bug fields: %v %d", fields, size)
	}

	// An upload that does not reach storage: the case is open, the
	// answer is a 409 that names it, and the bundle is gone either way.
	stub.mu.Lock()
	stub.lose = true
	stub.mu.Unlock()
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/prepare", `{"since":"1h","parts":["doctor"]}`)
	if code != 200 {
		t.Fatalf("prepare: %d %v", code, body)
	}
	lostTok := body["token"].(string)
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"token": lostTok, "kind": "bundle", "subject": "Lost", "text": "x"}))
	if code != 409 || body["id"] != "SC-0004" || body["url"] == "" || !strings.Contains(body["error"].(string), "size differs") || body["kind"] != "upload" {
		t.Fatalf("lost upload: %d %v", code, body)
	}
	stub.mu.Lock()
	stub.lose = false
	stub.mu.Unlock()
	if _, ok := env.server.lookupBundle(lostTok); ok {
		t.Fatal("the bundle stays after a failed upload")
	}

	// The service's refusals, with its words; a 500 is a 502 here.
	for _, c := range []struct{ status, want int }{{400, 400}, {413, 413}, {429, 429}, {500, 502}} {
		stub.mu.Lock()
		stub.status, stub.message = c.status, "the service says no"
		stub.mu.Unlock()
		code, body := call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"kind": "message", "subject": "x", "text": "y"}))
		if code != c.want || body["error"] != "the service says no" {
			t.Errorf("%d: %d %v", c.status, code, body)
		}
	}
	stub.mu.Lock()
	stub.status = 0
	stub.mu.Unlock()
	// The service unreachable is a 502 too.
	svc.Close()
	if code, body := call(t, env.admin, env.srv, "POST", "/api/support/send", mustJSON(map[string]any{"kind": "message", "subject": "x", "text": "y"})); code != 502 || body["error"] == "" {
		t.Errorf("service down: %d %v", code, body)
	}

	// The sent list on the About page. There is no check-in since 1.9.0:
	// the fields it filled stay, saying so.
	code, body = call(t, env.admin, env.srv, "GET", "/api/support/cases", "")
	if code != 200 || body["licensed"] != true || body["mode"] != "licensed" || body["required"] != false || body["last_checkin"] != nil {
		t.Fatalf("cases: %d %v", code, body)
	}
	rows := body["cases"].([]any)
	if len(rows) != 4 { // four sends, one without its bundle
		t.Fatalf("rows: %v", rows)
	}
	first, second, third := rows[0].(map[string]any), rows[1].(map[string]any), rows[2].(map[string]any)
	if first["kind"] != "bundle" || first["id"] != "SC-0004" || first["bytes"] != nil {
		t.Fatalf("first row (the lost upload): %v", first)
	}
	if second["kind"] != "bug" || second["id"] != "SC-0003" || second["state"] != nil || second["actor"] != "admin" {
		t.Fatalf("second row: %v", second)
	}
	if third["id"] != "SC-0002" || third["kind"] != "message" || third["claim"] != "CLAIMCODE123" {
		t.Fatalf("third row: %v", third)
	}
	if changes, ok := body["changes"].([]any); !ok || len(changes) != 0 {
		t.Fatalf("changes: %v", body["changes"])
	}
	for _, r := range rows {
		if m := r.(map[string]any); m["id"] == "SC-0001" && m["claim"] != "CLAIMCODE123" {
			t.Fatalf("the case keeps its claim code: %v", m)
		}
	}

	// Every action is audited; the text and the subject are not in the
	// lines; the send carries the id, kind, parts and bytes.
	if lines := auditLines(t, env.dir, "support.prepare"); len(lines) < 2 || lines[len(lines)-1].Details["files"] == nil || lines[len(lines)-1].Details["bytes"] == nil {
		t.Errorf("support.prepare audit: %+v", lines)
	}
	sends := auditLines(t, env.dir, "support.send")
	oks := 0
	for _, l := range sends {
		raw, _ := json.Marshal(l)
		if strings.Contains(string(raw), "Every hour since Tuesday") || strings.Contains(string(raw), "Vector restarts") || strings.Contains(string(raw), "BEGIN LOGLINE") {
			t.Errorf("the audit line carries the text: %s", raw)
		}
		if l.OK {
			oks++
			if !strings.HasPrefix(l.Target, "SC-000") || l.Details["kind"] == nil || l.Actor != "admin" {
				t.Errorf("send audit: %+v", l)
			}
		}
	}
	if oks != 3 {
		t.Errorf("%d successful sends audited", oks)
	}
	var lostAudited bool
	for _, l := range sends {
		if !l.OK && l.Target == "SC-0004" {
			lostAudited = true
		}
	}
	if !lostAudited {
		t.Error("the failed upload is not audited under its case id")
	}
	var withBundle bool
	for _, l := range sends {
		if l.OK && l.Details["parts"] != nil && l.Details["bytes"] != nil {
			withBundle = true
		}
	}
	if !withBundle {
		t.Error("no send audit line carries parts and bytes")
	}

	// A prepared bundle expires after an hour.
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/prepare", `{"since":"1h","parts":["doctor"]}`)
	if code != 200 {
		t.Fatalf("prepare: %d %v", code, body)
	}
	tok := body["token"].(string)
	env.server.support.mu.Lock()
	env.server.support.bundles[tok].created = time.Now().Add(-2 * time.Hour)
	old := env.server.support.bundles[tok].res.Path
	env.server.support.mu.Unlock()
	if res := getFile(t, env.admin, env.srv.URL+"/api/support/bundle/"+tok+"/file?name=doctor.json"); res.StatusCode != 404 {
		t.Fatalf("an expired token: %d", res.StatusCode)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("the expired archive stays: %v", err)
	}
}

// getFile fetches a bundle file (or its refusal) as the browser would.
func getFile(t *testing.T, c *http.Client, url string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set(ClientHeader, "web")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// call2 is call for paths that are not JSON endpoints too.
func call2(t *testing.T, c *http.Client, srv *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	return call(t, c, srv, method, path, body)
}
