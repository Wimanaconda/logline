// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/signing/signingtest"
	"github.com/Wimanaconda/logline/internal/state"
)

// The library serves approved versions only (D279-1): its search passes
// through with each entry's state and review, an approved version's
// nine-line envelope installs with the review recorded on the installed
// app, and the library's 404 for a version an engine may not have is the
// error the page shows. A file from elsewhere is recorded as unreviewed.
func TestInstallFromLibrary(t *testing.T) {
	reviewed := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	var env apps.Envelope // signed once the server's own test key is in place
	lib := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/library/apps":
			if r.URL.Query().Get("q") != "acme" {
				http.Error(w, `{"error":"q did not pass through"}`, 400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"apps": []map[string]any{{
				"item": "acme-audit-x1y2z3", "name": "acme", "description": "Acme's audit log.", "publisher": "Ada", "official": false,
				"connects": []string{"acme"}, "stars": 0, "downloads": 3, "updated_at": "2026-11-16T08:00:00Z",
				"latest_version": 2, "state": "approved", "reviewed": "2026-11-16T08:00:00Z"}}})
		case r.URL.Path == "/api/library/apps/acme-audit-x1y2z3" && (r.URL.Query().Get("v") == "" || r.URL.Query().Get("v") == "2"):
			json.NewEncoder(w).Encode(env)
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"no such version of the app"}`))
		}
	}))
	defer lib.Close()
	var st state.Store
	e := newTest(t, lookupCH, func(c *Config) {
		var err error
		if st, err = state.OpenFiles(c.Root); err != nil {
			t.Fatal(err)
		}
		c.Store = ingest.NewStoreOn(st)
		sv, err := saved.OpenStore(st, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Apps = &apps.Manager{St: st, Sourcetypes: c.Store, Dashboards: dashboard.OpenStore(st), Searches: sv, Version: "1.1.0"}
		c.AppLibrary = lib.URL
	})
	// The fake library re-encodes the envelope, which compacts the app's
	// bytes, so they are signed compact; the real one splices the text in
	// as published and the engine hashes it as it sits there.
	_, priv := signingtest.Keys(t)
	var compact bytes.Buffer
	json.Compact(&compact, []byte(testConnectorApp))
	env = apps.Sign(compact.Bytes(), apps.Meta{Publisher: "Ada", Item: "acme-audit-x1y2z3", Version: 2, Signed: time.Now(), Reviewed: &reviewed}, priv)
	first := func(body map[string]any, key string) map[string]any {
		t.Helper()
		list, _ := body[key].([]any)
		if len(list) == 0 {
			t.Fatalf("no %s in %v", key, body)
		}
		return list[0].(map[string]any)
	}
	source := func(body map[string]any) map[string]any {
		t.Helper()
		s, _ := body["source"].(map[string]any)
		if s == nil {
			t.Fatalf("no source in %v", body)
		}
		return s
	}

	// The search: the library's entries as they came, state and review included.
	code, body := call(t, e.admin, e.srv, "GET", "/api/apps/library?q=acme", "")
	if code != 200 {
		t.Fatalf("library: %d %v", code, body)
	}
	if it := first(body, "apps"); it["state"] != "approved" || it["reviewed"] != "2026-11-16T08:00:00Z" || it["latest_version"] != float64(2) {
		t.Errorf("entry: %v", it)
	}

	// The dry run says what the install would record: the review's time and the reviewer.
	code, body = call(t, e.admin, e.srv, "POST", "/api/apps/install", `{"library":"acme-audit-x1y2z3","dry_run":true}`)
	if code != 200 {
		t.Fatalf("dry run: %d %v", code, body)
	}
	if s := source(body); s["kind"] != "library" || s["publisher"] != "Ada" || s["library"] != float64(2) || s["reviewed"] != "2026-11-16T08:00:00Z" || s["reviewer"] != "staff" {
		t.Errorf("dry-run source: %v", s)
	}
	if code, body = call(t, e.admin, e.srv, "POST", "/api/apps/install", `{"library":"acme-audit-x1y2z3"}`); code != 200 {
		t.Fatalf("install: %d %v", code, body)
	}
	code, body = call(t, e.admin, e.srv, "GET", "/api/apps", "")
	if code != 200 {
		t.Fatalf("apps: %d %v", code, body)
	}
	if s := source(first(body, "installed")); s["reviewed"] != "2026-11-16T08:00:00Z" || s["reviewer"] != "staff" {
		t.Errorf("installed source: %v", s)
	}

	// A version the library does not serve, whatever the reason, is its 404.
	if code, body = call(t, e.admin, e.srv, "POST", "/api/apps/install", `{"library":"acme-audit-x1y2z3","version":3}`); code != 400 || !strings.Contains(body["error"].(string), "no such version of the app") {
		t.Errorf("unserved version: %d %v", code, body)
	}

	// A file from elsewhere: refused without the word, then recorded as unreviewed.
	doc := map[string]any{"document": json.RawMessage(strings.Replace(testConnectorApp, `"version": "1.0.0"`, `"version": "1.1.0"`, 1))}
	b, _ := json.Marshal(doc)
	if code, body = call(t, e.admin, e.srv, "POST", "/api/apps/install", string(b)); code != 400 || !strings.Contains(body["error"].(string), "nobody reviewed it") {
		t.Errorf("unsigned file: %d %v", code, body)
	}
	doc["unsigned"] = true
	doc["dry_run"] = true
	b, _ = json.Marshal(doc)
	if code, body = call(t, e.admin, e.srv, "POST", "/api/apps/install", string(b)); code != 200 {
		t.Fatalf("file dry run: %d %v", code, body)
	}
	if s := source(body); s["kind"] != "file" || s["publisher"] != "Tests" || s["reviewed"] != nil || s["reviewer"] != nil {
		t.Errorf("file source: %v", s)
	}
}
