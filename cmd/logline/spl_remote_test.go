// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
)

// TestRemoteSearch: --token sends the search to the engine's API with the
// token, trusting --ca or, on a loopback address, --insecure (D131-5).
func TestRemoteSearch(t *testing.T) {
	var got struct {
		auth  string
		query map[string]any
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.auth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&got.query)
		if r.URL.Path != "/api/search" {
			w.WriteHeader(404)
			return
		}
		if got.auth != "Bearer ll_test" {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]any{"error": "not signed in"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"columns": []string{"host", "count"}, "rows": []map[string]any{{"host": "web-1", "count": 3}}})
	}))
	defer srv.Close()

	run := func(args ...string) error {
		f := newSearchFlags("run")
		q, err := f.parse(append(args, "index=web | stats count by host"))
		if err != nil {
			t.Fatal(err)
		}
		return runRemote(f, q)
	}
	// The test server's certificate is not one the system trusts.
	if err := run("--token", "ll_test", "--url", srv.URL, "--format", "json"); err == nil || !strings.Contains(err.Error(), "--ca") {
		t.Errorf("an untrusted certificate: %v", err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644)
	if err := run("--token", "ll_test", "--url", srv.URL, "--ca", ca, "--format", "json", "--earliest", "-1h"); err != nil {
		t.Fatalf("with --ca: %v", err)
	}
	if got.auth != "Bearer ll_test" || got.query["query"] != "index=web | stats count by host" || got.query["earliest"] != "-1h" {
		t.Errorf("the request: %+v", got)
	}
	// The test server listens on 127.0.0.1: --insecure is allowed there.
	if err := run("--token", "ll_test", "--url", srv.URL, "--insecure", "--format", "csv"); err != nil {
		t.Errorf("--insecure on loopback: %v", err)
	}
	other := strings.Replace(srv.URL, "127.0.0.1", "logline.example.test", 1)
	if err := run("--token", "ll_test", "--url", other, "--insecure"); err == nil || !strings.Contains(err.Error(), "engine on this host") {
		t.Errorf("--insecure elsewhere: %v", err)
	}
	if err := run("--token", "ll_test", "--url", "http://logline.example.test"); err == nil || !strings.Contains(err.Error(), "over https") {
		t.Errorf("a token over http elsewhere: %v", err)
	}
	// A refused token says what the engine said.
	if err := run("--token", "ll_wrong", "--url", srv.URL, "--insecure"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a wrong token: %v", err)
	}
	// LOGLINE_TOKEN stands in for --token.
	t.Setenv("LOGLINE_TOKEN", "ll_test")
	f := newSearchFlags("run")
	if f.apiToken() != "ll_test" {
		t.Errorf("LOGLINE_TOKEN: %q", f.apiToken())
	}
}

// TestSearchAs: --as plans with that account's indexes.
func TestSearchAs(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_DATA", dir)
	t.Setenv("LOGLINE_STORE", "files")
	st, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("dana", "", auth.RoleUser, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetUserIndexes("dana", []string{"web"}); err != nil {
		t.Fatal(err)
	}
	f := newSearchFlags("plan")
	if _, err := f.parse([]string{"--as", "dana", "index=*"}); err != nil {
		t.Fatal(err)
	}
	idx, err := f.indexAccess()
	if err != nil || !slices.Equal(idx, []string{"web"}) {
		t.Errorf("dana's indexes: %v %v", idx, err)
	}
	f.as = "nobody"
	if _, err := f.indexAccess(); err == nil {
		t.Error("an unknown account was accepted")
	}
	f.as = ""
	if idx, _ := f.indexAccess(); !slices.Equal(idx, auth.EveryIndex()) {
		t.Errorf("without --as: %v", idx)
	}
}
