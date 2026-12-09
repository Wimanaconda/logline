// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"regexp"
	"testing"
)

// The editor's vocabulary comes from the engine: the parser's commands
// and options, the compiler's functions, behind a sign-in like /api/parse.
func TestVocabulary(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/spl/vocabulary", "")
	if code != 200 {
		t.Fatalf("vocabulary: %d %v", code, body)
	}
	has := func(key, want string) {
		t.Helper()
		list, _ := body[key].([]any)
		for _, x := range list {
			if x == want {
				return
			}
		}
		t.Errorf("%s: %q missing in %v", key, want, list)
	}
	has("commands", "stats")
	has("commands", "table")
	has("commands", "search")
	has("keywords", "by")
	has("functions", "coalesce")
	has("aggregations", "dc")
	opts, _ := body["options"].(map[string]any)
	span := false
	for _, o := range opts["timechart"].([]any) {
		span = span || o == "span"
	}
	if !span {
		t.Errorf("timechart options: %v", opts["timechart"])
	}
	if _, bogus := opts["table"]; bogus {
		t.Errorf("table has no options, got %v", opts["table"])
	}
	re, err := regexp.Compile(body["percentiles"].(string))
	if err != nil || !re.MatchString("p95") || re.MatchString("pct") {
		t.Errorf("percentiles pattern %q: %v", body["percentiles"], err)
	}
	// The viewer (readonly, may search) reads it too; nobody signed out.
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/spl/vocabulary", ""); code != 200 {
		t.Errorf("viewer: %d", code)
	}
	resp, err := http.Get(env.srv.URL + "/api/spl/vocabulary")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("signed out: %d", resp.StatusCode)
	}
}
