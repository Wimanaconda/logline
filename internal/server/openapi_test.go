// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// openAPIValue is what a client generated from the OpenAPI document, or
// a scanner driven by it, sends for a field: its example, else its
// default, else its first allowed value. ok is false when the document
// gives none, and the client is left to make one up.
func openAPIValue(field map[string]any) (any, bool) {
	if v, ok := field["example"]; ok {
		return v, true
	}
	if v, ok := field["default"]; ok {
		return v, true
	}
	if enum, ok := field["enum"].([]any); ok && len(enum) > 0 {
		return enum[0], true
	}
	if field["type"] == "boolean" {
		return false, true
	}
	return nil, false
}

// TestOpenAPIExamples holds the document to giving a value the engine
// accepts for every field of a job and every path parameter. The
// dynamic scan (docs/SECURITY-SCANNING.md) fills in the values the
// document leaves open with its own text: a time zone of its own was
// refused, so every job it submitted was a 400 and it never reached a
// search (#417).
func TestOpenAPIExamples(t *testing.T) {
	var doc struct {
		Paths      map[string]map[string]any `json:"paths"`
		Components struct {
			Parameters map[string]map[string]any `json:"parameters"`
			Schemas    map[string]struct {
				Properties map[string]map[string]any `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openAPIDoc, &doc); err != nil {
		t.Fatal(err)
	}
	for name, p := range doc.Components.Parameters {
		if p["in"] == "path" && p["example"] == nil {
			t.Errorf("parameter %s: a path parameter without an example", name)
		}
	}
	for path, item := range doc.Paths {
		params, _ := item["parameters"].([]any)
		for _, x := range params {
			if p, _ := x.(map[string]any); p["in"] == "path" && p["example"] == nil {
				t.Errorf("%s: the path parameter %v has no example", path, p["name"])
			}
		}
	}
	body := map[string]any{}
	for _, schema := range []string{"JobRequest", "JobSearchRequest"} {
		for name, field := range doc.Components.Schemas[schema].Properties {
			v, ok := openAPIValue(field)
			if !ok {
				t.Errorf("%s.%s: no example, default or allowed value", schema, name)
			}
			if schema == "JobRequest" {
				body[name] = v
			}
		}
	}
	if q, _ := doc.Components.Schemas["JobSearchRequest"].Properties["query"]["example"].(string); !strings.HasPrefix(q, "|") {
		t.Errorf("JobSearchRequest.query's example %q does not start with a pipe", q)
	}

	// The job those values make is one the engine takes.
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"host\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"web-1\",\"2\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if code, resp := call(t, viewer, env.srv, "POST", "/api/v1/jobs", string(b)); code != 202 && code != 200 {
		t.Fatalf("the document's job %s: %d %v", b, code, resp)
	}
}
