// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package ingest

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/vector"
)

// TestReservedIndexesThroughVector runs the tagging stage through the
// pinned Vector (#416): an event naming _audit under a token without a
// list lands in the default index with index_denied=_audit; a token
// listing _internal writes it; a body's "index" meets the same rule; a
// JSON input's sender cannot name one either. `vector vrl` has no HEC
// secret, so the token's hash stands in for get_secret's.
func TestReservedIndexesThroughVector(t *testing.T) {
	r, err := vector.Find()
	if err != nil {
		t.Skip(err)
	}
	now := time.Now().UTC()
	in := Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Index: "web", Tokens: []HECToken{
		{Name: "open", Enabled: true, Secret: "s-open", Created: now},
		{Name: "selfmon", Enabled: true, Secret: "s-self", Indexes: []string{"main", "_internal"}, Created: now},
		{Name: "dflt", Enabled: true, Secret: "s-dflt", Index: "apps", Created: now},
		{Name: "listed", Enabled: true, Secret: "s-listed", Indexes: []string{"web", "ops"}, Created: now},
		{Name: "listed-dflt", Enabled: true, Secret: "s-ld", Index: "ops", Indexes: []string{"web", "ops"}, Created: now},
	}}
	tokRe := regexp.MustCompile(`(?m)^tok = sha2\(.*\)$`)
	run := func(token string, events []map[string]any) []map[string]any {
		t.Helper()
		var hash string
		for _, tk := range in.Tokens {
			if tk.Name == token {
				hash = tk.Hash()
			}
		}
		prog := tokRe.ReplaceAllString(TagVRL(&in), `tok = "`+hash+`"`)
		if !strings.Contains(prog, `tok = "`+hash+`"`) {
			t.Fatalf("the token line was not replaced:\n%s", prog)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		out, err := r.RunVRL(ctx, prog, events)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	denied := func(ev map[string]any) any {
		f, _ := ev["fields"].(map[string]any)
		return f["index_denied"]
	}
	out := run("open", []map[string]any{
		{"message": "a", "splunk_index": "_audit"},
		{"message": "b", "splunk_index": "app"},
		{"message": "c", "index": "_internal", "user": "x"},
		{"message": "g", "splunk_index": "_staging"},
		{"message": "h", "index": "_staging"},
		{"message": "i", "splunk_index": "_metrics"},
	})
	if len(out) != 6 {
		t.Fatalf("events: %v", out)
	}
	if out[0]["index"] != "web" || denied(out[0]) != "_audit" {
		t.Errorf("_audit under a token without a list: %v", out[0])
	}
	if out[1]["index"] != "app" || denied(out[1]) != nil {
		t.Errorf("an ordinary index: %v", out[1])
	}
	if out[2]["index"] != "web" || denied(out[2]) != "_internal" {
		t.Errorf("a body's index: %v", out[2])
	}
	// An operator's own index starting with "_" is an ordinary one
	// (D416-18), named in the metadata or the body.
	if out[3]["index"] != "_staging" || denied(out[3]) != nil {
		t.Errorf("_staging under a token without a list: %v", out[3])
	}
	if out[4]["index"] != "_staging" || denied(out[4]) != nil {
		t.Errorf("a body's _staging: %v", out[4])
	}
	if out[5]["index"] != "web" || denied(out[5]) != "_metrics" {
		t.Errorf("_metrics under a token without a list: %v", out[5])
	}
	out = run("selfmon", []map[string]any{{"message": "d", "splunk_index": "_internal"}, {"message": "e", "splunk_index": "_audit"}})
	if out[0]["index"] != "_internal" || denied(out[0]) != nil {
		t.Errorf("a list naming _internal: %v", out[0])
	}
	if out[1]["index"] != "web" || denied(out[1]) != "_audit" {
		t.Errorf("a list not naming _audit: %v", out[1])
	}

	// A body's "index" (D416-10): where a token default or a metadata
	// index replaced it before, it still does, untouched; where it named
	// the index, it still does unless the token's rules refuse it.
	body := func(token, idx string, meta any) map[string]any {
		ev := map[string]any{"message": "x", "index": idx}
		if meta != nil {
			ev["splunk_index"] = meta
		}
		return run(token, []map[string]any{ev})[0]
	}
	for _, x := range []struct {
		token, idx string
		meta       any
		want       string
		denied     any
	}{
		{"dflt", "ops", nil, "apps", nil},            // the token's default, as before
		{"dflt", "_audit", nil, "apps", nil},         // the same: the body never named the index here
		{"open", "ops", nil, "ops", nil},             // as before
		{"open", "ops", "app", "app", nil},           // the metadata wins, as before
		{"listed", "ops", nil, "ops", nil},           // in the list, as before
		{"listed", "secrets", nil, "web", "secrets"}, // passed the list before; held to it now
		{"listed", "_internal", nil, "web", "_internal"},
		{"listed-dflt", "web", nil, "ops", nil}, // the token's default, as before
		{"selfmon", "_internal", nil, "_internal", nil},
	} {
		ev := body(x.token, x.idx, x.meta)
		if ev["index"] != x.want || denied(ev) != x.denied {
			t.Errorf("token %s, body index %s, metadata %v: %v", x.token, x.idx, x.meta, ev)
		}
	}

	js := Input{ID: "app-json", Type: InputTCP, Enabled: true, Port: 5515, Decoding: "json", Index: "app"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	got, err := r.RunVRL(ctx, TagVRL(&js), []map[string]any{{"message": "f", "index": "_audit", "host": "10.0.0.1"}, {"message": "g", "index": "ops", "host": "10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if got[0]["index"] != "app" || denied(got[0]) != "_audit" || got[1]["index"] != "ops" {
		t.Errorf("a JSON input: %v", got)
	}
}
