// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/spl"
)

// TestLookupDefinition: a definition is set with or without new contents,
// checked against the fields, kept across a replace that still fits it,
// and cleared with null.
func TestLookupDefinition(t *testing.T) {
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	pat := env.account(t, "pat", auth.RolePower)
	viewer := env.login(t, "viewer", testPassword)
	csv := `"csv":"net,zone,since\n10.0.0.0/8,lan,1700000000\n"`
	code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nets", `{`+csv+`,"definition":{"match_type":{"net":"cidr"},"max_matches":3,"min_matches":1,"default_match":"none"}}`)
	if code != 201 {
		t.Fatalf("upload with a definition: %d %v", code, body)
	}
	def := body["lookup"].(map[string]any)["definition"].(map[string]any)
	if fmt.Sprint(def["match_type"]) != "map[net:CIDR]" || def["max_matches"] != float64(3) || def["default_match"] != "none" {
		t.Errorf("definition: %v", def)
	}
	// A search resolves the lookup with its definition, which keeps a
	// CIDR lookup out of the SQL join.
	ref, err := lookupResolver{s: env.server, ctx: context.Background()}.Resolve("nets")
	if err != nil || ref.Def == nil || ref.Def.Match["net"] != lookup.MatchCIDR {
		t.Errorf("resolved without the definition: %+v %v", ref, err)
	}
	if code, body := call(t, viewer, env.srv, "PUT", "/api/lookups/nets", `{"definition":null}`); code != 403 {
		t.Errorf("viewer: %d %v", code, body)
	}
	for _, bad := range []string{
		`{"definition":{"match_type":{"nope":"WILDCARD"}}}`,
		`{"definition":{"match_type":{"net":"FUZZY"}}}`,
		`{"definition":{"max_matches":5000}}`,
		`{"definition":{"min_matches":2}}`,
		`{"definition":{"time_format":"%s"}}`,
		`{"definition":{"time_field":"since","min_offset_secs":10,"max_offset_secs":5}}`,
		`{"definition":{"surprise":true}}`,
	} {
		if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nets", bad); code != 400 || body["kind"] != "invalid" {
			t.Errorf("%s: %d %v", bad, code, body)
		}
	}
	// A replace whose fields still fit keeps the definition; one that
	// drops a field the definition names is refused.
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nets", `{"csv":"net,zone,since,owner\n10.0.0.0/8,lan,1,ops\n"}`); code != 200 || body["lookup"].(map[string]any)["definition"] == nil {
		t.Errorf("replace that fits: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nets", `{"csv":"zone\nlan\n"}`); code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "definition") {
		t.Errorf("replace that does not fit: %d %v", code, body)
	}
	code, body = call(t, pat, env.srv, "PUT", "/api/lookups/nets", `{"definition":{"time_field":"since","max_offset_secs":3600}}`)
	if code != 200 || body["lookup"].(map[string]any)["definition"].(map[string]any)["time_field"] != "since" {
		t.Errorf("definition alone: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nets", `{"definition":null}`); code != 200 || body["lookup"].(map[string]any)["definition"] != nil {
		t.Errorf("cleared: %d %v", code, body)
	}
}

// TestOutputLookupOptions: append adds rows and fields, max caps them,
// and the empty cases follow create_empty and override_if_empty.
func TestOutputLookupOptions(t *testing.T) {
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	s, ctx := env.server, context.Background()
	write := func(cmd string, cols []string, rows ...exec.Row) (bool, error) {
		t.Helper()
		p, err := spl.Parse("x | " + cmd)
		if err != nil {
			t.Fatal(err)
		}
		out := p.Commands[1].(*spl.OutputlookupCmd)
		_, wrote, err := s.writeOutputLookup(ctx, out.Table, out, cols, rows, "pat")
		return wrote, err
	}
	contents := func(name string) string {
		t.Helper()
		data, err := s.cfg.Lookups.Bytes(name)
		if err != nil {
			return "missing"
		}
		return strings.TrimSpace(string(data))
	}
	if wrote, err := write("outputlookup max=2 seen", []string{"user"}, exec.Row{"user": "a"}, exec.Row{"user": "b"}, exec.Row{"user": "c"}); !wrote || err != nil || contents("seen") != "user\na\nb" {
		t.Errorf("max: %v %v %q", wrote, err, contents("seen"))
	}
	if _, err := write("outputlookup append=true seen", []string{"user", "src"}, exec.Row{"user": "d", "src": "10.0.0.9"}); err != nil || contents("seen") != "user,src\na,\nb,\nd,10.0.0.9" {
		t.Errorf("append: %v %q", err, contents("seen"))
	}
	if wrote, _ := write("outputlookup override_if_empty=false seen", []string{"user"}); wrote || contents("seen") == "user" {
		t.Errorf("override_if_empty=false emptied it: %q", contents("seen"))
	}
	if wrote, _ := write("outputlookup append=true seen", []string{"user"}); wrote {
		t.Error("append with no results wrote")
	}
	if wrote, err := write("outputlookup seen", nil); !wrote || err != nil || contents("seen") != "user,src" {
		t.Errorf("empty replace keeps the fields: %v %v %q", wrote, err, contents("seen"))
	}
	if wrote, _ := write("outputlookup create_empty=false fresh", []string{"user"}); wrote || contents("fresh") != "missing" {
		t.Errorf("create_empty=false made it: %q", contents("fresh"))
	}
	if wrote, err := write("outputlookup fresh", []string{"user"}); !wrote || err != nil || contents("fresh") != "user" {
		t.Errorf("create_empty: %v %v %q", wrote, err, contents("fresh"))
	}
}
