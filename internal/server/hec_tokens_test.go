// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/vector"
)

// A HEC input's tokens through the API: made with a secret answered
// once, listed without it and with their counts, changed, and removed
// (never the last one); every change is audited without the secret.
func TestHECTokensAPI(t *testing.T) {
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if strings.Contains(string(q), "hec_token") {
			io.WriteString(w, "[\"t\",\"a\",\"b\",\"c\"]\n[\"String\",\"UInt64\",\"UInt64\",\"DateTime64(3, 'UTC')\"]\n[\"team-a\",\"7\",\"40\",\"2026-11-08 01:00:00.000\"]\n")
			return
		}
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(c.Store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
	})
	code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"hec","type":"hec","port":8088,"enabled":true}`)
	if code != 201 || body["token"] == nil {
		t.Fatalf("create: %d %v", code, body)
	}
	defaultSecret := body["token"].(string)

	code, body = call(t, env.admin, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"team-a","index":"team","sourcetype":"app","indexes":["team","main"],"ttl_hours":24}`)
	if code != 201 || body["secret"] == nil || body["pending"] != true {
		t.Fatalf("add token: %d %v", code, body)
	}
	secret := body["secret"].(string)
	tok := body["token"].(map[string]any)
	if tok["name"] != "team-a" || tok["index"] != "team" || tok["enabled"] != true || tok["expires"] == nil || tok["secret"] != nil {
		t.Errorf("answered token: %v", tok)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"team-a"}`); code != 400 {
		t.Errorf("duplicate: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"Team A"}`); code != 400 {
		t.Errorf("bad name: %d %v", code, body)
	}

	code, body = call(t, env.admin, env.srv, "GET", "/api/inputs/hec/tokens?state=1", "")
	if code != 200 {
		t.Fatalf("list: %d %v", code, body)
	}
	list := body["tokens"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["name"] != "default" || list[1].(map[string]any)["name"] != "team-a" {
		t.Fatalf("list: %v", list)
	}
	a := list[1].(map[string]any)
	if a["events_1h"] != float64(7) || a["events_24h"] != float64(40) || a["last_seen"] == nil || a["secret"] != nil {
		t.Errorf("state: %v", a)
	}
	if s := fmt.Sprint(body); strings.Contains(s, secret) || strings.Contains(s, defaultSecret) {
		t.Error("the list holds a secret")
	}
	// The inputs list carries the tokens' names, never the secrets.
	code, body = call(t, env.admin, env.srv, "GET", "/api/inputs", "")
	if s := fmt.Sprint(body); code != 200 || !strings.Contains(s, "team-a") || strings.Contains(s, secret) {
		t.Errorf("inputs list: %d %s", code, s)
	}

	code, body = call(t, env.admin, env.srv, "PATCH", "/api/inputs/hec/tokens/team-a", `{"enabled":false,"host":"gw-1","expires":""}`)
	if code != 200 {
		t.Fatalf("patch: %d %v", code, body)
	}
	tok = body["token"].(map[string]any)
	if tok["enabled"] != false || tok["host"] != "gw-1" || tok["expires"] != nil || tok["index"] != "team" {
		t.Errorf("patched: %v", tok)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/inputs/hec/tokens/team-a", `{"index":"elsewhere"}`); code != 400 {
		t.Errorf("default index outside the allowed list: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "PATCH", "/api/inputs/hec/tokens/nope", `{}`); code != 404 {
		t.Errorf("unknown token: %d", code)
	}

	// An edit of the input keeps the tokens as they are.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/hec", `{"type":"hec","port":8089,"enabled":true,"tokens":[{"name":"smuggled","secret":"x"}]}`); code != 200 {
		t.Fatalf("edit: %d %v", code, body)
	}
	in, _ := store.Input("hec")
	if len(in.Tokens) != 2 || in.FindToken("smuggled") != nil || in.FindToken("team-a").Secret != secret || in.FindToken("default").Secret != defaultSecret {
		t.Errorf("tokens after an edit: %+v", in.Tokens)
	}

	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/inputs/hec/tokens/team-a", ""); code != 200 {
		t.Errorf("delete: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/inputs/hec/tokens/default", ""); code != 400 {
		t.Errorf("the last token went: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/inputs/hec/tokens/team-a", ""); code != 404 {
		t.Errorf("deleting again: %d", code)
	}

	// Not a HEC input, and not an admin.
	call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"t","type":"tcp","port":9000,"enabled":true}`)
	if code, body := call(t, env.admin, env.srv, "GET", "/api/inputs/t/tokens", ""); code != 400 {
		t.Errorf("tokens of a tcp input: %d %v", code, body)
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/inputs/hec/tokens", ""); code != 403 {
		t.Errorf("viewer: %d", code)
	}

	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	for _, want := range []string{"hec.token.create", "hec.token.update", "hec.token.delete"} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if strings.Contains(string(audit), secret) || strings.Contains(string(audit), defaultSecret) {
		t.Error("the audit log holds a secret")
	}
}
