// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/textdiff"
	"github.com/Wimanaconda/logline/internal/vector"
)

// TestVectorFollowsTheCluster: two engines on one store, each with its
// own Vector files. With no record yet, b takes the documents as they
// are; once a has applied, an input saved on a stays pending on b until
// a applies it, and then b's files carry it, HEC token and all; a's own
// apply leaves a nothing to write, unless its files were rewritten under
// it.
func TestVectorFollowsTheCluster(t *testing.T) {
	data := t.TempDir()
	store, err := ingest.NewStore(data)
	if err != nil {
		t.Fatal(err)
	}
	bin, _ := fakeVector(t)
	ch := func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}
	node := func(name string) (*testEnv, string) {
		out := filepath.Join(data, name, "vector")
		env := newTest(t, ch, func(c *Config) {
			c.Store, c.Node = store, name
			c.Vector = &VectorSettings{Render: ingest.RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123", ClickHouseDatabase: "logline", ClickHouseUser: "default", DataDir: "/var/lib/vector", ConfigDir: out},
				Password: "pw", OutDir: out, Find: func() (*vector.Runner, error) { return &vector.Runner{Binary: bin}, nil }}
		})
		return env, out
	}
	a, outA := node("a")
	b, outB := node("b")
	ctx := context.Background()
	var seenB followSeen
	follow := func(want bool, what string) {
		t.Helper()
		applied, err := b.server.followVector(ctx, &seenB)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if applied != want {
			t.Fatalf("%s: applied %v, want %v", what, applied, want)
		}
	}

	// No record yet: b takes the documents as they are.
	if code, body := call(t, a.admin, a.srv, "POST", "/api/inputs", `{"id":"syslog","type":"syslog","port":5514,"enabled":true,"index":"os","sourcetype":"syslog"}`); code != 201 {
		t.Fatalf("create syslog: %d %v", code, body)
	}
	follow(true, "first tick")
	if _, err := os.Stat(filepath.Join(outB, "vector.yaml")); err != nil {
		t.Fatalf("b's first apply wrote nothing: %v", err)
	}
	follow(false, "nothing new")

	// a applies the same documents: recorded, and b has nothing to do.
	if code, body := call(t, a.admin, a.srv, "POST", "/api/vector/apply", ""); code != 200 {
		t.Fatalf("apply on a: %d %v", code, body)
	}
	if rec, _, ok, err := store.Applied(); err != nil || !ok || rec.Node != "a" {
		t.Fatalf("record after a's apply: %+v %v %v", rec, ok, err)
	}
	follow(false, "a applied what b already runs")

	// Saved on a, not applied: pending on b too.
	if code, body := call(t, a.admin, a.srv, "POST", "/api/inputs", `{"id":"hec","type":"hec","port":8088,"enabled":true}`); code != 201 {
		t.Fatalf("create hec: %d %v", code, body)
	}
	follow(false, "saved on a and not applied")
	if _, diff, secrets, err := b.server.vectorPlan(); err != nil || !(secrets || textdiff.Changed(diff)) {
		t.Fatalf("b should still be pending: %v %v", err, secrets)
	}

	// Applied on a: b follows within a tick, HEC token and all.
	if code, body := call(t, a.admin, a.srv, "POST", "/api/vector/apply", ""); code != 200 {
		t.Fatalf("second apply on a: %d %v", code, body)
	}
	follow(true, "after a applied")
	for _, out := range []string{outA, outB} {
		secrets, err := os.ReadFile(filepath.Join(out, ingest.SecretsFileName))
		if err != nil || !strings.Contains(string(secrets), "hec_hec_default") {
			t.Errorf("%s: secrets without the HEC token: %v %s", out, err, secrets)
		}
	}
	// The same inputs on both; the paths are each node's own.
	yamlA, _ := os.ReadFile(filepath.Join(outA, "vector.yaml"))
	yamlB, _ := os.ReadFile(filepath.Join(outB, "vector.yaml"))
	if !strings.Contains(string(yamlB), "in_hec") || strings.Count(string(yamlA), "in_") != strings.Count(string(yamlB), "in_") {
		t.Error("b does not run the inputs a applied")
	}
	follow(false, "in step")

	// a's own apply leaves nothing for a to do: its files are what it
	// would render.
	var seenA followSeen
	if applied, err := a.server.followVector(ctx, &seenA); err != nil || applied {
		t.Fatalf("a following its own apply: %v %v", applied, err)
	}
	// Until something else rewrites them (the installer's render on an
	// upgrade, #270): a's first tick after that puts its own render back.
	if err := os.WriteFile(filepath.Join(outA, "vector.yaml"), []byte(strings.Replace(string(yamlA), `table: "events"`, `table: "elsewhere"`, 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	seenA = followSeen{}
	if applied, err := a.server.followVector(ctx, &seenA); err != nil || !applied {
		t.Fatalf("a with its files rewritten under it: applied %v, %v", applied, err)
	}
	if again, _ := os.ReadFile(filepath.Join(outA, "vector.yaml")); string(again) != string(yamlA) {
		t.Error("a did not put its own render back")
	}
	if applied, err := a.server.followVector(ctx, &seenA); err != nil || applied {
		t.Fatalf("a in step again: %v %v", applied, err)
	}
}

// TestVectorFollowsTheFirewall: rules for a Vector input saved after an
// apply stay pending on every node until the next apply, which records
// them, and then reach the other node; a change to the UI's own rules,
// which renders nothing for Vector, does not hold the followers back.
func TestVectorFollowsTheFirewall(t *testing.T) {
	data := t.TempDir()
	store, err := ingest.NewStore(data)
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.OpenFiles(data)
	if err != nil {
		t.Fatal(err)
	}
	bin, _ := fakeVector(t)
	ch := func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}
	node := func(name string) (*testEnv, string) {
		out := filepath.Join(data, name, "vector")
		env := newTest(t, ch, func(c *Config) {
			c.Store, c.Node = store, name
			c.Vector = &VectorSettings{Render: ingest.RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123", ClickHouseDatabase: "logline", ClickHouseUser: "default", DataDir: "/var/lib/vector", ConfigDir: out},
				Password: "pw", OutDir: out, Find: func() (*vector.Runner, error) { return &vector.Runner{Binary: bin}, nil }}
		})
		return env, out
	}
	a, _ := node("a")
	b, outB := node("b")
	ctx := context.Background()
	var seenB followSeen
	follow := func(want bool, what string) {
		t.Helper()
		applied, err := b.server.followVector(ctx, &seenB)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if applied != want {
			t.Fatalf("%s: applied %v, want %v", what, applied, want)
		}
	}
	apply := func() {
		t.Helper()
		if code, body := call(t, a.admin, a.srv, "POST", "/api/vector/apply", ""); code != 200 {
			t.Fatalf("apply on a: %d %v", code, body)
		}
	}
	rules := func(fn func(map[string]firewall.Scope)) {
		t.Helper()
		if _, _, err := firewall.Update(st, "admin", time.Now, func(s map[string]firewall.Scope) error { fn(s); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if code, body := call(t, a.admin, a.srv, "POST", "/api/inputs", `{"id":"syslog","type":"syslog","port":5514,"enabled":true,"index":"os"}`); code != 201 {
		t.Fatalf("create syslog: %d %v", code, body)
	}
	apply()
	follow(true, "the first apply")
	if rec, _, _, _ := store.Applied(); rec.FirewallRules != ingest.NoRules || rec.Firewall != "" {
		t.Fatalf("a record with no rules: %+v", rec)
	}

	rules(func(s map[string]firewall.Scope) {
		s["input:syslog"] = firewall.Scope{Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "203.0.113.0/24"}}}
	})
	follow(false, "rules saved and not applied")
	if _, diff, _, err := b.server.vectorPlan(); err != nil || !textdiff.Changed(diff) {
		t.Fatalf("b should show the rules pending: %v", err)
	}
	if y, _ := os.ReadFile(filepath.Join(outB, "vector.yaml")); strings.Contains(string(y), "fw_syslog") {
		t.Fatal("b took rules nobody applied")
	}

	apply()
	rec, _, _, _ := store.Applied()
	if rec.Firewall == "" || rec.FirewallRules == ingest.NoRules || rec.FirewallRules == "" {
		t.Fatalf("the record names the rules: %+v", rec)
	}
	follow(true, "after a applied the rules")
	if y, _ := os.ReadFile(filepath.Join(outB, "vector.yaml")); !strings.Contains(string(y), "fw_syslog") || !strings.Contains(string(y), "203.0.113.0/24") {
		t.Fatalf("b does not run the rules:\n%s", y)
	}

	// The UI's rules: a new document version, nothing new for Vector.
	rules(func(s map[string]firewall.Scope) {
		s[firewall.ScopeUI] = firewall.Scope{Mode: firewall.Monitor, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}}
	})
	follow(false, "a change to ui only")
	if code, body := call(t, a.admin, a.srv, "POST", "/api/inputs", `{"id":"more","type":"udp","port":5600,"enabled":true}`); code != 201 {
		t.Fatalf("create more: %d %v", code, body)
	}
	apply()
	follow(true, "an input applied after a change to ui")
}
