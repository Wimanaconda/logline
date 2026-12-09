// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/selfmetrics"
	"github.com/Wimanaconda/logline/internal/vector"
)

// TestPlatformIndexesAreTheWriters: the platform's own indexes, which a
// sender may not write without naming them (D416-18), are exactly the
// ones the engine's writers use: the self-monitoring inputs, the
// samples, the index action, and the agents' own lines.
func TestPlatformIndexesAreTheWriters(t *testing.T) {
	writers := map[string]bool{selfmetrics.Index: true, saved.Index: true}
	writers[auth.IndexMetrics] = true
	for _, in := range install.SelfInputs(install.Paths{Root: t.TempDir()}) {
		writers[in.Index] = true
	}
	a := &deploy.Agent{ID: "ag1", Name: "web-01"}
	writers[deploy.StatusEvent(a, agent.CheckinRequest{}, nil, "", time.Now()).Index] = true
	var got []string
	for ix := range writers {
		got = append(got, ix)
	}
	slices.Sort(got)
	if !slices.Equal(got, ingest.PlatformIndexes) {
		t.Fatalf("the engine writes %v; ingest.PlatformIndexes is %v", got, ingest.PlatformIndexes)
	}
}

// TestReservedIndexesNeedSettingsWrite: inputs.write alone does not
// point an input or a token at a platform index (#416); with
// settings.write it does; what an input named before stays.
func TestReservedIndexesNeedSettingsWrite(t *testing.T) {
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(c.Store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
	})
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "ingester", Capabilities: []auth.Capability{auth.CapInputsRead, auth.CapInputsWrite}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	ing := env.account(t, "ivy", "ingester")

	if code, body := call(t, ing, env.srv, "POST", "/api/inputs", `{"id":"aud","type":"tcp","port":5600,"enabled":true,"index":"_audit"}`); code != 403 || !strings.Contains(body["error"].(string), "_audit") {
		t.Fatalf("an input to _audit with inputs.write: %d %v", code, body)
	}
	if code, body := call(t, ing, env.srv, "POST", "/api/inputs", `{"id":"hec","type":"hec","port":8088,"enabled":true,"index":"web"}`); code != 201 {
		t.Fatalf("an ordinary input: %d %v", code, body)
	}
	if code, body := call(t, ing, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"forge","indexes":["main","_internal"]}`); code != 403 {
		t.Fatalf("a token listing _internal with inputs.write: %d %v", code, body)
	}
	if code, body := call(t, ing, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"forge","index":"_audit"}`); code != 403 {
		t.Fatalf("a token defaulting to _audit with inputs.write: %d %v", code, body)
	}
	// The admin holds settings.write.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"selfmon","indexes":["_internal"]}`); code != 201 {
		t.Fatalf("an admin's token listing _internal: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/hec", `{"type":"hec","port":8088,"enabled":true,"index":"_internal"}`); code != 200 {
		t.Fatalf("an admin's input to _internal: %d %v", code, body)
	}
	// What it named before stays: another edit by inputs.write alone.
	if code, body := call(t, ing, env.srv, "PUT", "/api/inputs/hec", `{"type":"hec","port":8089,"enabled":true,"index":"_internal"}`); code != 200 {
		t.Fatalf("an edit that keeps _internal: %d %v", code, body)
	}
	if code, body := call(t, ing, env.srv, "PUT", "/api/inputs/hec", `{"type":"hec","port":8089,"enabled":true,"index":"_audit"}`); code != 403 {
		t.Fatalf("an edit to _audit: %d %v", code, body)
	}
	if code, body := call(t, ing, env.srv, "PATCH", "/api/inputs/hec/tokens/selfmon", `{"indexes":["_internal","_audit"]}`); code != 403 {
		t.Fatalf("a token edit adding _audit: %d %v", code, body)
	}
	// An operator's own index starting with "_" is an ordinary one
	// (D416-18); "_*" covers the platform's, so it is guarded.
	if code, body := call(t, ing, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"staging","index":"_staging","indexes":["_staging","main"]}`); code != 201 {
		t.Fatalf("a token for _staging with inputs.write: %d %v", code, body)
	}
	if code, body := call(t, ing, env.srv, "POST", "/api/inputs/hec/tokens", `{"name":"every","indexes":["main","_*"]}`); code != 403 {
		t.Fatalf("a token listing _* with inputs.write: %d %v", code, body)
	}
}
