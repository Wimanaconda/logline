// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestEgressMigrateKeepsLoopback: the first start of 1.6.0 keeps a chat
// destination configured before it on loopback working, as an internal
// service at its host and port marked kept, audited and on Health; one
// on this deployment's own port stays refused and is named; the change
// is made once, and a destination added after it meets the rule
// (D416-15).
func TestEgressMigrateKeepsLoopback(t *testing.T) {
	m := &egress.Manager{Getenv: func(string) string { return "" }}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		store := egress.OpenStore(st, secrets.Generate())
		if err := m.Use(store); err != nil {
			t.Fatal(err)
		}
		m.SetProtectedPorts(func() egress.Ports { return egress.Ports{Local: []int{8123}} })
		dests := destinations.Open(st, nil)
		for _, d := range []destinations.Destination{
			{Name: "relay", Type: destinations.TypeChat, URL: "http://127.0.0.1:9999/hook", Format: "text"},
			{Name: "engine", Type: destinations.TypeChat, URL: "http://127.0.0.1:8123/hook", Format: "text"},
			{Name: "public", Type: destinations.TypeChat, URL: "https://chat.example.com/hook", Format: "text"},
		} {
			if _, err := dests.Create(d, "admin"); err != nil {
				t.Fatal(err)
			}
		}
		c.Egress, c.EgressManager, c.Destinations = store, m, dests
	})
	set := m.Settings()
	if done, err := env.server.cfg.Egress.Migrated(egress.MigrationLoopbackKept); err != nil || !done || !slices.Equal(set.Policy.Kept, []string{"127.0.0.1:9999"}) || len(set.Policy.Internal) != 1 ||
		!strings.HasPrefix(set.Policy.Internal[0].Note, egress.KeptNote) {
		t.Fatalf("after the first start: %+v", set.Policy)
	}
	if v := m.Judge(context.Background(), egress.PurposeDestinations, "127.0.0.1:9999", false); v.Result != "allowed" || !v.Internal {
		t.Fatalf("the kept destination: %+v", v)
	}
	if v := m.Judge(context.Background(), egress.PurposeDestinations, "127.0.0.1:9998", false); v.Result != "refused" {
		t.Fatalf("another loopback port: %+v", v)
	}
	audit := readAll(t, env.dir, "audit")
	if !strings.Contains(audit, `"egress.migrate"`) || !strings.Contains(audit, "127.0.0.1:9999") || !strings.Contains(audit, "own-port") {
		t.Fatalf("audit: %s", audit)
	}
	c, ok := env.server.policyCheck(context.Background())
	if !ok || c.Status != health.Warn || !strings.Contains(c.Message, `"engine" at 127.0.0.1:8123 (own-port)`) || strings.Contains(c.Message, "relay") {
		t.Fatalf("health: %+v", c)
	}

	// Once: a destination on loopback added afterwards is not kept by a
	// second start.
	if _, err := env.server.cfg.Destinations.Create(destinations.Destination{Name: "later", Type: destinations.TypeChat, URL: "http://127.0.0.1:7777/hook", Format: "text"}, "admin"); err != nil {
		t.Fatal(err)
	}
	env.server.migrateEgress()
	if got := m.Settings().Policy; len(got.Internal) != 1 {
		t.Fatalf("a second start kept more: %+v", got)
	}
}
