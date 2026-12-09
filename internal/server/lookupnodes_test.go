// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/lookup"
)

// TestLookupTablesOnEveryNode: a search that reads the shards joins each
// shard's own copy of a lookup's table, so the resolver checks (and
// pushes) the table on every data node; a node it cannot reach leaves the
// lookup to the engine.
func TestLookupTablesOnEveryNode(t *testing.T) {
	var mu sync.Mutex
	var statements []string
	fail := false
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body) // cannot fail: the test's own client
		mu.Lock()
		defer mu.Unlock()
		if fail {
			http.Error(w, "Code: 210. connection refused", http.StatusInternalServerError)
			return
		}
		statements = append(statements, string(body)+r.URL.RawQuery)
		lookupCH(w, r)
	}))
	defer remote.Close()
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	client, err := ch.Open(remote.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	p := &cluster.Picker{Local: cluster.Replica{Node: "a", Local: true, Client: env.server.cfg.Client},
		Open: func(n cluster.Node) (cluster.Replica, error) { return cluster.Replica{Client: client}, nil }}
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline"}
	for i, n := range []struct {
		name  string
		shard int
	}{{"a", 1}, {"b", 2}} {
		if err := m.Add(cluster.Node{Name: n.name, Addr: "10.0.0." + string(rune('1'+i)), Roles: cluster.FullNode, KeeperID: i + 1, Shard: n.shard}); err != nil {
			t.Fatal(err)
		}
	}
	p.SetMembership(m)
	env.server.cfg.Replicas = p
	env.server.cfg.Database = "logline"

	pat := env.admin
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"csv":"host,team\nweb-01,platform\n"}`); code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	ref, err := lookupResolver{s: env.server, ctx: context.Background(), shards: true}.Resolve("hosts")
	if err != nil || ref.Table != "lookup_hosts" {
		t.Fatalf("resolved: %+v %v", ref, err)
	}
	mu.Lock()
	pushed := strings.Contains(strings.Join(statements, "\n"), "CREATE TABLE")
	mu.Unlock()
	if !pushed {
		t.Errorf("the table was not pushed to the other data node: %q", statements)
	}
	// One host's search does not touch the others.
	mu.Lock()
	statements = nil
	mu.Unlock()
	if _, err := (lookupResolver{s: env.server, ctx: context.Background()}).Resolve("hosts"); err != nil {
		t.Fatal(err)
	}
	if len(statements) != 0 {
		t.Errorf("a search on one shard reached the other node: %q", statements)
	}
	// A delete drops the other node's copy too.
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/lookups/hosts", ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	mu.Lock()
	dropped := strings.Contains(strings.Join(statements, "\n"), "DROP TABLE IF EXISTS `logline`.`lookup_hosts`")
	mu.Unlock()
	if !dropped {
		t.Errorf("the other node's copy was not dropped: %q", statements)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"csv":"host,team\nweb-01,platform\n"}`); code != 201 {
		t.Fatalf("upload again: %d %v", code, body)
	}
	// A node that cannot be reached: the lookup runs in the engine.
	mu.Lock()
	fail = true
	mu.Unlock()
	ref, err = lookupResolver{s: env.server, ctx: context.Background(), shards: true}.Resolve("hosts")
	if err != nil || ref.Table != "" {
		t.Errorf("with a node down the lookup should run in the engine: %+v %v", ref, err)
	}
}
