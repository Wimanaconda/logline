// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// On a cluster whose events are split across shards, the engine's own
// figures (the search page's data sources and field list, the inputs'
// counts and Vector's errors, the HEC tokens' counts) read every shard
// through cluster(): a node's own events table holds its shard alone, so
// a node of shard 2 listed none of shard 1's indexes or fields. On one
// host they read the local table.
func TestFiguresReadEveryShard(t *testing.T) {
	var mu sync.Mutex
	var sqls []string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		sql := string(q)
		if strings.Contains(sql, "version()") {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		mu.Lock()
		sqls = append(sqls, sql)
		mu.Unlock()
		if strings.HasPrefix(sql, "SELECT count() FROM") {
			io.WriteString(w, "[\"count()\"]\n[\"UInt64\"]\n[\"0\"]\n")
			return
		}
		io.WriteString(w, "[\"x\"]\n[\"String\"]\n")
	})
	figures := func() []string {
		mu.Lock()
		sqls = nil
		mu.Unlock()
		if code, body := call(t, env.admin, env.srv, "GET", "/api/datasources?refresh=1", ""); code != 200 {
			t.Fatalf("datasources: %d %v", code, body)
		}
		if code, body := call(t, env.admin, env.srv, "GET", "/api/fields?index=web&refresh=1", ""); code != 200 {
			t.Fatalf("fields: %d %v", code, body)
		}
		if code, body := call(t, env.admin, env.srv, "GET", "/api/fields?index=web&field=status&refresh=1", ""); code != 200 {
			t.Fatalf("field values: %d %v", code, body)
		}
		if _, err := env.server.hecTokenState(context.Background(), "hec"); err != nil {
			t.Fatal(err)
		}
		if _, err := env.server.inputsState(context.Background(), []ingest.Input{{ID: "hec", Type: ingest.InputHEC, Port: 8088}}); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), sqls...)
	}
	const local, shards = "FROM `logline`.`events`", "FROM cluster('logline', `logline`.`events`)"
	got := figures()
	if len(got) != 9 {
		t.Fatalf("queries on one host: %d %q", len(got), got)
	}
	for _, sql := range got {
		if !strings.Contains(sql, local) || strings.Contains(sql, "cluster(") {
			t.Errorf("one host should read its own table: %s", sql)
		}
	}

	p := &cluster.Picker{Local: cluster.Replica{Node: "a", Local: true, Client: env.server.cfg.Client}}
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
	got = figures()
	if len(got) != 9 {
		t.Fatalf("queries on shards: %d %q", len(got), got)
	}
	for _, sql := range got {
		if !strings.Contains(sql, shards) || strings.Contains(sql, local) {
			t.Errorf("a node of a shard should read every shard: %s", sql)
		}
	}
}
