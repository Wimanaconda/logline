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

	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/retention"
)

// retentionCH is a ClickHouse that has an events table and remembers
// the TTL the ALTERs give it.
type retentionCH struct {
	mu     sync.Mutex
	ttl    string
	alters int
}

func (f *retentionCH) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	q := string(body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(q, "engine_full"):
		full := "MergeTree PARTITION BY toDate(_time) ORDER BY (index, sourcetype, _time)"
		if f.ttl != "" {
			full += " TTL " + f.ttl
		}
		io.WriteString(w, "[\"engine_full\"]\n[\"String\"]\n[\""+full+" SETTINGS index_granularity = 8192\"]\n")
	case strings.Contains(q, "system.mutations"):
		io.WriteString(w, "[\"count()\"]\n[\"UInt64\"]\n[\"0\"]\n")
	case strings.HasPrefix(q, "ALTER TABLE"):
		f.alters++
		if strings.Contains(q, "REMOVE TTL") {
			f.ttl = ""
		} else {
			_, after, _ := strings.Cut(q, "MODIFY TTL ")
			f.ttl = strings.ReplaceAll(strings.ReplaceAll(after, " DELETE", ""), "`", "")
		}
	default:
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.8\"]\n")
	}
}

// TestRetention: the policy is read and replaced through /api/retention,
// goes onto the table at once, is refused when malformed, and is the
// admin's alone.
func TestRetention(t *testing.T) {
	f := &retentionCH{}
	var rec *retention.Reconciler
	env := newTest(t, f.handler, func(c *Config) {
		store, err := retention.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		rec = retention.New(store, c.Client, "logline", logx.Discard())
		c.Retention = rec
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/retention", "")
	if code != 200 {
		t.Fatalf("get: %d %v", code, body)
	}
	policy := body["policy"].(map[string]any)
	if policy["default_days"].(float64) != 0 || policy["indexes"].(map[string]any)["_metrics"].(float64) != 30 || body["in_sync"] != false {
		t.Fatalf("seeded policy: %v", body)
	}

	code, body = call(t, env.admin, env.srv, "PUT", "/api/retention", `{"default_days":90,"indexes":{"_metrics":30,"web":7,"debug":0}}`)
	if code != 200 || body["applying"] != true || body["error"] != nil {
		t.Fatalf("put: %d %v", code, body)
	}
	// The engine applies it; Run is not started here, so Apply stands in.
	if _, err := rec.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/retention", "")
	if code != 200 || body["in_sync"] != true {
		t.Fatalf("get after apply: %d %v", code, body)
	}
	ttl, _ := body["table_ttl"].(string)
	for _, want := range []string{"toIntervalDay(7) WHERE index = 'web'", "toIntervalDay(30) WHERE index = '_metrics'", "toIntervalDay(90) WHERE index NOT IN ('_metrics', 'debug', 'web')"} {
		if !strings.Contains(ttl, want) {
			t.Errorf("table TTL %q lacks %q", ttl, want)
		}
	}
	if f.alters != 1 {
		t.Errorf("alters = %d", f.alters)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/retention", "")
	if code != 200 || body["in_sync"] != true || body["policy"].(map[string]any)["default_days"].(float64) != 90 {
		t.Fatalf("get after put: %d %v", code, body)
	}

	for _, bad := range []string{`{"default_days":-1}`, `{"indexes":{"Bad Name":7}}`, `{"indexes":{"web":99999}}`, `not json`} {
		if code, body = call(t, env.admin, env.srv, "PUT", "/api/retention", bad); code != 400 {
			t.Errorf("PUT %s: %d %v", bad, code, body)
		}
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, body = call(t, viewer, env.srv, "GET", "/api/retention", ""); code != 403 {
		t.Errorf("viewer get: %d %v", code, body)
	}
	if code, body = call(t, viewer, env.srv, "PUT", "/api/retention", `{"default_days":1}`); code != 403 {
		t.Errorf("viewer put: %d %v", code, body)
	}
	// The policy still stands after the refused writes.
	if code, body = call(t, env.admin, env.srv, "GET", "/api/retention", ""); code != 200 || body["policy"].(map[string]any)["default_days"].(float64) != 90 {
		t.Fatalf("policy after refusals: %d %v", code, body)
	}
}
