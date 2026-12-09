// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vector"
)

// TestFirewallVectorInputs: a scope of a Vector input refuses what
// Vector cannot hold, and a change says which inputs' rules wait for an
// apply.
func TestFirewallVectorInputs(t *testing.T) {
	fe := &fwEnv{}
	out := filepath.Join(t.TempDir(), "vector")
	fe.testEnv = newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := state.OpenFiles(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		fe.st = st
		c.State = st
		c.Store = ingest.NewStoreOn(st)
		c.Vector = &VectorSettings{Render: ingest.RenderOptions{ConfigDir: out}, Password: "pw", OutDir: out}
		fe.g = firewall.New(firewall.Options{State: st, Proxies: c.SSO.TrustedProxies, Logger: logx.Discard()})
		c.Firewall = fe.g
	})
	for _, in := range []string{
		`{"id":"edge","type":"tcp","port":5520,"enabled":true}`,
		`{"id":"dg","type":"udp","port":5521,"enabled":true,"decoding":"json"}`,
		`{"id":"hooks","type":"http","port":8091,"enabled":true}`,
	} {
		if code, body := call(t, fe.admin, fe.srv, "POST", "/api/inputs", in); code != 201 {
			t.Fatalf("create input: %d %v", code, body)
		}
	}
	put := func(version int, scopes string) (int, map[string]any) {
		t.Helper()
		return call(t, fe.admin, fe.srv, "PUT", "/api/firewall", `{"version":`+strconv.Itoa(version)+`,"scopes":`+scopes+`}`)
	}
	for _, c := range []struct{ scopes, want string }{
		{`{"input:edge":{"mode":"enforce","allow":[{"match":"vpn.example.com"}]}}`, "DNS name"},
		{`{"input:edge":{"mode":"enforce","allow":[{"match":"@cluster"}]}}`, "@cluster"},
		{`{"input:edge":{"tls_min":"1.3"}}`, "minimum TLS version"},
		{`{"input:dg":{"max_connections":10}}`, "no connections to limit"},
		{`{"input:hooks":{"max_connections":10}}`, "no connection limit"},
	} {
		code, body := put(0, c.scopes)
		if code != 400 || !strings.Contains(body["error"].(string), c.want) {
			t.Errorf("%s: %d %v", c.scopes, code, body)
		}
	}

	code, body := put(0, `{"input:dg":{"mode":"enforce","deny":[{"match":"203.0.113.0/24"}]},"input:edge":{"max_connections":100},"all":{"mode":"enforce","deny":[{"match":"scanner.example.net"}]}}`)
	if code != 200 {
		t.Fatalf("save: %d %v", code, body)
	}
	warnings := strings.Join(toStrings(body["warnings"]), "\n")
	if !strings.Contains(warnings, "decodes JSON") || !strings.Contains(warnings, "scanner.example.net holds on the engine's listeners only") {
		t.Errorf("warnings: %s", warnings)
	}
	v, _ := body["vector"].(map[string]any)
	if pend := toStrings(v["pending_scopes"]); strings.Join(pend, ",") != "input:dg,input:edge" || v["pending"] != true || v["other_changes_pending"] != true {
		t.Errorf("vector: %v", v)
	}

	// GET says the same, with Vector's counts (none here: no exporter).
	code, body = call(t, fe.admin, fe.srv, "GET", "/api/firewall", "")
	v, _ = body["vector"].(map[string]any)
	if code != 200 || strings.Join(toStrings(v["pending_scopes"]), ",") != "input:dg,input:edge" || v["counts"] == nil {
		t.Errorf("GET: %d %v", code, v)
	}
	list, _ := body["scopes"].([]any)
	var pendingScopes []string
	for _, x := range list {
		if m, _ := x.(map[string]any); m["pending"] == true {
			pendingScopes = append(pendingScopes, m["scope"].(string))
		}
	}
	if strings.Join(pendingScopes, ",") != "input:dg,input:edge" {
		t.Errorf("scopes[].pending: %v", list)
	}

	// The preview takes Vector's inputs from their events.
	code, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/preview", `{"scopes":{"input:edge":{"allow":[{"match":"10.0.0.0/8"}]}}}`)
	sc, _ := body["scopes"].(map[string]any)
	edge, _ := sc["input:edge"].(map[string]any)
	if code != 200 || edge["from"] != "events" || !strings.Contains(edge["note"].(string), "host_from dns") {
		t.Errorf("preview: %d %v", code, body)
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestRefusalsFrom(t *testing.T) {
	text := `vector_uptime_seconds{host="h"} 120
vector_component_discarded_events_total{component_id="fw_dg",component_kind="transform",intentional="true"} 7
vector_component_discarded_events_total{component_id="tag_dg",component_kind="transform",intentional="true"} 50
vector_component_errors_total{component_id="in_hooks",error_code="http_response_401",error_type="request_failed"} 3
vector_component_errors_total{component_id="in_hooks",error_code="http_response_400",error_type="request_failed"} 9
vector_component_errors_total{component_id="in_edge_tcp",error_code="socket_receive",error_type="reader_failed",mode="tcp"} 2
vector_component_errors_total{component_id="in_plain",error_code="socket_receive",error_type="reader_failed",mode="tcp"} 40
`
	ms := vector.ParseMetrics(strings.NewReader(text))
	counts, uptime, err := refusalsFrom(ms, map[string]string{"dg": "x", "hooks": "y", "edge-tcp": "z"})
	if err != nil || uptime != 120 {
		t.Fatal(err, uptime)
	}
	want := map[string]int64{"input:dg": 7, "input:hooks": 3, "input:edge-tcp": 2}
	if len(counts) != len(want) {
		t.Errorf("counts = %v", counts)
	}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%s = %d, want %d (%v)", k, counts[k], n, counts)
		}
	}
}

func TestPendingRules(t *testing.T) {
	got := pendingRules(map[string]string{"a": "1", "b": "2", "c": "3"}, map[string]string{"a": "1", "b": "9", "d": "4"})
	if strings.Join(got, ",") != "input:b,input:c,input:d" {
		t.Errorf("pending = %v", got)
	}
}
