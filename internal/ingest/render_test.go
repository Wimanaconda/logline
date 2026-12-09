// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/firewall"
)

var update = flag.Bool("update", false, "rewrite golden files")

func sampleInputs() []Input {
	return []Input{
		{ID: "syslog", Type: InputSyslog, Enabled: true, Port: 514, Index: "os", Sourcetype: "syslog"},
		{ID: "syslog-tcp", Type: InputSyslog, Enabled: true, Port: 601, Protocol: "tcp", Index: "os", Sourcetype: "linux_secure"},
		{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Token: "0123abcd-4567-89ef-0123-456789abcdef", Index: "main"},
		{ID: "app-json", Type: InputTCP, Enabled: true, Port: 5515, Index: "app", Sourcetype: "json", Decoding: "json", HostFrom: "dns"},
		{ID: "metrics", Type: InputUDP, Enabled: true, Port: 5518, Index: "app", Sourcetype: "json", Decoding: "ndjson"},
		{ID: "webhooks", Type: InputHTTP, Enabled: true, Port: 8090, HTTPPath: "/ingest", Index: "web", Sourcetype: "json", Decoding: "json"},
		{ID: "nginx", Type: InputFile, Enabled: true, Path: "/var/log/nginx/access.log*", Index: "web", Sourcetype: "nginx:access", Host: "web-01"},
		{ID: "stack-traces", Type: InputFile, Enabled: true, Path: "/var/log/app/*.log", Multiline: `^\d{4}-\d{2}-\d{2}`, Index: "app"},
		{ID: "journal", Type: InputJournald, Enabled: true, Index: "os", Sourcetype: "journald"},
		{ID: "self-engine", Type: InputJournald, Enabled: true, Units: []string{"logline.service", "logline-helper.service"}, Index: "_internal", Sourcetype: "logline:engine"},
		{ID: "self-clickhouse", Type: InputFile, Enabled: true, Path: "/var/log/logline/clickhouse/clickhouse-server*.log", Multiline: `^d{4}.d{2}.d{2} d{2}:d{2}:d{2}`, Index: "_internal", Sourcetype: "clickhouse:server"},
		{ID: "disabled", Type: InputUDP, Enabled: false, Port: 9999},
		// With firewall rules (sampleFirewall): a TCP listener, a UDP one
		// and an http one.
		{ID: "edge-tcp", Type: InputTCP, Enabled: true, Port: 5520, Index: "app"},
		{ID: "edge-udp", Type: InputSyslog, Enabled: true, Port: 5521, Index: "os", Sourcetype: "syslog"},
		{ID: "partners", Type: InputHTTP, Enabled: true, Port: 8091, HTTPPath: "/partners", Index: "web", Sourcetype: "json", Decoding: "json"},
	}
}

// sampleFirewall are rules for the three inputs of sampleInputs made
// for them, and a monitored scope (which renders nothing) for webhooks.
func sampleFirewall() map[string]firewall.Scope {
	return map[string]firewall.Scope{
		"input:edge-tcp": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.20.0.0/16"}}, Deny: []firewall.Entry{{Match: "10.20.9.0/24"}}, MaxConnections: 500},
		"input:edge-udp": {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "203.0.113.0/24"}, {Match: "2001:db8::/32"}}},
		"input:partners": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "@private"}}, Deny: []firewall.Entry{{Match: "192.168.66.7"}}},
		"input:webhooks": {Mode: firewall.Monitor, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
	}
}

// TestRenderTable: the sink writes events unless the options name the
// table, as a cluster node's Distributed table.
func TestRenderTable(t *testing.T) {
	r, err := Render(sampleInputs(), Builtins(), "secret", RenderOptions{ClickHouseEndpoint: "http://logline-ch:8123", ClickHouseTable: "events_all"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.YAML, `table: "events_all"`) || strings.Contains(r.YAML, `table: "events"`) {
		t.Errorf("the sink's table:\n%s", r.YAML)
	}
	if !strings.Contains(r.YAML, "async_insert_settings:\n        enabled: false") {
		t.Errorf("a sink to the Distributed table must turn async inserts off:\n%s", r.YAML)
	}
	plain, err := Render(sampleInputs(), Builtins(), "secret", RenderOptions{ClickHouseEndpoint: "http://logline-ch:8123"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.YAML, "query_settings") {
		t.Errorf("a sink to events keeps the server's insert settings:\n%s", plain.YAML)
	}
}

func TestRenderGolden(t *testing.T) {
	r, err := Render(sampleInputs(), Builtins(), "secret", RenderOptions{ClickHouseEndpoint: "http://logline-ch:8123", Firewall: sampleFirewall()})
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("..", "..", "testdata", "vector", "vector.yaml")
	if *update {
		os.MkdirAll(filepath.Dir(golden), 0o755)
		if err := os.WriteFile(golden, []byte(r.YAML), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("missing golden; run with -update: %v", err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != r.YAML {
		t.Errorf("rendered config differs from %s; run with -update to accept\n%s", golden, r.YAML)
	}
	if r.Secrets["ch_password"] != "secret" || r.Secrets["hec_hec_default"] != "0123abcd-4567-89ef-0123-456789abcdef" {
		t.Errorf("secrets = %v", r.Secrets)
	}
	if !strings.Contains(r.YAML, "SECRET[logline.ch_password]") || !strings.Contains(r.YAML, "SECRET[logline.hec_hec_default]") {
		t.Errorf("YAML lacks secret references")
	}
	if strings.Contains(r.YAML, `"secret"`) || strings.Contains(r.YAML, "0123abcd") {
		t.Errorf("secrets leaked into the YAML")
	}
	// Framing is a source-level option; under decoding Vector ignores it
	// with a deprecation warning.
	if strings.Contains(r.YAML, "decoding:\n      codec: \"json\"\n      framing:") {
		t.Errorf("framing rendered under decoding")
	}
	for _, want := range []string{"port_key: \"\"", "reverse_dns(to_string(.host) ?? \"\") ?? .host", "framing:\n      method: \"newline_delimited\""} {
		if !strings.Contains(r.YAML, want) {
			t.Errorf("YAML lacks %q", want)
		}
	}
	if !strings.Contains(r.SecretsFile(), `"ch_password": "secret"`) {
		t.Errorf("secrets file = %q", r.SecretsFile())
	}
}

func TestValidation(t *testing.T) {
	bad := []struct {
		in   Input
		want string
	}{
		{Input{ID: "Bad Name", Type: InputTCP, Port: 1}, "input id"},
		{Input{ID: "a", Type: InputTCP, Port: 0}, "port"},
		{Input{ID: "a", Type: InputFile}, "need a path"},
		{Input{ID: "a", Type: InputHEC, Port: 8088}, "need a token"},
		{Input{ID: "a", Type: InputTCP, Port: 1, Protocol: "udp"}, "only applies to syslog"},
		{Input{ID: "a", Type: "kafka", Port: 1}, "unknown type"},
		{Input{ID: "a", Type: InputTCP, Port: 1, Index: "Web"}, "index"},
		{Input{ID: "a", Type: InputTCP, Port: 1, Units: []string{"ssh"}}, "only apply to journald"},
		{Input{ID: "a", Type: InputJournald, Units: []string{"bad unit"}}, "bad unit name"},
		{Input{ID: "a", Type: InputTCP, Port: 1, HostFrom: "mdns"}, "host-from must be"},
		{Input{ID: "a", Type: InputHEC, Port: 1, Token: "t", HostFrom: "dns"}, "host-from only applies"},
	}
	for _, c := range bad {
		err := c.in.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Validate(%+v) = %v, want error containing %q", c.in, err, c.want)
		}
	}
	clash := []Input{
		{ID: "a", Type: InputTCP, Port: 514, Enabled: true},
		{ID: "b", Type: InputSyslog, Port: 514, Protocol: "tcp", Enabled: true},
	}
	if err := ValidateAll(clash); err == nil || !strings.Contains(err.Error(), "both listen") {
		t.Errorf("ValidateAll clash = %v", err)
	}
	// A HEC input also takes the loopback port Vector's source binds.
	clash = []Input{
		{ID: "hec", Type: InputHEC, Port: 8088, Enabled: true, Token: NewToken()},
		{ID: "t", Type: InputTCP, Port: 28088, Bind: "127.0.0.1", Enabled: true},
	}
	if err := ValidateAll(clash); err == nil || !strings.Contains(err.Error(), "both listen on 127.0.0.1:28088/tcp") {
		t.Errorf("ValidateAll hec clash = %v", err)
	}
	if HECInternalPort(8088) != 28088 || HECInternalPort(60000) != 40000 {
		t.Errorf("HECInternalPort = %d, %d", HECInternalPort(8088), HECInternalPort(60000))
	}
	for _, st := range Builtins() {
		if err := st.Validate(); err != nil {
			t.Errorf("builtin %s: %v", st.Name, err)
		}
	}
	st := Sourcetype{Name: "x", Decoder: "regex", Regex: "no groups"}
	if err := st.Validate(); err == nil || !strings.Contains(err.Error(), "named groups") {
		t.Errorf("regex without groups: %v", err)
	}
	st = Sourcetype{Name: "x", CIM: &CIMSpec{Models: []string{"Nope"}}}
	if err := st.Validate(); err == nil || !strings.Contains(err.Error(), "unknown CIM model") {
		t.Errorf("bad CIM model: %v", err)
	}
	st = Sourcetype{Name: "x", Multiline: `^(\d{4}`}
	if err := st.Validate(); err == nil || !strings.Contains(err.Error(), "multiline") {
		t.Errorf("bad multiline pattern: %v", err)
	}
}

// Columns name the csv decoder's values and apply to it alone; each is a
// field name, given once. The VRL names the values by them, then by
// their place.
func TestSourcetypeColumns(t *testing.T) {
	ok := Sourcetype{Name: "app:csv", Decoder: "csv", Columns: []string{"time", "host", "status"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	vrl := SourcetypeVRL(&ok)
	for _, want := range []string{`row, err = parse_csv(raw)`, `columns = ["time", "host", "status"]`, `name = "column" + to_string(i + 1)`, `get(columns, [i])`, `"decoder": "csv"`} {
		if !strings.Contains(vrl, want) {
			t.Errorf("csv VRL lacks %q:\n%s", want, vrl)
		}
	}
	if plain := (Sourcetype{Name: "csv", Decoder: "csv"}); strings.Contains(SourcetypeVRL(&plain), "columns") {
		t.Errorf("csv without columns names some:\n%s", SourcetypeVRL(&plain))
	}
	if x := (Sourcetype{Name: "xml", Decoder: "xml"}); !strings.Contains(SourcetypeVRL(&x), "parse_xml(raw)") {
		t.Errorf("xml VRL:\n%s", SourcetypeVRL(&x))
	}
	for _, c := range []struct {
		st   Sourcetype
		want string
	}{
		{Sourcetype{Name: "a", Decoder: "json", Columns: []string{"x"}}, "only apply to the csv decoder"},
		{Sourcetype{Name: "a", Decoder: "csv", Columns: []string{"bad name"}}, "bad column name"},
		{Sourcetype{Name: "a", Decoder: "csv", Columns: []string{"x", "x"}}, "named twice"},
		{Sourcetype{Name: "a", Decoder: "xml", Regex: "(?P<x>.)"}, "regex only applies"},
	} {
		if err := c.st.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.st, err, c.want)
		}
	}
}

// A file input with no multiline pattern of its own breaks events the
// way its sourcetype says; one with its own keeps that; the other input
// types never get a multiline block.
func TestRenderSourcetypeMultiline(t *testing.T) {
	const stPattern = `^\d{2}-[A-Z][a-z]{2}-\d{4} `
	const inPattern = `^\[\d{4}`
	sts := append(Builtins(), Sourcetype{Name: "app:traces", Multiline: stPattern})
	inputs := []Input{
		{ID: "from-st", Type: InputFile, Enabled: true, Path: "/var/log/app/a.log", Sourcetype: "app:traces"},
		{ID: "own", Type: InputFile, Enabled: true, Path: "/var/log/app/b.log", Sourcetype: "app:traces", Multiline: inPattern},
		{ID: "plain", Type: InputFile, Enabled: true, Path: "/var/log/app/c.log", Sourcetype: "json"},
		{ID: "tcp", Type: InputTCP, Enabled: true, Port: 5555, Sourcetype: "app:traces"},
	}
	r, err := Render(inputs, sts, "pw", RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	source := func(id string) string {
		_, rest, ok := strings.Cut(r.YAML, "  "+componentName("in_", id)+":\n")
		if !ok {
			t.Fatalf("no source for %s in:\n%s", id, r.YAML)
		}
		end := strings.Index(rest, "\n  in_")
		if tag := strings.Index(rest, "\ntransforms:"); end < 0 || (tag >= 0 && tag < end) {
			end = tag
		}
		if end < 0 {
			return rest
		}
		return rest[:end]
	}
	want := yamlString(stPattern)
	if s := source("from-st"); !strings.Contains(s, "multiline:") || !strings.Contains(s, "start_pattern: "+want) || !strings.Contains(s, "condition_pattern: "+want) {
		t.Errorf("the sourcetype's pattern is not on the file input:\n%s", s)
	}
	if s := source("own"); !strings.Contains(s, "start_pattern: "+yamlString(inPattern)) || strings.Contains(s, want) {
		t.Errorf("the input's own pattern did not win:\n%s", s)
	}
	for _, id := range []string{"plain", "tcp"} {
		if s := source(id); strings.Contains(s, "multiline") {
			t.Errorf("in_%s has a multiline block:\n%s", id, s)
		}
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Token: NewToken(), Index: "main"}
	if err := s.AddInput(in); err != nil {
		t.Fatal(err)
	}
	if err := s.AddInput(in); err == nil {
		t.Error("duplicate add should fail")
	}
	got, err := s.Input("hec")
	if err != nil || got.FindToken(DefaultTokenName) == nil || got.FindToken(DefaultTokenName).Secret != in.Token || got.Token != "" {
		t.Fatalf("Input = %+v, %v", got, err)
	}
	got.Enabled = false
	if err := s.UpdateInput(*got); err != nil {
		t.Fatal(err)
	}
	inputs, _ := s.Inputs()
	if len(inputs) != 1 || inputs[0].Enabled {
		t.Errorf("inputs = %+v", inputs)
	}
	if err := s.RemoveInput("hec"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveInput("hec"); err == nil {
		t.Error("second remove should fail")
	}
	custom := Sourcetype{Name: "json", Decoder: "json", Description: "overridden"}
	if err := s.SaveSourcetype(custom); err != nil {
		t.Fatal(err)
	}
	st, err := s.Sourcetype("json")
	if err != nil || st.Description != "overridden" || st.Builtin {
		t.Errorf("Sourcetype(json) = %+v, %v", st, err)
	}
	if err := s.RemoveSourcetype("json"); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Sourcetype("json")
	if !st.Builtin {
		t.Error("builtin should return after removing the override")
	}
}

// TestStoreConcurrentWrites adds inputs from many goroutines at once, as
// two admins saving from the Inputs page would; every add must survive.
func TestStoreConcurrentWrites(t *testing.T) {
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			errs <- s.AddInput(Input{ID: fmt.Sprintf("tcp-%02d", i), Type: InputTCP, Enabled: true, Port: 6000 + i})
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	inputs, err := s.Inputs()
	if err != nil || len(inputs) != n {
		t.Fatalf("%d of %d inputs survived: %v", len(inputs), n, err)
	}
}

func TestSetDefaults(t *testing.T) {
	for _, c := range []struct {
		in   Input
		want string
	}{
		{Input{Type: InputSyslog}, "syslog"},
		{Input{Type: InputJournald}, "journald"},
		{Input{Type: InputSyslog, Sourcetype: "linux_secure"}, "linux_secure"},
		{Input{Type: InputTCP}, ""},
		{Input{Type: InputHEC}, ""},
	} {
		in := c.in
		in.SetDefaults()
		if in.Sourcetype != c.want {
			t.Errorf("%s with %q: sourcetype %q, want %q", c.in.Type, c.in.Sourcetype, in.Sourcetype, c.want)
		}
	}
}

// Vector's own metrics are exposed by default on 127.0.0.1:9598, on
// another loopback address when asked, and never anywhere else.
func TestRenderMetrics(t *testing.T) {
	inputs := []Input{{ID: "s", Type: InputSyslog, Port: 5514, Enabled: true}}
	def, err := Render(inputs, Builtins(), "pw", RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`type: "internal_metrics"`, `type: "prometheus_exporter"`, `address: "127.0.0.1:9598"`, "vector_metrics_out:"} {
		if !strings.Contains(def.YAML, want) {
			t.Errorf("missing %q in:\n%s", want, def.YAML)
		}
	}
	for _, addr := range []string{"127.0.0.2:9700", "[::1]:9598", "localhost:9598"} {
		r, err := Render(inputs, Builtins(), "pw", RenderOptions{MetricsAddress: addr})
		if err != nil {
			t.Errorf("%s refused: %v", addr, err)
		} else if !strings.Contains(r.YAML, `address: "`+addr+`"`) {
			t.Errorf("%s not used:\n%s", addr, r.YAML)
		}
	}
	for _, addr := range []string{"0.0.0.0:9598", "10.0.0.5:9598", "[::]:9598", "metrics.example:9598", "127.0.0.1", "9598"} {
		if _, err := Render(inputs, Builtins(), "pw", RenderOptions{MetricsAddress: addr}); err == nil || !strings.Contains(err.Error(), "not loopback") {
			t.Errorf("%s accepted: %v", addr, err)
		}
	}
}
