// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"strings"
	"testing"
)

// TestRenderHalted is the configuration resource protection runs while
// it halts ingestion: the HEC sources and the ClickHouse sink stay (the
// front holds the senders, the buffer drains), the file, journald, TCP
// and HTTP inputs are left out, and the UDP inputs feed the counting
// sink; the firewall's record of the rules is the one an unhalted
// render makes.
func TestRenderHalted(t *testing.T) {
	opts := RenderOptions{Firewall: sampleFirewall()}
	normal, err := Render(sampleInputs(), Builtins(), "secret", opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Halted = true
	held, err := Render(sampleInputs(), Builtins(), "secret", opts)
	if err != nil {
		t.Fatal(err)
	}
	y := held.YAML
	if !IsHalted(y) || IsHalted(normal.YAML) {
		t.Fatal("the halted header")
	}
	for _, want := range []string{"in_hec:", "clickhouse:", HaltedUDPSink + ":", `type: "blackhole"`, "in_syslog:", "in_metrics:", "in_edge_udp:"} {
		if !strings.Contains(y, want) {
			t.Errorf("halted config lacks %q", want)
		}
	}
	for _, gone := range []string{"in_syslog_tcp:", "in_app_json:", "in_webhooks:", "in_nginx:", "in_stack_traces:", "in_journal:", "in_self_engine:", "in_self_clickhouse:", "in_edge_tcp:", "in_partners:", "fw_edge_udp:", "tag_syslog:"} {
		if strings.Contains(y, gone) {
			t.Errorf("halted config still has %q", gone)
		}
	}
	// The UDP sources go to the counting sink, not into the pipeline.
	sink := y[strings.Index(y, HaltedUDPSink+":"):]
	for _, src := range []string{"in_syslog", "in_metrics", "in_edge_udp"} {
		if !strings.Contains(sink, `"`+src+`"`) {
			t.Errorf("%s does not feed the counting sink", src)
		}
	}
	if FirewallDigest(held.Firewall) != FirewallDigest(normal.Firewall) {
		t.Error("a halt changed the firewall's record of the rules")
	}
	// With no HEC input, nothing is left that takes events: the halted
	// configuration still renders, with no pipeline and no sink to feed.
	var noHEC []Input
	for _, in := range sampleInputs() {
		if in.Type != InputHEC {
			noHEC = append(noHEC, in)
		}
	}
	r, err := Render(noHEC, Builtins(), "secret", RenderOptions{Halted: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.YAML, "\n  clickhouse:") || strings.Contains(r.YAML, "finalize:") || !strings.Contains(r.YAML, HaltedUDPSink) {
		t.Errorf("halted without HEC:\n%s", r.YAML)
	}
	// Without enabled inputs it is the same refusal as unhalted.
	if _, err := Render([]Input{{ID: "off", Type: InputUDP, Port: 1}}, Builtins(), "secret", RenderOptions{Halted: true}); err == nil {
		t.Error("rendered with no enabled input")
	}
}
