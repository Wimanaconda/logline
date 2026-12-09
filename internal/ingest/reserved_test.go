// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestReservedIndexesVRL: a token without a list may not name a
// platform index; a list naming one, or "_*", allows it; the agents'
// input is left to the forwarder; a JSON input's sender may not name
// one either; a HEC event body's "index" meets the same rules.
func TestReservedIndexesVRL(t *testing.T) {
	now := time.Now().UTC()
	in := Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Index: "web", Tokens: []HECToken{
		{Name: "open", Enabled: true, Secret: "s-open", Created: now},
		{Name: "open-default", Enabled: true, Secret: "s-od", Index: "apps", Created: now},
		{Name: "named", Enabled: true, Secret: "s-named", Indexes: []string{"main", "_internal"}, Created: now},
		{Name: "all", Enabled: true, Secret: "s-all", Indexes: []string{"main", AllReserved}, Created: now},
	}}
	vrl := TagVRL(&in)
	block := func(name string) string {
		_, rest, ok := strings.Cut(vrl, `.fields.hec_token = "`+name+`"`)
		if !ok {
			t.Fatalf("no block for %s:\n%s", name, vrl)
		}
		b, _, _ := strings.Cut(rest, "\n}\n")
		return b
	}
	reserved := `if .splunk_index != null && includes(["_alerts", "_audit", "_internal", "_metrics"], to_string(.splunk_index) ?? "") {`
	if b := block("open"); !strings.Contains(b, reserved) || !strings.Contains(b, `.splunk_index = "web"`) {
		t.Errorf("a token without a list, the input's index as the fallback:\n%s", b)
	}
	b := block("open-default")
	if !strings.Contains(b, reserved) || !strings.Contains(b, `.splunk_index = "apps"`) {
		t.Errorf("a token's own default is the fallback:\n%s", b)
	}
	// Judged on what the sender named, before the token's default.
	if strings.Index(b, reserved) > strings.Index(b, `if .splunk_index == null { .splunk_index = "apps" }`) {
		t.Errorf("the rule comes after the default:\n%s", b)
	}
	if b := block("named"); strings.Contains(b, reserved) || !strings.Contains(b, `!includes(["main", "_internal"], .splunk_index)`) {
		t.Errorf("a list naming _internal:\n%s", b)
	}
	if b := block("all"); !strings.Contains(b, `!includes(["main", "_*"], .splunk_index) && !starts_with(to_string(.splunk_index) ?? "", "_")`) {
		t.Errorf("_* in a list:\n%s", b)
	}
	// A body's "index" is judged where it already named the index (no
	// metadata index, no token default) and is never promoted over a
	// token's default (D416-10).
	if strings.Contains(vrl, ".splunk_index = del(.index)") {
		t.Errorf("a body's index is promoted to metadata:\n%s", vrl)
	}
	bodyReserved := `if .splunk_index == null && .index != null && includes(["_alerts", "_audit", "_internal", "_metrics"], to_string(.index) ?? "") {`
	if b := block("open"); !strings.Contains(b, bodyReserved) || !strings.Contains(b, "    .fields.index_denied = .index\n    .index = \"web\"") {
		t.Errorf("a body's index under a token without a list:\n%s", b)
	}
	if b := block("named"); !strings.Contains(b, `if .splunk_index == null && .index != null && !includes(["main", "_internal"], .index) {`) {
		t.Errorf("a body's index under a token with a list:\n%s", b)
	}
	if b := block("all"); !strings.Contains(b, `!includes(["main", "_*"], .index) && !starts_with(to_string(.index) ?? "", "_")`) {
		t.Errorf("a body's index under _*:\n%s", b)
	}
	if strings.Contains(vrl, `if .index != null && includes(["_alerts"`) {
		t.Errorf("the HEC input has the JSON inputs' rule too:\n%s", vrl)
	}

	agents := Input{ID: AgentsInputID, Type: InputHEC, Enabled: true, Bind: "127.0.0.1", Port: 18089, Tokens: []HECToken{{Name: "agents", Enabled: true, Secret: "s-agents", Created: now}}}
	if v := TagVRL(&agents); strings.Contains(v, "starts_with(") || strings.Contains(v, `"_audit"`) {
		t.Errorf("the agents' input is the forwarder's to judge:\n%s", v)
	}

	js := Input{ID: "app-json", Type: InputTCP, Enabled: true, Port: 5515, Decoding: "json", Index: "app"}
	if v := TagVRL(&js); !strings.Contains(v, "if .index != null && includes([\"_alerts\", \"_audit\", \"_internal\", \"_metrics\"], to_string(.index) ?? \"\") {\n  .fields.index_denied = .index\n  .index = \"app\"\n}\nif .index == null { .index = \"app\" }") {
		t.Errorf("a JSON input:\n%s", v)
	}
	// Only the platform's own are reserved (D416-18): an operator's
	// index whose name starts with "_" is an ordinary one.
	for _, ix := range []string{"_alerts", "_audit", "_internal", "_metrics"} {
		if !ReservedIndex(ix) {
			t.Errorf("%s is not reserved", ix)
		}
	}
	for _, ix := range []string{"main", "", "_staging", "_", "_*", "_Audit", "_audit2", " _audit"} {
		if ReservedIndex(ix) {
			t.Errorf("%q is reserved", ix)
		}
	}
	if !slices.IsSorted(PlatformIndexes) {
		t.Errorf("PlatformIndexes is not sorted: %v", PlatformIndexes)
	}
}
