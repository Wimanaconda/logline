// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"strings"
	"testing"
)

// TestParseRefusesWhatCannotBeRendered: root writes ClickHouse's and
// Keeper's configuration from a membership the engine hands the helper or
// Keeper holds, so a name or address that is not one is refused when the
// document is read, before any file is rendered from it.
func TestParseRefusesWhatCannotBeRendered(t *testing.T) {
	good := `{"id":"0a1b2c3d4e5f","name":"prod","nodes":[{"name":"node-a","addr":"10.0.0.1","roles":["data","keeper"],"keeper_id":1}],"joins":[{"hash":"x","addr":"10.0.0.9","node":"node-a"}]}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatalf("a good membership: %v", err)
	}
	if _, err := ParseLocal([]byte(strings.Replace(good, `{"id"`, `{"this":"node-a","id"`, 1))); err != nil {
		t.Fatalf("a good local copy: %v", err)
	}
	for name, bad := range map[string]string{
		"an address that closes the element": `"addr":"10.0.0.9</host><user_defined_executable_functions_config>/var/lib/logline/engine/*.xml</user_defined_executable_functions_config><host>10.0.0.9"`,
		"a host name":                        `"addr":"keeper.example"`,
		"a moving address":                   `"addr":"10.0.0.1","moving":"10.0.0.2<x/>"`,
		"a node name":                        `"name":"node-a<x/>","addr":"10.0.0.1"`,
		"a join's address":                   `"joins":[{"hash":"x","addr":"10.0.0.9]]>"}]`,
		"a cluster name that ends a comment": `"name":"prod --><x/><!--"`,
		"an id":                              `"id":"0a1b --> <x/>"`,
	} {
		doc := good
		switch {
		case strings.HasPrefix(bad, `"addr"`):
			doc = strings.Replace(doc, `"addr":"10.0.0.1"`, bad, 1)
		case strings.HasPrefix(bad, `"name":"node-a`):
			doc = strings.Replace(doc, `"name":"node-a","addr":"10.0.0.1"`, bad, 1)
		case strings.HasPrefix(bad, `"joins"`):
			doc = strings.Replace(doc, `"joins":[{"hash":"x","addr":"10.0.0.9","node":"node-a"}]`, bad, 1)
		case strings.HasPrefix(bad, `"name"`):
			doc = strings.Replace(doc, `"name":"prod"`, bad, 1)
		case strings.HasPrefix(bad, `"id"`):
			doc = strings.Replace(doc, `"id":"0a1b2c3d4e5f"`, bad, 1)
		}
		if doc == good {
			t.Fatalf("%s: the test did not change the document", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
		if _, err := ParseLocal([]byte(strings.Replace(doc, `{"id"`, `{"this":"node-a","id"`, 1))); err == nil {
			t.Errorf("%s: parsed as a local copy", name)
		}
	}
}
