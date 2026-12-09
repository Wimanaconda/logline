// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"encoding/json"
	"testing"
)

func TestReach(t *testing.T) {
	aff := &Affected{EcosystemSpecific: json.RawMessage(`{"imports":[{"path":"net/textproto","symbols":["Reader.ReadMIMEHeader"]}]}`)}
	c := Component{Ecosystem: "Go", Name: "stdlib", UsedBy: []string{"engine", "agent linux/amd64"}}
	both := func(f Funcs) map[string]Funcs {
		return map[string]Funcs{"engine": f, "agent linux/amd64": {"main.main": true}}
	}
	if r, s := reach(c, aff, both(Funcs{"net/textproto.Reader.ReadMIMEHeader": true}), nil); r != "linked" || len(s) != 1 {
		t.Errorf("a symbol present: %s %v", r, s)
	}
	// The exported method inlined into its callers: only the package's
	// other functions are there.
	if r, s := reach(c, aff, both(Funcs{"net/textproto.readMIMEHeader": true}), nil); r != "package" || s[0] != "net/textproto" {
		t.Errorf("the package present: %s %v", r, s)
	}
	if r, _ := reach(c, aff, both(Funcs{"net/http.Get": true}), nil); r != "not-linked" {
		t.Errorf("nothing of the package: %s", r)
	}
	if r, _ := reach(c, aff, map[string]Funcs{"engine": {"net/http.Get": true}}, nil); r != "unknown" {
		t.Errorf("an agent not read: %s", r)
	}
}

// TestReachCallGraph: a binary with a call graph recorded at build time
// answers by it (#349): a vulnerable symbol it reaches is called whatever
// the function table says; a symbol in the table that the graph does not
// reach is not called; a binary without a graph still answers by its
// table, and a symbol linked there outranks "not called" elsewhere.
func TestReachCallGraph(t *testing.T) {
	aff := &Affected{EcosystemSpecific: json.RawMessage(`{"imports":[{"path":"net/textproto","symbols":["Reader.ReadMIMEHeader"]}]}`)}
	c := Component{Ecosystem: "Go", Name: "stdlib", UsedBy: []string{"engine", "agent linux/amd64"}}
	linked := Funcs{"net/textproto.Reader.ReadMIMEHeader": true}
	funcs := map[string]Funcs{"engine": linked, "agent linux/amd64": {"main.main": true}}

	graph := map[string]Funcs{"engine": {"net/textproto.Reader.ReadMIMEHeader": true}, "agent linux/amd64": {"net/http.Get": true}}
	if r, s := reach(c, aff, funcs, graph); r != "called" || len(s) != 1 || s[0] != "net/textproto.Reader.ReadMIMEHeader" {
		t.Errorf("a symbol the graph reaches: %s %v", r, s)
	}
	// Linked, but nothing calls it: the graph says no for both binaries.
	graph = map[string]Funcs{"engine": {"net/http.Get": true}, "agent linux/amd64": {"net/http.Get": true}}
	if r, s := reach(c, aff, funcs, graph); r != "not-called" || s != nil {
		t.Errorf("a symbol linked but not reached: %s %v", r, s)
	}
	// The agent has no graph and its table holds the symbol: linked.
	agentLinked := map[string]Funcs{"engine": {"main.main": true}, "agent linux/amd64": linked}
	if r, _ := reach(c, aff, agentLinked, map[string]Funcs{"engine": {"net/http.Get": true}}); r != "linked" {
		t.Errorf("an agent without a graph: %s", r)
	}
	// The agent has no graph and nothing of the package: not called.
	if r, _ := reach(c, aff, funcs, map[string]Funcs{"engine": {"net/http.Get": true}}); r != "not-called" {
		t.Errorf("one graph and one empty table: %s", r)
	}
	// An advisory naming no symbols: any reached function of the package.
	pkgOnly := &Affected{EcosystemSpecific: json.RawMessage(`{"imports":[{"path":"net/textproto"}]}`)}
	if r, s := reach(c, pkgOnly, funcs, map[string]Funcs{"engine": {"net/textproto.NewReader": true}}); r != "called" || s[0] != "net/textproto" {
		t.Errorf("a package reached: %s %v", r, s)
	}
	if !CanRun("called") || !CanRun("package") || CanRun("not-called") || CanRun("unknown") {
		t.Error("CanRun")
	}
}
