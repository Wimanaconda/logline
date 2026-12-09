// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package inteltest holds made-up threat intelligence for the tests:
// indicators in the documentation address ranges and the reserved
// example domains, written for this repository, and a loader that
// builds them into a database as build 1, which the corpus plans read.
// No real feed's data is here.
package inteltest

import (
	"context"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/state"
)

// List is the corpus's indicators as a CSV a list feed takes. Of the
// devdata addresses, 45.33.32.156 matches itself, 203.0.113.9 matches
// the /26 it is in, 198.51.100.77 matches with a confidence of 40, and
// 203.0.113.44 sits in the /26 but is allowlisted (Allow).
const List = `value,confidence,threat,tags
45.33.32.156,90,Test scanner,scanner
203.0.113.0/26,80,Test botnet range,botnet
198.51.100.77,40,Low-confidence test address,weak
192.0.2.10,75,Test address no event has,
evil.example,85,Test phishing domain,phishing
login.bad.example,70,Test credential lure,phishing
http://malware.example/payload.exe,95,Test dropper URL,malware
0123456789abcdef0123456789abcdef,60,Test sample (md5),malware
phisher@bad.example,65,Test sender,phishing
`

// Allow is the corpus's allowlist.
var Allow = []intel.Allow{{Value: "203.0.113.44", Note: "a test host we own"}}

// Load builds List into db on the nodes as a list feed named "corpus",
// with Allow, and fails the test unless it is build 1.
func Load(t *testing.T, ctx context.Context, db string, clients []*ch.Client) *intel.Manager {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var nodes []intel.Node
	for i, c := range clients {
		nodes = append(nodes, intel.Node{Name: "node" + string(rune('1'+i)), Client: c})
	}
	m := &intel.Manager{State: st, DB: db, Nodes: func() []intel.Node { return nodes }}
	if _, err := m.SetAllowlist(Allow, "test"); err != nil {
		t.Fatal(err)
	}
	f, err := m.Create(intel.Feed{ID: "corpus", Name: "Corpus", Kind: intel.KindList, Confidence: 50, SourceConfidence: true, Enabled: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.EditList(f.ID, intel.ListChange{Text: List, Format: intel.FormatCSV}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Refresh(ctx, f.ID, "test", true); err != nil {
		t.Fatalf("the corpus indicators: %v", err)
	}
	a, err := m.ActiveDoc()
	if err != nil {
		t.Fatal(err)
	}
	if a.Version != 1 {
		t.Fatalf("the corpus indicators are build %d; the corpus plans read build 1", a.Version)
	}
	return m
}
