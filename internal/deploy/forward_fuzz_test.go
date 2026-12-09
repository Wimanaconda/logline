// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"bytes"
	"compress/gzip"
	"slices"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// FuzzAgentBatch feeds an agent's POST /events body, which an enrolled
// agent (or whoever holds its key) controls, through ReadBatch and
// Rewrite. Nothing may panic, a batch stays within its limits, and the
// rewritten event keeps what the engine forces: the agent's name as the
// host, its id, and an index from the agent's list.
func FuzzAgentBatch(f *testing.F) {
	for _, s := range []string{
		`{"t":1794000000.5,"r":"line one","i":"files:/var/log/syslog","s":"/var/log/syslog","st":"syslog"}` + "\n",
		`{"t":0,"r":"x","i":"journal","x":"_audit","f":{"agent_id":"forged","host":"other","k":"v"}}`,
		`{"r":"a"}` + "\n\n" + `{"r":"b","x":"web"}`,
		`{"t":1e308,"r":"\u0000\ud800","f":{"":"","index_denied":"x"}}`,
		`[]`,
		`{`,
		``,
	} {
		f.Add([]byte(s), uint8(0))
		f.Add([]byte(s), uint8(2))
	}
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00}, uint8(1))
	a := &Agent{ID: "agt-1", Name: "web-01"}
	settings := []agent.Settings{
		{},
		{Indexes: []string{"web", "os"}, DefaultIndex: "web"},
		{Indexes: []string{"web"}},
	}
	now := time.Unix(1794000000, 0)
	f.Fuzz(func(t *testing.T, body []byte, mode uint8) {
		gz := false
		switch mode % 3 {
		case 1: // the bytes as a gzip stream, mostly not one
			gz = true
		case 2: // the bytes compressed, as an agent sends them
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			zw.Write(body) // cannot fail: a bytes.Buffer
			zw.Close()     // cannot fail: likewise
			body, gz = b.Bytes(), true
		}
		evs, err := ReadBatch(bytes.NewReader(body), gz)
		if err != nil {
			return
		}
		if len(evs) > MaxBatchEvents {
			t.Fatalf("%d events in a batch", len(evs))
		}
		for _, ev := range evs {
			for _, s := range settings {
				h := Rewrite(a, s, ev, now)
				if h.Host != a.Name || h.Fields["agent_id"] != a.ID {
					t.Fatalf("host %q, agent_id %v: the agent's own were not forced", h.Host, h.Fields["agent_id"])
				}
				if h.Index == "" || h.Sourcetype == "" || h.Source == "" {
					t.Fatalf("an event without an index, source or sourcetype: %+v", h)
				}
				if len(s.Indexes) > 0 && !slices.Contains(s.Indexes, h.Index) && h.Index != s.DefaultIndex {
					t.Fatalf("index %q is outside the agent's %v", h.Index, s.Indexes)
				}
				if len(h.Fields) > 64+4 {
					t.Fatalf("%d fields", len(h.Fields))
				}
			}
		}
	})
}
