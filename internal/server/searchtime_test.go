// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/ingest"
)

func TestSearchTimePreview(t *testing.T) {
	st := &ingest.SearchTime{
		Extract:    []string{`took (?<ms>\d+)ms`},
		Aliases:    map[string]string{"duration_ms": "ms", "h": "host"},
		Calculated: map[string]string{"slow": `if(tonumber(ms) > 1000, "yes", "no")`, "secs": "tonumber(ms) / 1000"},
	}
	got := searchTimePreview(st, map[string]any{"_raw": "GET /x took 1500ms", "host": "web-01"})
	for k, want := range map[string]any{"ms": "1500", "duration_ms": "1500", "h": "web-01", "slow": "yes", "secs": 1.5} {
		if got[k] != want {
			t.Errorf("%s = %#v, want %#v", k, got[k], want)
		}
	}
	// No match: no extracted field, and the calculated ones have nothing
	// to compute from.
	got = searchTimePreview(st, map[string]any{"_raw": "nothing", "host": "web-01"})
	if _, ok := got["ms"]; ok || got["h"] != "web-01" {
		t.Errorf("no match: %v", got)
	}
}
