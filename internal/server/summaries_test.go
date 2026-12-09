// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"testing"
	"time"
)

// A search is cut after its first stats or timechart as written; the
// span suggested is the longest offered one the search's divides.
func TestSummaryShapeOf(t *testing.T) {
	for _, c := range []struct {
		q, sum, span, rest string
		rng                time.Duration
	}{
		{"index=web method=POST | timechart span=1h count by uri | fillnull", "index=web method=POST | timechart span=1h count by uri", "1h", "| fillnull", 0},
		{`index=web uri="/a|b" | stats count by host | sort -count | head 5`, `index=web uri="/a|b" | stats count by host`, "1h", "| sort -count | head 5", 30 * 24 * time.Hour},
		{"index=web | timechart span=15m count", "index=web | timechart span=15m count", "15m", "", 0},
		{"index=web | timechart count", "index=web | timechart count", "1d", "", 90 * 24 * time.Hour},
		{"index=web | stats count", "index=web | stats count", "5m", "", 24 * time.Hour},
	} {
		sum, span, rest, err := summaryShapeOf(c.q, c.rng)
		if err != nil || sum != c.sum || span != c.span || rest != c.rest {
			t.Errorf("%s: %q %q %q %v", c.q, sum, span, rest, err)
		}
	}
	if _, _, _, err := summaryShapeOf("index=web | table host", 0); err == nil {
		t.Error("a search without stats was taken")
	}
	if sum, _, _, _ := summaryShapeOf("index=web earliest=-7d | stats count", 0); sum != "index=web | stats count" {
		t.Errorf("the time range stayed: %q", sum)
	}
}
