// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/summary"
)

// The Health check names a summary whose fills were refused, and says
// how to clear it.
func TestSummariesCheck(t *testing.T) {
	if _, ok := summariesCheck(nil); ok {
		t.Error("a check with no summaries")
	}
	fine := &summary.Summary{Name: "web_hosts"}
	c, ok := summariesCheck([]*summary.Summary{fine})
	if !ok || c.Status != health.OK {
		t.Errorf("%+v", c)
	}
	drifted := &summary.Summary{Name: "drifted", Refused: "the summary's search reads indexes its readers were not checked for (secret); rebuild it to check them again"}
	c, _ = summariesCheck([]*summary.Summary{fine, drifted})
	if c.Status != health.Warn || !strings.HasPrefix(c.Message, "drifted: the summary's search reads indexes its readers were not checked for; rebuild it to check them again") || strings.Contains(c.Message, "web_hosts") {
		t.Errorf("%+v", c)
	}
}

func TestIndexesAllowed(t *testing.T) {
	if err := indexesAllowed([]string{"web", "app-*"}, []string{"web", "app-1"}, "you"); err != nil {
		t.Error(err)
	}
	err := indexesAllowed([]string{"web"}, []string{"web", "secret", "_audit"}, "its owner power")
	if err == nil || err.Error() != "its owner power may not read the index secret, _audit the search names" {
		t.Errorf("%v", err)
	}
}
