// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"context"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
)

type staticEgress struct{ s egress.Settings }

func (f staticEgress) Load() (egress.Settings, string, error) { return f.s, "1", nil }
func (f staticEgress) Version() string                        { return "1" }

// SMTP dials directly, so it asks the outbound allow-list first: a
// server not on an enforced list is refused before any connection.
func TestMailMeetsTheAllowList(t *testing.T) {
	saved := egress.Default
	t.Cleanup(func() { egress.Default = saved })
	egress.Default = &egress.Manager{}
	egress.Default.Use(staticEgress{egress.Settings{Allow: egress.Allow{Mode: egress.AllowEnforce, Hosts: []egress.AllowEntry{{Match: "smtp.corp.example"}}}}}) // best effort: a static source never fails
	err := Send(context.Background(), MailSettings{Host: "smtp.not-listed.example", Port: 587, From: "logline@corp.example"}, []string{"a@corp.example"}, "s", "b")
	if !egress.IsBlocked(err) {
		t.Fatalf("not refused: %v", err)
	}
}
