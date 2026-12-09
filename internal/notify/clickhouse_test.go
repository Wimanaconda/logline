// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// The mail store on the ClickHouse backend: settings saved through one
// engine are what another opens with.
func TestClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	one, err := OpenMailStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if one.Configured() {
		t.Fatal("configured before any settings")
	}
	if err := one.Set(MailSettings{Host: "smtp.example.com", Port: 587, Security: "starttls", From: "logline@example.com"}, "alice"); err != nil {
		t.Fatal(err)
	}
	two, err := OpenMailStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := two.View(); v.Host != "smtp.example.com" || !v.Configured {
		t.Fatalf("on the other engine: %+v", v)
	}
}
