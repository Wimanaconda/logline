// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"os"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
)

// TestMain lets webhooks, destinations and connectors reach the
// httptest servers on 127.0.0.1, which the outbound address policy
// refuses them otherwise (#416); the tests of the policy here use
// addresses no test server has.
func TestMain(m *testing.M) {
	restore := egress.LoopbackForTests()
	code := m.Run()
	restore()
	os.Exit(code)
}
