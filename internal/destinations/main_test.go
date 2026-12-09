// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"os"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
)

// TestMain lets the destinations reach the httptest servers on
// 127.0.0.1, which the outbound address policy refuses them otherwise
// (#416); the policy's own refusals are tested on managers of their own.
func TestMain(m *testing.M) {
	restore := egress.LoopbackForTests()
	code := m.Run()
	restore()
	os.Exit(code)
}
