// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"os"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
)

// TestMain lets the webhook actions reach the httptest servers on
// 127.0.0.1, which the outbound address policy refuses them otherwise
// (#416; internal/notify tests the refusal).
func TestMain(m *testing.M) {
	restore := egress.LoopbackForTests()
	code := m.Run()
	restore()
	os.Exit(code)
}
