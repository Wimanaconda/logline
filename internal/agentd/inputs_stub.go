// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"fmt"
	"runtime"

	"github.com/Wimanaconda/logline/internal/agent"
)

// newJournaldInput and newWinEventLogInput are the platform inputs; until
// a platform has one, the input reports that it cannot run here.
var (
	newJournaldInput = func(spec agent.Input, e *env) (inputRunner, error) {
		return nil, fmt.Errorf("journald inputs run on Linux, not on %s", runtime.GOOS)
	}
	newWinEventLogInput = func(spec agent.Input, e *env) (inputRunner, error) {
		return nil, fmt.Errorf("wineventlog inputs run on Windows, not on %s", runtime.GOOS)
	}
)
