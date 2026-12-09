// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"os"
	"runtime"
)

func isWindows() bool { return runtime.GOOS == "windows" }

func envSet(name string) bool { _, ok := os.LookupEnv(name); return ok }
