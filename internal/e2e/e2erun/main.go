// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// e2erun is a lab helper, not part of the engine: on an installed node it
// opens the sealed password in LOGLINE_CH_DSN with the node's master key
// and runs the given command with the clear DSN in its environment, so
// the integration tests can reach the node's ClickHouse. It prints nothing
// but the command's own output.
package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/Wimanaconda/logline/internal/secrets"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: e2erun COMMAND [ARGS...]")
		os.Exit(2)
	}
	key, _, err := secrets.Find("/etc/logline/master.key")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := key.RevealEnv(secrets.PurposeClickHouse, "LOGLINE_CH_DSN"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := syscall.Exec(os.Args[1], os.Args[1:], os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
