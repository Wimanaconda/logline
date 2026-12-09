// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "fmt"

// platformDefault is what the agent does with no command: on Unix, say
// how to use it.
func platformDefault() error { return usage() }

// platformCommand runs install and uninstall.
func platformCommand(cmd string, args []string, config, state string) error {
	switch cmd {
	case "install":
		return installCommand(args)
	case "uninstall":
		return uninstallCommand(args)
	}
	return fmt.Errorf("unknown command %q; %w", cmd, usage())
}
