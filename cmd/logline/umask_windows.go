// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

// systemUmask has nothing to set on Windows, which has no umask.
func systemUmask() (previous int) { return 0 }
