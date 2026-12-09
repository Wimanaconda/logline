// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package support

// openFlags: no FIFOs to wait on here.
const openFlags = 0
