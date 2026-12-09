// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package support

import "syscall"

// openFlags keep an open of a FIFO from waiting for a writer.
const openFlags = syscall.O_NONBLOCK
