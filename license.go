// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package logline carries the text of the license Logline is released
// under, the Apache License 2.0, so the binary can print it (`logline
// license agreement`, kept for compatibility until 2.0).
package logline

import _ "embed"

// License is the text of LICENSE as this binary was built with it.
//
//go:embed LICENSE
var License string
