// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import "strings"

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// QuoteValue renders a value as a quoted search literal, escaping what
// the lexer unescapes (backslashes and double quotes), so `field=` +
// QuoteValue(v) parses back to a comparison with v.
func QuoteValue(s string) string {
	return `"` + quoteEscaper.Replace(s) + `"`
}
