// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"strings"
	"testing"
)

// FuzzExplain: any regex, a broken or deeply nested one included, is
// explained (as one literal when it cannot be split) without panicking,
// and its tokens cover the regex in order.
func FuzzExplain(f *testing.F) {
	for _, re := range []string{
		`^\w+ \[(?<pid>\d+)\]: for (?P<user>[^ ]+?) from (?:\d{1,3}\.){3}\d{1,3}$`,
		`(?i)(?<method>GET|POST) (?<path>/\S*) HTTP/1\.[01]`,
		`(?s)a.*?b|[^\]\\-]{2,}`,
		`(?<a>(?<b>(?<c>x)))`,
		`(((((`,
		`[`,
		`\`,
		`a{2,1}`,
		strings.Repeat("(", 2000) + "x" + strings.Repeat(")", 2000),
	} {
		f.Add(re)
	}
	f.Fuzz(func(t *testing.T, re string) {
		e := Explain(re)
		var b strings.Builder
		for _, tok := range e.Tokens {
			b.WriteString(tok.Text)
		}
		if b.String() != re {
			t.Fatalf("the tokens spell %q, not the regex %q", b.String(), re)
		}
		_, _ = GroupNames(re) // best effort: only a panic fails
	})
}
