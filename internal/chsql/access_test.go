// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import "testing"

func TestIndexAccess(t *testing.T) {
	cases := []struct {
		patterns []string
		want     string
	}{
		// Only the explicit every-index list lifts the condition; no list
		// at all reads nothing, as an empty one does.
		{EveryIndex, ""},
		{[]string{"*", "_*"}, ""},
		{nil, "0"},
		{[]string{}, "0"},
		{[]string{"*"}, "(NOT startsWith(`index`, '_'))"},
		{[]string{"_*"}, "(startsWith(`index`, '_'))"},
		{[]string{"web"}, "(`index` = 'web')"},
		{[]string{"web", "os"}, "(`index` IN ('web', 'os'))"},
		{[]string{"app-*"}, "(`index` LIKE 'app-%')"},
		// A leading * must not reach the platform's own indexes.
		{[]string{"*-prod"}, "((`index` LIKE '%-prod' AND NOT startsWith(`index`, '_')))"},
		// The underscore is a LIKE wildcard and is escaped.
		{[]string{"_aud*"}, "(`index` LIKE '\\\\_aud%')"},
		{[]string{"*", "_audit"}, "(NOT startsWith(`index`, '_') OR `index` = '_audit')"},
		// The built-in roles' list: every ordinary index and exactly _metrics.
		{[]string{"*", "_metrics"}, "(NOT startsWith(`index`, '_') OR `index` = '_metrics')"},
	}
	for _, c := range cases {
		if got := IndexAccess(c.patterns); got != c.want {
			t.Errorf("IndexAccess(%q) = %s, want %s", c.patterns, got, c.want)
		}
	}
}
