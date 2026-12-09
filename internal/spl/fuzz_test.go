// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// corpusQueries are the corpus searches (testdata/corpus/*/query.spl),
// the seeds of the fuzz tests that read searches.
func corpusQueries(f *testing.F) []string {
	f.Helper()
	dirs, err := filepath.Glob(filepath.Join("..", "..", "testdata", "corpus", "*", "query.spl"))
	if err != nil || len(dirs) == 0 {
		f.Fatalf("no corpus searches: %v", err)
	}
	var out []string
	for _, p := range dirs {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		out = append(out, strings.TrimSpace(string(b)))
	}
	return out
}

// FuzzParse: whatever the text, Parse returns a pipeline or an error,
// never panics or runs out of stack, and what it returns nests no deeper
// than MaxDepth and formats.
func FuzzParse(f *testing.F) {
	for _, q := range corpusQueries(f) {
		f.Add(q)
	}
	for _, q := range []string{
		"index=web " + strings.Repeat("(", MaxDepth+1),
		"index=web | eval x = " + strings.Repeat("-", 200) + "1",
		"index=web [search index=web [search index=web | return host] | return host]",
		"index=web | foreach f_* [eval <<FIELD>> = '<<FIELD>>' * 2]",
		`index=web | where match(x, "\\d+") AND NOT y IN ("a", "b")`,
		"| makeresults count=3 | eval x = round(1.5, \"1\")",
	} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, q string) {
		pl, err := ParseExpanded(q)
		if err != nil {
			if _, ok := err.(*ParseError); !ok {
				t.Fatalf("an error that is not a *ParseError: %T %v", err, err)
			}
			return
		}
		if err := CheckDepth(pl); err != nil {
			t.Fatalf("the parser built a pipeline deeper than MaxDepth: %v", err)
		}
		_ = Format(pl)
	})
}

// FuzzTimeModifier: a time modifier (earliest=, latest=,
// relative_time) parses to a time or an error, never panics.
func FuzzTimeModifier(f *testing.F) {
	for _, s := range []string{
		"now", "0", "-24h", "-24h@h", "@d", "-1d@w1", "+3h", "-7d@d+8h", "1731000000", "1731000000.5",
		"11/05/2026:12:00:00", "rt-5m", "-1mon@mon", "-1q@q", "-1y@y", "@w0", "-30s@m", "now-1d",
		"-99999999999999y", "@w9", "+-1d", "",
	} {
		f.Add(s)
	}
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		zone = time.FixedZone("EST", -5*3600)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseTimeIn(s, now, time.UTC) // best effort: only a panic fails
		_, _ = ParseTimeIn(s, now, zone)     // best effort: only a panic fails
		if steps, err := ParseRelative(s); err == nil {
			_ = ApplyRelative(steps, now)
		}
	})
}
