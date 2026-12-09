// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import "strings"

// Field-name wildcards, as in `rename *ip AS *_addr` or `fields - trace*`.
// A `*` matches any run of characters, including none.

// WildcardCount is the number of `*` in a field-name pattern.
func WildcardCount(pattern string) int { return strings.Count(pattern, "*") }

// WildcardMatch reports whether a field name matches a pattern.
func WildcardMatch(pattern, name string) bool {
	return len(wildcardCaptures(pattern, name, 1)) > 0
}

// WildcardRename maps a field name through `rename from AS to`. Each `*` in
// to takes the text the matching `*` in from matched; the patterns must
// carry the same number of wildcards. When a name matches from in more than
// one way (two wildcards and a separator that appears twice), the earliest
// split wins, so `*_*` splits "a_b_c" into "a" and "b_c".
func WildcardRename(from, to, name string) (string, bool) {
	caps := wildcardCaptures(from, name, 1)
	if len(caps) == 0 {
		return "", false
	}
	return fillWildcards(to, caps[0]), true
}

// WildcardSources lists the names that `rename from AS to` maps onto
// target, earliest split first. It is the inverse of WildcardRename and is
// usually empty or a single name.
func WildcardSources(from, to, target string) []string {
	var out []string
	seen := map[string]bool{}
	for _, caps := range wildcardCaptures(to, target, -1) {
		src := fillWildcards(from, caps)
		if seen[src] {
			continue
		}
		if got, ok := WildcardRename(from, to, src); ok && got == target {
			seen[src] = true
			out = append(out, src)
		}
	}
	return out
}

func fillWildcards(pattern string, caps []string) string {
	var b strings.Builder
	i := 0
	for _, part := range strings.SplitAfter(pattern, "*") {
		if strings.HasSuffix(part, "*") && i < len(caps) {
			b.WriteString(part[:len(part)-1])
			b.WriteString(caps[i])
			i++
			continue
		}
		b.WriteString(part)
	}
	return b.String()
}

// wildcardCaptures returns the ways name matches pattern, each as the text
// every `*` matched, earliest split first; at most limit of them, or all
// when limit is negative.
func wildcardCaptures(pattern, name string, limit int) [][]string {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		if pattern == name {
			return [][]string{nil}
		}
		return nil
	}
	if !strings.HasPrefix(name, parts[0]) {
		return nil
	}
	var out [][]string
	var walk func(rest string, i int, caps []string)
	walk = func(rest string, i int, caps []string) {
		if limit >= 0 && len(out) >= limit {
			return
		}
		lit := parts[i]
		if i == len(parts)-1 {
			if strings.HasSuffix(rest, lit) {
				out = append(out, append(append([]string(nil), caps...), rest[:len(rest)-len(lit)]))
			}
			return
		}
		for at := 0; at+len(lit) <= len(rest); at++ {
			if rest[at:at+len(lit)] == lit {
				walk(rest[at+len(lit):], i+1, append(caps, rest[:at]))
			}
		}
	}
	walk(name[len(parts[0]):], 1, nil)
	return out
}
