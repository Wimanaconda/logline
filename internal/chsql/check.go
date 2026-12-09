// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"
)

// ShapeOptions say what CheckShape holds a statement to.
type ShapeOptions struct {
	// Database and Table name the events table ("logline" and "events"
	// when empty).
	Database, Table string
	// Indexes is the index list the search was compiled with: its
	// IndexAccess condition must be one of the top-level conditions of
	// every read of the events table. nil checks no index condition.
	Indexes []string
	// Marker, when set, is text the search's strings carry (a test
	// wraps every string of a search in it): it must never appear in the
	// statement outside a quoted literal or a quoted identifier, in any
	// case. The statement's own text never holds it.
	Marker string
}

// CheckShape re-reads a compiled statement and checks the invariants
// every statement the compiler writes holds, whatever the search:
//
//   - every quoted literal and identifier ('...', `...`, "...") is
//     closed, and outside them there is no comment ("--", "/*", "#"),
//     no ";", no NUL byte and no "$" (a heredoc string's start);
//   - parentheses balance;
//   - every read of the events table is FROM db.table WHERE c1 AND c2
//     ..., with no OR at the top level of the WHERE, and with the index
//     list's condition as one of the c's;
//   - the marker the search's strings carry appears only inside quotes.
//
// The fuzz tests and the corpus run every statement through it.
func CheckShape(sql string, o ShapeOptions) error {
	if o.Database == "" {
		o.Database = "logline"
	}
	if o.Table == "" {
		o.Table = "events"
	}
	masked, err := maskQuoted(sql)
	if err != nil {
		return err
	}
	depth := 0
	for i := 0; i < len(masked); i++ {
		c := masked[i]
		switch {
		case strings.HasPrefix(masked[i:], "--"), strings.HasPrefix(masked[i:], "/*"), c == '#':
			return fmt.Errorf("a comment at %d: %q", i, excerptAt(sql, i))
		case c == ';':
			return fmt.Errorf("a second statement at %d: %q", i, excerptAt(sql, i))
		case c == 0:
			return fmt.Errorf("a NUL byte at %d", i)
		case c == '$':
			return fmt.Errorf("a $ outside quotes at %d: %q", i, excerptAt(sql, i))
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("a parenthesis closed before it opened at %d: %q", i, excerptAt(sql, i))
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("%d parentheses left open", depth)
	}
	if err := checkEventReads(sql, masked, o); err != nil {
		return err
	}
	if o.Marker != "" {
		if i := strings.Index(strings.ToLower(masked), strings.ToLower(o.Marker)); i >= 0 {
			return fmt.Errorf("a string of the search outside quotes at %d: %q", i, excerptAt(sql, i))
		}
	}
	return nil
}

// maskQuoted is sql with the inside of every quoted literal and
// identifier blanked out, quotes kept, so that what is left is the
// statement's own text at the same offsets. It reads ClickHouse's
// quoting: backslash escapes and a doubled quote.
func maskQuoted(sql string) (string, error) {
	b := []byte(sql)
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c != '\'' && c != '`' && c != '"' {
			continue
		}
		end := -1
		for j := i + 1; j < len(b); j++ {
			if b[j] == '\\' {
				j++
				continue
			}
			if b[j] == c {
				if j+1 < len(b) && b[j+1] == c {
					j++
					continue
				}
				end = j
				break
			}
		}
		if end < 0 {
			return "", fmt.Errorf("the quote at %d is never closed: %q", i, excerptAt(sql, i))
		}
		for j := i + 1; j < end; j++ {
			b[j] = ' '
		}
		i = end
	}
	return string(b), nil
}

// checkEventReads checks every read of the events table: FROM it, then
// a WHERE whose top level is conditions joined by AND, the index list's
// among them.
func checkEventReads(sql, masked string, o ShapeOptions) error {
	table := q(o.Database) + "." + q(o.Table)
	want := ""
	if o.Indexes != nil {
		want = IndexAccess(o.Indexes)
	}
	for at := 0; ; {
		i := strings.Index(sql[at:], table)
		if i < 0 {
			return nil
		}
		i += at
		at = i + len(table)
		if masked[i] != '`' {
			continue // the text inside a quoted literal
		}
		if !strings.HasSuffix(strings.TrimRight(masked[:i], " \n\t"), "FROM") {
			return fmt.Errorf("the events table is read other than FROM it at %d: %q", i, excerptAt(sql, i))
		}
		rest := masked[at:]
		trimmed := strings.TrimLeft(rest, " \n\t")
		if !strings.HasPrefix(trimmed, "WHERE ") && !strings.HasPrefix(trimmed, "WHERE\n") {
			return fmt.Errorf("a read of the events table without WHERE at %d: %q", i, excerptAt(sql, i))
		}
		start := at + (len(rest) - len(trimmed)) + len("WHERE")
		conds, err := topLevelAnd(masked, start)
		if err != nil {
			return fmt.Errorf("the WHERE at %d: %w: %q", start, err, excerptAt(sql, start))
		}
		if want == "" {
			continue
		}
		found := false
		for _, c := range conds {
			if strings.TrimSpace(sql[c[0]:c[1]]) == want {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("a read of the events table at %d lacks the index condition %s at the top of its WHERE", i, want)
		}
	}
}

// whereEnds are the words that end a WHERE at its own level.
var whereEnds = []string{"GROUP BY", "ORDER BY", "LIMIT", "SETTINGS", "UNION", "HAVING", "WINDOW", "QUALIFY", "FORMAT", "INTO"}

// topLevelAnd splits the WHERE that starts at start into its top-level
// conditions (byte ranges in masked), failing on an OR or XOR at its top
// level. The WHERE ends at the parenthesis that closes its query, at a
// word of whereEnds at its level, or at the end.
func topLevelAnd(masked string, start int) ([][2]int, error) {
	var out [][2]int
	depth, from := 0, start
	word := func(i int, w string) bool {
		if !strings.HasPrefix(masked[i:], w) {
			return false
		}
		before := i == 0 || !identByte(masked[i-1])
		after := i+len(w) >= len(masked) || !identByte(masked[i+len(w)])
		return before && after
	}
	// anyCase is the operator w in any case; or( and xor( are
	// functions, one condition each.
	anyCase := func(i int, w string) bool {
		if i+len(w) > len(masked) || !strings.EqualFold(masked[i:i+len(w)], w) {
			return false
		}
		if i > 0 && identByte(masked[i-1]) || i+len(w) < len(masked) && identByte(masked[i+len(w)]) {
			return false
		}
		next := strings.TrimLeft(masked[i+len(w):], " \n\t")
		return !strings.HasPrefix(next, "(")
	}
	i := start
	for ; i < len(masked); i++ {
		c := masked[i]
		if c == '(' {
			depth++
			continue
		}
		if c == ')' {
			if depth == 0 {
				break
			}
			depth--
			continue
		}
		if depth > 0 {
			continue
		}
		if anyCase(i, "OR") || anyCase(i, "XOR") {
			return nil, fmt.Errorf("an OR at its top level")
		}
		end := false
		for _, w := range whereEnds {
			if word(i, w) {
				end = true
				break
			}
		}
		if end {
			break
		}
		if word(i, "AND") {
			out = append(out, [2]int{from, i})
			from = i + len("AND")
			i = from - 1
		}
	}
	out = append(out, [2]int{from, i})
	return out, nil
}

func identByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func excerptAt(s string, i int) string {
	lo, hi := max(0, i-40), min(len(s), i+40)
	return s[lo:hi]
}
