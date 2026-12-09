// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strconv"
	"strings"
)

// SedExpr is the expression of `rex mode=sed`: s/regex/replacement/flags
// substitutes, y/from/to/ transliterates. Any character may stand in for
// the slash, as in sed; a backslash before it makes it literal.
type SedExpr struct {
	Op          byte // 's' or 'y'
	Regex       string
	Replacement string
	Global      bool // flag g: every match, not just the first
	Fold        bool // flag i: case-insensitive
}

// ParseSed parses a sed expression for `rex mode=sed`.
func ParseSed(expr string) (*SedExpr, error) {
	if len(expr) < 2 || (expr[0] != 's' && expr[0] != 'y') {
		return nil, fmt.Errorf("a sed expression starts with s/ or y/, got %q", expr)
	}
	delim := expr[1]
	if delim == '\\' || delim == ' ' {
		return nil, fmt.Errorf("bad delimiter %q in sed expression %q", delim, expr)
	}
	var parts []string
	var cur strings.Builder
	for i := 2; i < len(expr); i++ {
		c := expr[i]
		if c == '\\' && i+1 < len(expr) {
			if expr[i+1] == delim {
				cur.WriteByte(delim)
			} else {
				cur.WriteByte(c)
				cur.WriteByte(expr[i+1])
			}
			i++
			continue
		}
		if c == delim && len(parts) < 2 {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if len(parts) < 2 {
		return nil, fmt.Errorf("sed expression %q needs three %q delimiters", expr, delim)
	}
	flags := cur.String()
	sed := &SedExpr{Op: expr[0], Regex: parts[0], Replacement: parts[1]}
	if sed.Op == 'y' {
		if flags != "" {
			return nil, fmt.Errorf("y/// takes no flags, got %q", flags)
		}
		if len([]rune(sed.Regex)) != len([]rune(sed.Replacement)) {
			return nil, fmt.Errorf("y/// needs the same number of characters on both sides, got %q and %q", sed.Regex, sed.Replacement)
		}
		return sed, nil
	}
	if sed.Regex == "" {
		return nil, fmt.Errorf("s/// needs a regular expression")
	}
	for i := 0; i < len(flags); i++ {
		switch c := flags[i]; {
		case c == 'g':
			sed.Global = true
		case c == 'i' || c == 'I':
			sed.Fold = true
		case c >= '0' && c <= '9':
			j := i
			for j < len(flags) && flags[j] >= '0' && flags[j] <= '9' {
				j++
			}
			if n, _ := strconv.Atoi(flags[i:j]); n != 1 { // cannot fail: flags[i:j] is a run of digits
				return nil, fmt.Errorf("s/// replacing only the %s match is not supported yet", flags[i:j]+ordinal(n))
			}
			i = j - 1
		default:
			return nil, fmt.Errorf("unknown s/// flag %q", c)
		}
	}
	return sed, nil
}

func ordinal(n int) string {
	if n%100 >= 11 && n%100 <= 13 {
		return "th"
	}
	switch n % 10 {
	case 1:
		return "st"
	case 2:
		return "nd"
	case 3:
		return "rd"
	}
	return "th"
}
