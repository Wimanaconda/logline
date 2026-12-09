// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Test cases for sql-text.yml (`semgrep --test .semgrep`). Not built:
// the go tool skips directories that begin with a dot.
package chsql

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

func roundBefore(a []compiledArg) (string, error) {
	places, err := constString("round", a[1])
	if err != nil {
		return "", err
	}
	// ruleid: logline-sql-raw-text
	return "round(" + a[0].num() + ", " + places + ")", nil
}

func roundAfter(a []compiledArg) (string, error) {
	places, err := constString("round", a[1])
	if err != nil {
		return "", err
	}
	// ok: logline-sql-raw-text
	return "round(" + a[0].num() + ", " + numberSQL(places) + ")", nil
}

func trimChars(a []compiledArg) (string, error) {
	chars, err := constString("trim", a[1])
	if err != nil {
		return "", err
	}
	// ok: logline-sql-raw-text
	return "trim(BOTH " + lit(chars) + " FROM " + a[0].str() + ")", nil
}

func literalSprintf(s *spl.StrLit) string {
	// ruleid: logline-sql-raw-text, logline-sql-hand-quoted
	return fmt.Sprintf("position(_raw, '%s')", s.Value)
}

func literalQuoted(s *spl.StrLit) string {
	// ok: logline-sql-raw-text
	return fmt.Sprintf("position(_raw, %s)", lit(s.Value))
}

func numberText(n *spl.NumLit) string {
	// ruleid: logline-sql-raw-text
	return "toFloat64(" + n.Text + ")"
}

func numberCount(n int) string {
	// ok: logline-sql-raw-text
	return "LIMIT " + strconv.Itoa(n)
}

func builderWrite(sb *strings.Builder, s *spl.StrLit) {
	sb.WriteString("match(_raw, ")
	// ruleid: logline-sql-raw-text
	sb.WriteString(s.Value)
	sb.WriteString(")")
}

func fillValue(cmd *spl.FillnullCmd, expr string) string {
	// ruleid: logline-sql-raw-text
	return "ifNull(" + expr + ", " + cmd.Value + ")"
}

func funcName(c *spl.Call, arg string) string {
	// ruleid: logline-sql-raw-text
	return c.Func + "UTF8(" + arg + ")"
}

func limitRows(cmd *spl.HeadCmd) string {
	// ok: logline-sql-raw-text
	return fmt.Sprintf("LIMIT %d", cmd.N)
}

func q(name string) string {
	// ok: logline-sql-hand-quoted
	return "`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(name) + "`"
}

func lit(s string) string {
	// ok: logline-sql-hand-quoted
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

func dropFeed(db, feed string) string {
	// ruleid: logline-sql-hand-quoted
	return fmt.Sprintf("ALTER TABLE %s.events DROP PARTITION '%s'", q(db), feed)
}

func dropFeedQuoted(db, feed string) string {
	// ok: logline-sql-hand-quoted
	return fmt.Sprintf("ALTER TABLE %s.events DROP PARTITION %s", q(db), lit(feed))
}

func byName(name string) string {
	// ruleid: logline-sql-hand-quoted
	return "SELECT * FROM t WHERE name = '" + name + "'"
}

func column(name string) string {
	// ruleid: logline-sql-hand-quoted
	return "`" + name + "`"
}
