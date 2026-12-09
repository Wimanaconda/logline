// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"context"
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/ch"
)

// Plan returns the ALTER statements that bring an existing events table
// to this version's indexes and codecs: an index that is missing, or
// present under the name with another expression or type, is (dropped
// and) added, then materialized over the existing parts; a column whose
// codec differs is modified, which takes effect as parts are written or
// merged. An operator's own indexes are left alone. The list is empty
// when the table is as Statements would create it.
func Plan(ctx context.Context, client *ch.Client, db string) ([]string, error) {
	table := fmt.Sprintf("`%s`.`events`", db)
	// An ingest node's events table is Distributed over the shards, whose
	// own tables carry the indexes and codecs: nothing to plan here.
	res, err := client.Query(ctx, fmt.Sprintf("SELECT engine FROM system.tables WHERE database = %s AND name = 'events'", quote(db)))
	if err != nil {
		return nil, fmt.Errorf("reading the events table's engine: %w", err)
	}
	if len(res.Rows) > 0 && len(res.Rows[0]) > 0 && fmt.Sprint(res.Rows[0][0]) == "Distributed" {
		return nil, nil
	}
	res, err = client.Query(ctx, fmt.Sprintf("SELECT name, expr, type_full, granularity FROM system.data_skipping_indices WHERE database = %s AND table = 'events'", quote(db)))
	if err != nil {
		return nil, fmt.Errorf("reading the events table's indexes: %w", err)
	}
	have := map[string]Index{}
	for _, row := range res.Rows {
		if len(row) < 4 {
			continue
		}
		have[fmt.Sprint(row[0])] = Index{Name: fmt.Sprint(row[0]), Expr: fmt.Sprint(row[1]), Type: fmt.Sprint(row[2]), Granularity: int(toInt(row[3]))}
	}
	var out []string
	for _, want := range Indexes {
		got, ok := have[want.Name]
		if ok && same(got.Expr, want.Expr) && same(got.Type, want.Type) && got.Granularity == want.Granularity {
			continue
		}
		if ok {
			out = append(out, fmt.Sprintf("ALTER TABLE %s DROP INDEX IF EXISTS %s", table, want.Name))
		}
		out = append(out,
			fmt.Sprintf("ALTER TABLE %s ADD INDEX IF NOT EXISTS %s %s TYPE %s GRANULARITY %d", table, want.Name, want.Expr, want.Type, want.Granularity),
			fmt.Sprintf("ALTER TABLE %s MATERIALIZE INDEX %s", table, want.Name))
	}
	res, err = client.Query(ctx, fmt.Sprintf("SELECT name, compression_codec FROM system.columns WHERE database = %s AND table = 'events'", quote(db)))
	if err != nil {
		return nil, fmt.Errorf("reading the events table's columns: %w", err)
	}
	codecs := map[string]string{}
	for _, row := range res.Rows {
		if len(row) < 2 {
			continue
		}
		codecs[fmt.Sprint(row[0])] = fmt.Sprint(row[1])
	}
	for _, want := range Codecs {
		got, ok := codecs[want.Column]
		if !ok {
			// A column the table does not have is not this reconcile's
			// to add; the install step's CREATE carries it.
			continue
		}
		if !same(got, "CODEC("+want.Codec+")") {
			out = append(out, fmt.Sprintf("ALTER TABLE %s MODIFY COLUMN `%s` CODEC(%s)", table, want.Column, want.Codec))
		}
	}
	return out, nil
}

// Reconcile applies Plan's statements in order and returns them. A
// MATERIALIZE INDEX returns at once and runs as a mutation in the
// background; system.mutations (and `logline doctor`) show it running.
func Reconcile(ctx context.Context, client *ch.Client, db string) ([]string, error) {
	stmts, err := Plan(ctx, client, db)
	if err != nil {
		return nil, err
	}
	for _, s := range stmts {
		if err := client.Exec(ctx, s); err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
	}
	return stmts, nil
}

// Pending returns the mutations still running on the events table, oldest
// first, each as the command text system.mutations shows (an index being
// built, a TTL being re-applied, a delete, ...; Describe words them), and
// the failure reason of the latest that failed, if any.
func Pending(ctx context.Context, client *ch.Client, db string) (running []string, failure string, err error) {
	res, err := client.Query(ctx, fmt.Sprintf("SELECT command, is_done, latest_fail_reason FROM system.mutations WHERE database = %s AND table = 'events' ORDER BY create_time, mutation_id", quote(db)))
	if err != nil {
		return nil, "", fmt.Errorf("reading system.mutations: %w", err)
	}
	for _, row := range res.Rows {
		if len(row) < 3 {
			continue
		}
		if toInt(row[1]) == 0 {
			running = append(running, fmt.Sprint(row[0]))
		}
		if reason := fmt.Sprint(row[2]); reason != "" && failure == "" {
			failure = reason
		}
	}
	return running, failure, nil
}

// Describe words the mutations Pending returns for a reader, from their
// command text: "a skip index being built over the existing events" for a
// MATERIALIZE INDEX, "the retention TTL being re-applied" for a
// MATERIALIZE TTL, a column change, a delete, and so on; a command it
// does not know is quoted as it is. Mutations of one kind are counted
// together, and the kinds are joined in the order they were started.
// system.mutations wraps each command in parentheses and joins the
// commands of one ALTER with ", "; both are taken apart here.
func Describe(commands []string) string {
	type kind struct {
		noun, verb string // "skip index", "being built over the existing events"
		plural     string // "skip indexes"; empty when the noun is not counted
		names      []string
		other      string // a command Describe does not know, as it is
	}
	var kinds []*kind
	find := func(noun, verb string) *kind {
		for _, k := range kinds {
			if k.noun == noun && k.verb == verb && k.other == "" {
				return k
			}
		}
		return nil
	}
	add := func(noun, plural, verb, name string) {
		k := find(noun, verb)
		if k == nil {
			k = &kind{noun: noun, plural: plural, verb: verb}
			kinds = append(kinds, k)
		}
		if name != "" {
			k.names = append(k.names, name)
		}
	}
	for _, c := range splitCommands(commands) {
		word := strings.ToUpper(firstWords(c, 2))
		rest := strings.TrimSpace(c[min(len(c), len(firstWords(c, 2))):])
		switch {
		case word == "MATERIALIZE INDEX":
			add("skip index", "skip indexes", "being built over the existing events", nameOf(rest))
		case word == "MATERIALIZE TTL":
			add("the retention TTL", "", "being re-applied", "")
		case word == "MATERIALIZE COLUMN":
			add("column", "columns", "being filled in", nameOf(rest))
		case word == "MATERIALIZE PROJECTION":
			add("projection", "projections", "being built", nameOf(rest))
		case word == "MODIFY COLUMN":
			add("column", "columns", "being changed", nameOf(rest))
		case word == "DROP COLUMN", word == "CLEAR COLUMN":
			add("column", "columns", "being dropped", nameOf(rest))
		case word == "DROP INDEX", word == "CLEAR INDEX":
			add("skip index", "skip indexes", "being dropped", nameOf(rest))
		case word == "DROP PROJECTION", word == "CLEAR PROJECTION":
			add("projection", "projections", "being dropped", nameOf(rest))
		case word == "RENAME COLUMN":
			add("column", "columns", "being renamed", nameOf(rest))
		case word == "APPLY DELETED", strings.HasPrefix(word, "DELETE"), strings.HasPrefix(strings.ToUpper(c), "UPDATE _ROW_EXISTS = 0 "):
			add("events", "", "being deleted", "")
		case strings.HasPrefix(word, "UPDATE"):
			add("events", "", "being updated", "")
		default:
			kinds = append(kinds, &kind{other: c})
		}
	}
	var parts []string
	for _, k := range kinds {
		switch {
		case k.other != "":
			parts = append(parts, fmt.Sprintf("%q", k.other))
		case k.plural == "":
			parts = append(parts, k.noun+" "+k.verb)
		case len(k.names) > 1:
			parts = append(parts, fmt.Sprintf("%d %s (%s) %s", len(k.names), k.plural, strings.Join(k.names, ", "), k.verb))
		case len(k.names) == 1:
			parts = append(parts, fmt.Sprintf("the %s %s %s", k.noun, k.names[0], k.verb))
		default:
			parts = append(parts, article(k.noun)+" "+k.noun+" "+k.verb)
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// splitCommands takes system.mutations' command text apart: "(A), (B)"
// becomes A and B; a bare command stays as it is.
func splitCommands(commands []string) []string {
	var out []string
	for _, c := range commands {
		c = strings.TrimSpace(c)
		if !strings.HasPrefix(c, "(") {
			if c != "" {
				out = append(out, c)
			}
			continue
		}
		for _, part := range strings.Split(c, "), (") {
			part = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(part, "("), ")"))
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// firstWords returns the first n space-separated words of s as written.
func firstWords(s string, n int) string {
	fields := strings.Fields(s)
	if len(fields) > n {
		fields = fields[:n]
	}
	return strings.Join(fields, " ")
}

// nameOf returns the identifier a command names first (an index or a
// column), without backticks.
func nameOf(rest string) string {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], "`")
}

func article(noun string) string {
	if strings.ContainsAny(noun[:1], "aeiouAEIOU") {
		return "an"
	}
	return "a"
}

// same compares two expressions or codecs as ClickHouse prints them,
// without regard to spaces and backticks.
func same(a, b string) bool {
	norm := func(s string) string {
		return strings.NewReplacer(" ", "", "`", "").Replace(s)
	}
	return norm(a) == norm(b)
}

func quote(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case string:
		var n int64
		_, _ = fmt.Sscan(x, &n) // best effort: a count that does not parse reads as 0
		return n
	}
	return 0
}
