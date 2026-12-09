// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"
)

// The distributed forms (docs/CLUSTER.md, "Step two: shards";
// docs/decisions/CLUSTER-STEP-TWO.md).
//
// On a cluster whose events table is split across shards, Options.Cluster
// names the ClickHouse cluster and the query is compiled in two parts.
// The base search and every streaming command after it (search, where,
// eval, rex, fields, rename, table, bin, lookup, and the rest that work
// row by row) make the shard-side query, which each shard runs over its
// own events table; the initiator reads it with
// `cluster(<name>, view(<query>))`, which sends the query to one replica
// of every shard and unions what comes back. The first command that
// needs every row at once decides how the two parts meet:
//
//   - stats, chart and timechart aggregate in two stages: each shard
//     groups its rows and returns aggregate states (the -State form of
//     every function), and the initiator groups the states by the same
//     keys and finishes them (the -Merge form). A shard's rows never
//     cross the network; its states do, one row per group.
//   - top and rare are a count by their fields, so they aggregate the
//     same way; the ranking, the percent and the limit run on the merged
//     counts.
//   - sort with a limit, head and dedup run on each shard first, so a
//     shard sends at most what the whole keeps, then again over the
//     union, which is exact for all three.
//   - eventstats, streamstats and head with a condition are window
//     functions over the whole result: the shards send their rows and the
//     command runs on the initiator.
//   - A search with none of these gathers at the end, with Finish's
//     order and cap on each shard and again over the union.
//
// Once the two parts have met, the rest of the query runs on the
// initiator as on one host. Subsearches are resolved into literals before
// compilation and join and append run in the engine, so no form of this
// needs a correlated subquery, and `GLOBAL IN` and `GLOBAL JOIN` do not
// appear. A lookup joins the lookup table of the shard it runs on; every
// data node keeps its own copy of every lookup table (D128-8), so the
// join finds it there.

// shardAgg renders one aggregate function call for the layer being
// built. On one host, or once the shards have been gathered, it is the
// call itself. On the shard side it adds the call's -State form to the
// pending shard-side columns and returns its -Merge form over that
// column, for the initiator's layer; aggregate builds both layers from
// them. A parametric call, `quantileExact(0.5)(x)`, keeps its parameters
// on both forms.
func (b *Builder) shardAgg(call string) string {
	if !b.shards {
		return call
	}
	name, params, args := splitCall(call)
	col := fmt.Sprintf("`__s%d`", len(b.states)+1)
	b.states = append(b.states, name+"State"+params+args+" AS "+col)
	return name + "Merge" + params + "(" + col + ")"
}

// splitCall takes an aggregate function call apart: the function's
// name, its parameter list when it is parametric ("(0.5)" of
// quantileExact(0.5)(x), "" otherwise) and its argument list with the
// parentheses ("(x)").
func splitCall(call string) (name, params, args string) {
	open := strings.IndexByte(call, '(')
	if open < 0 {
		return call, "", "()"
	}
	name = call[:open]
	closing := closeParen(call, open)
	if closing+1 < len(call) && call[closing+1] == '(' {
		return name, call[open : closing+1], call[closing+1:]
	}
	return name, "", call[open:]
}

// closeParen is the index of the parenthesis that closes the one at open,
// skipping single-quoted literals; len(s)-1 when none closes it.
func closeParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '\'':
			for i++; i < len(s) && s[i] != '\''; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(s) - 1
}

// aggregate renders a grouping layer: keys are its `expr AS name` items,
// keyNames the names they group by, aggs the aggregate items (built over
// shardAgg calls), where the condition on the rows read, and rest the
// clauses after the GROUP BY (an ORDER BY, a LIMIT). On one host it is
// one layer. On the shard side it is two: the keys and the pending
// aggregate states grouped on every shard, then the initiator's layer
// over the gathered states, grouped by the key names, with rest. The
// caller commits what is returned.
func (b *Builder) aggregate(keys, keyNames, aggs []string, where string, rest ...string) string {
	group := ""
	if len(keyNames) > 0 {
		group = "GROUP BY " + strings.Join(keyNames, ", ")
	}
	if !b.shards {
		return b.wrap(strings.Join(append(append([]string{}, keys...), aggs...), ", "), append([]string{where, group}, rest...)...)
	}
	b.sql = b.wrap(strings.Join(append(append([]string{}, keys...), b.states...), ", "), where, group)
	b.states = nil
	b.n++
	b.begin()
	b.gather = true
	merged := make([]string, 0, len(keyNames)+len(aggs))
	for _, k := range keyNames {
		merged = append(merged, k)
	}
	merged = append(merged, aggs...)
	return b.wrap(strings.Join(merged, ", "), append([]string{group}, rest...)...)
}

// twice renders a layer whose clauses hold on each shard and on the
// whole, an order with a limit: on one host it is one layer; on the shard
// side the layer runs on every shard first, keeping every column, then
// again over the union. clauses is called for each layer, since the
// clauses name the layer they read from. The caller commits what is
// returned.
func (b *Builder) twice(selectList string, clauses func() []string) string {
	if !b.shards {
		return b.wrap(selectList, clauses()...)
	}
	b.sql = b.wrap("*", clauses()...)
	b.n++
	b.begin()
	b.gather = true
	return b.wrap(selectList, clauses()...)
}

// gatherFirst makes the next layer read the union of the shards' rows,
// for a command that needs every row at once. Nothing on one host.
func (b *Builder) gatherFirst() {
	if b.shards {
		b.gather = true
	}
}
