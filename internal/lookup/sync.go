// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"context"
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/ch"
)

// Syncer keeps one ClickHouse table per lookup (lookup_<name>, every
// column a String, a RowColumn with the row's place in the file, the
// CSV's hash in the table comment) so `lookup` and `inputlookup` push
// down as SQL. Push writes one, Drop removes one,
// Reconcile makes the database match the store, and Ensure checks one
// lookup's table before a search uses it (a push that failed while
// ClickHouse was down is repeated then).
type Syncer struct {
	Store  *Store
	Client *ch.Client
	DB     string
}

func q(name string) string {
	return "`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(name) + "`"
}

func lit(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

func (y *Syncer) table(name string) string { return q(y.DB) + "." + q(TableName(name)) }

// RowColumn is the column of a lookup's table that holds each row's
// place in the file, from 0, which `inputlookup` reads in order.
const RowColumn = "__row"

// commentPrefix marks a table in the current layout; a table without it
// (or with an older one) is stale and pushed again.
const commentPrefix = "logline-lookup:2 sha256:"

// Push writes a lookup's table: a new table is filled beside the old one
// and swapped in, so a search in flight reads one or the other whole.
func (y *Syncer) Push(ctx context.Context, t *Table, hash string) error {
	tmp := TableName(t.Name) + "__new"
	cols := make([]string, 0, len(t.Fields)+1)
	for _, f := range t.Fields {
		cols = append(cols, q(f)+" String")
	}
	cols = append(cols, q(RowColumn)+" UInt32")
	if err := y.Client.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s.%s", q(y.DB), q(tmp))); err != nil {
		return err
	}
	ddl := fmt.Sprintf("CREATE TABLE %s.%s (%s) ENGINE = MergeTree ORDER BY tuple() COMMENT %s", q(y.DB), q(tmp), strings.Join(cols, ", "), lit(commentPrefix+hash))
	if err := y.Client.Exec(ctx, ddl); err != nil {
		return err
	}
	const batch = 10000
	for start := 0; start < len(t.Rows); start += batch {
		end := min(start+batch, len(t.Rows))
		rows := make([]map[string]any, 0, end-start)
		for n, r := range t.Rows[start:end] {
			m := make(map[string]any, len(t.Fields)+1)
			for i, f := range t.Fields {
				m[f] = r[i]
			}
			m[RowColumn] = start + n
			rows = append(rows, m)
		}
		if err := y.Client.Insert(ctx, q(y.DB)+"."+q(tmp), rows); err != nil {
			return err
		}
	}
	exists, err := y.exists(ctx, TableName(t.Name))
	if err != nil {
		return err
	}
	if exists {
		if err := y.Client.Exec(ctx, fmt.Sprintf("EXCHANGE TABLES %s.%s AND %s", q(y.DB), q(tmp), y.table(t.Name))); err != nil {
			return err
		}
		return y.Client.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s.%s", q(y.DB), q(tmp)))
	}
	return y.Client.Exec(ctx, fmt.Sprintf("RENAME TABLE %s.%s TO %s", q(y.DB), q(tmp), y.table(t.Name)))
}

// Drop removes a lookup's table.
func (y *Syncer) Drop(ctx context.Context, name string) error {
	return y.Client.Exec(ctx, "DROP TABLE IF EXISTS "+y.table(name))
}

func (y *Syncer) exists(ctx context.Context, table string) (bool, error) {
	res, err := y.Client.Query(ctx, fmt.Sprintf("SELECT count() FROM system.tables WHERE database = %s AND name = %s", lit(y.DB), lit(table)))
	if err != nil {
		return false, err
	}
	return len(res.Rows) == 1 && fmt.Sprint(res.Rows[0][0]) != "0", nil
}

// hashes lists the lookup tables in the database with the hash each
// carries.
func (y *Syncer) hashes(ctx context.Context) (map[string]string, error) {
	res, err := y.Client.Query(ctx, fmt.Sprintf("SELECT name, comment FROM system.tables WHERE database = %s AND name LIKE %s", lit(y.DB), lit(TablePrefix+"%")))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, r := range res.Rows {
		if len(r) < 2 {
			continue
		}
		name, _ := r[0].(string)
		comment, _ := r[1].(string)
		if strings.HasSuffix(name, "__new") {
			continue
		}
		hash := "" // an older layout: stale
		if strings.HasPrefix(comment, commentPrefix) {
			hash = strings.TrimPrefix(comment, commentPrefix)
		}
		out[strings.TrimPrefix(name, TablePrefix)] = hash
	}
	return out, nil
}

// Ensure makes sure one lookup's table is there with the store's
// contents, pushing it when it is missing or stale. It is what a search
// calls before a lookup, so a table lost to a restore or a push that
// failed comes back on first use.
func (y *Syncer) Ensure(ctx context.Context, name string) error {
	m, err := y.Store.Get(name)
	if err != nil {
		return err
	}
	have, err := y.hashes(ctx)
	if err != nil {
		return err
	}
	if have[name] == m.Hash {
		return nil
	}
	t, err := y.Store.Read(name)
	if err != nil {
		return err
	}
	return y.Push(ctx, t, m.Hash)
}

// Reconcile makes the database's lookup tables match the store: stale
// or missing ones are pushed, tables without a lookup are dropped. It
// returns how many it pushed and dropped.
func (y *Syncer) Reconcile(ctx context.Context) (pushed, dropped int, err error) {
	all, err := y.Store.List()
	if err != nil {
		return 0, 0, err
	}
	have, err := y.hashes(ctx)
	if err != nil {
		return 0, 0, err
	}
	want := map[string]bool{}
	for _, m := range all {
		want[m.Name] = true
		if have[m.Name] == m.Hash {
			continue
		}
		t, err := y.Store.Read(m.Name)
		if err != nil {
			return pushed, dropped, err
		}
		if err := y.Push(ctx, t, m.Hash); err != nil {
			return pushed, dropped, fmt.Errorf("lookup %s: %w", m.Name, err)
		}
		pushed++
	}
	for name := range have {
		if want[name] {
			continue
		}
		if err := y.Drop(ctx, name); err != nil {
			return pushed, dropped, fmt.Errorf("lookup %s: %w", name, err)
		}
		dropped++
	}
	return pushed, dropped, nil
}
