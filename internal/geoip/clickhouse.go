// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/state"
)

// Node is a data node's ClickHouse as the engine's own account reaches
// it: over loopback for this host, over HTTPS for the other nodes of a
// cluster.
type Node struct {
	Name   string
	Client *ch.Client
	// Search is the account searches run as there, when the caller
	// knows it: a search checks it may read the dictionaries, so a host
	// whose users.xml predates the grant says what to run.
	Search *ch.Client
}

// ErrNoGrant is a search account that may not read the dictionaries.
var ErrNoGrant = errors.New("the search account may not read the GeoIP dictionaries: its dictGet grant comes with users.xml from 1.4.0; run logline upgrade, or logline tune, on the host")

// canRead says the search account may read a version's dictionaries.
func canRead(ctx context.Context, c *ch.Client, db string, version int) error {
	_, err := c.Query(ctx, fmt.Sprintf("SELECT dictGet(%s, 'loc', tuple(toIPv6('::')))", lit(db+"."+NetDict(version))))
	var ce *ch.Error
	if errors.As(err, &ce) && (ce.Name == "ACCESS_DENIED" || ce.Code == 497) {
		return ErrNoGrant
	}
	return err
}

func q(name string) string {
	return "`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(name) + "`"
}

func lit(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

// IsReplicated says the node is a data node of a cluster: the state
// table there is replicated, so the GeoIP table is too, under the first
// shard's path on every node (as the kept jobs are), and each node
// holds a whole copy whatever its shard.
func IsReplicated(ctx context.Context, c *ch.Client) (bool, error) {
	res, err := c.Query(ctx, "SELECT engine FROM system.tables WHERE database = "+lit(state.MetaDatabase)+" AND name = 'documents'")
	if err != nil {
		return false, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) == 0 {
		return false, nil
	}
	e, _ := res.Rows[0][0].(string)
	return strings.HasPrefix(e, "Replicated"), nil
}

// columns are the table's columns after version, prefix and loc, in
// the order a row is written; each is a location's value.
var columns = []string{"city", "region", "country", "country_code", "continent", "timezone", "postal", "metro", "lat", "lon"}

func (l Location) values() []string {
	return []string{l.City, l.Region, l.Country, l.CountryCode, l.Continent, l.Timezone, l.Postal, l.Metro, l.Lat, l.Lon}
}

func tableDDL(db string, replicated bool) string {
	engine := "MergeTree"
	if replicated {
		engine = "ReplicatedMergeTree(" + lit("/clickhouse/tables/1/"+db+"/"+Table) + ", '{replica}')"
	}
	var cols []string
	for _, c := range columns {
		cols = append(cols, "    "+q(c)+" String")
	}
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (\n    `version` UInt32,\n    `prefix` String,\n    `loc` UInt64,\n%s\n) ENGINE = %s PARTITION BY `version` ORDER BY (`version`, `loc`, `prefix`)",
		q(db), q(Table), strings.Join(cols, ",\n"), engine)
}

// ensureTable makes the table on a node. One of the other kind (a host
// that became a cluster node since) is dropped first when recreate is
// set, which a load does; a search never drops it.
func ensureTable(ctx context.Context, c *ch.Client, db string, replicated, recreate bool) error {
	if recreate {
		res, err := c.Query(ctx, "SELECT engine FROM system.tables WHERE database = "+lit(db)+" AND name = "+lit(Table))
		if err != nil {
			return err
		}
		if len(res.Rows) > 0 {
			e, _ := res.Rows[0][0].(string)
			if strings.HasPrefix(e, "Replicated") != replicated {
				if err := c.Exec(ctx, "DROP TABLE IF EXISTS "+q(db)+"."+q(Table)+" SYNC"); err != nil {
					return err
				}
			}
		}
	}
	return c.Exec(ctx, tableDDL(db, replicated))
}

// batchRows is how many rows one INSERT carries.
const batchRows = 250000

var tsvEscape = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r")

// batcher streams rows into INSERTs of batchRows each.
type batcher struct {
	ctx  context.Context
	c    *ch.Client
	sql  string
	pw   *io.PipeWriter
	bw   *bufio.Writer
	done chan error
	n    int
}

func (b *batcher) row(fields ...string) error {
	if b.pw == nil {
		pr, pw := io.Pipe()
		b.pw, b.bw, b.done = pw, bufio.NewWriterSize(pw, 1<<20), make(chan error, 1)
		go func() {
			err := b.c.InsertFrom(b.ctx, b.sql, pr, map[string]string{"insert_deduplicate": "0", "async_insert": "0"})
			if err != nil {
				pr.CloseWithError(err)
			} else {
				pr.Close()
			}
			b.done <- err
		}()
	}
	for i, f := range fields {
		if i > 0 {
			b.bw.WriteByte('\t') // a failed write shows in Flush or the next Write
		}
		b.bw.WriteString(tsvEscape.Replace(f)) // as above
	}
	if err := b.bw.WriteByte('\n'); err != nil {
		return b.fail(err)
	}
	b.n++
	if b.n >= batchRows {
		return b.flush()
	}
	return nil
}

// fail ends a batch whose writes failed, with the insert's own error
// when it has one.
func (b *batcher) fail(err error) error {
	b.pw.CloseWithError(err)
	if ierr := <-b.done; ierr != nil {
		err = ierr
	}
	b.pw = nil
	return err
}

func (b *batcher) flush() error {
	if b.pw == nil {
		return nil
	}
	if err := b.bw.Flush(); err != nil {
		return b.fail(err)
	}
	b.pw.Close()
	err := <-b.done
	b.pw, b.n = nil, 0
	return err
}

// write loads a file into version's partition on one node: the
// reserved networks with no location first, then the file's networks,
// leaving out those inside a reserved network. progress is told the
// counts every so often.
func write(ctx context.Context, c *ch.Client, db string, version int, src *Source, progress func(Counts)) (Counts, error) {
	var n Counts
	if err := c.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %d", q(db), q(Table), version)); err != nil {
		return n, err
	}
	b := &batcher{ctx: ctx, c: c, sql: fmt.Sprintf("INSERT INTO %s.%s (`version`, `prefix`, `loc`, %s) FORMAT TabSeparated", q(db), q(Table), quoted(columns))}
	v := strconv.Itoa(version)
	empty := Location{}.values()
	for _, p := range reserved {
		if err := b.row(append([]string{v, p.String(), "0"}, empty...)...); err != nil {
			return n, err
		}
		n.Networks++
	}
	err := src.Each(func(r Record) error {
		n.Rows++
		if r.IPv6 {
			n.IPv6++
		} else {
			n.IPv4++
		}
		if r.Loc.empty() {
			n.Skipped++
		} else {
			id := strconv.FormatUint(r.Loc.id(), 10)
			vals := r.Loc.values()
			for _, p := range r.Prefixes {
				if isReserved(p) {
					n.Reserved++
					continue
				}
				if err := b.row(append([]string{v, p.String(), id}, vals...)...); err != nil {
					return err
				}
				n.Networks++
			}
		}
		if progress != nil && n.Rows%10000 == 0 {
			progress(n)
		}
		return ctx.Err()
	})
	if err != nil {
		if b.pw != nil {
			b.fail(err) // the error that stopped the read is the one to report
		}
		return n, err
	}
	if err := b.flush(); err != nil {
		return n, err
	}
	if progress != nil {
		progress(n)
	}
	return n, nil
}

func quoted(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = q(n)
	}
	return strings.Join(out, ", ")
}

// tableCounts are a version's rows and distinct locations on a node.
func tableCounts(ctx context.Context, c *ch.Client, db string, version int) (rows, locations int64, err error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT count(), uniqExactIf(`loc`, `loc` != 0) FROM %s.%s WHERE `version` = %d", q(db), q(Table), version))
	if err != nil {
		return 0, 0, err
	}
	if len(res.Rows) != 1 || len(res.Rows[0]) != 2 {
		return 0, 0, errors.New("no counts")
	}
	return toInt(res.Rows[0][0]), toInt(res.Rows[0][1]), nil
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64) // best effort: ClickHouse quotes 64-bit numbers in JSON
		return n
	}
	n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64) // best effort: as above
	return n
}

func dictDDL(c *ch.Client, db string, version int) []string {
	user, password := c.Credentials()
	auth := ""
	if user != "" {
		auth = " USER " + lit(user) + " PASSWORD " + lit(password)
	}
	source := func(query string) string {
		return "SOURCE(CLICKHOUSE(QUERY " + lit(query) + auth + "))"
	}
	from := fmt.Sprintf("FROM %s.%s WHERE `version` = %d", q(db), q(Table), version)
	var attrs, sel []string
	for _, col := range columns {
		attrs = append(attrs, q(col)+" String")
		sel = append(sel, "any("+q(col)+") AS "+q(col))
	}
	return []string{
		fmt.Sprintf("CREATE DICTIONARY IF NOT EXISTS %s.%s (`prefix` String, `loc` UInt64) PRIMARY KEY `prefix` %s LAYOUT(IP_TRIE()) LIFETIME(0) COMMENT 'logline geoip'",
			q(db), q(NetDict(version)), source("SELECT `prefix`, `loc` "+from)),
		fmt.Sprintf("CREATE DICTIONARY IF NOT EXISTS %s.%s (`loc` UInt64, %s) PRIMARY KEY `loc` %s LAYOUT(HASHED()) LIFETIME(0) COMMENT 'logline geoip'",
			q(db), q(LocDict(version)), strings.Join(attrs, ", "), source("SELECT `loc`, "+strings.Join(sel, ", ")+" "+from+" AND `loc` != 0 GROUP BY `loc`")),
	}
}

// dictState is a dictionary's status on a node ("" when it is not
// there) and its last error.
func dictState(ctx context.Context, c *ch.Client, db, name string) (status, lastErr string, err error) {
	res, err := c.Query(ctx, "SELECT status, last_exception FROM system.dictionaries WHERE database = "+lit(db)+" AND name = "+lit(name))
	if err != nil {
		return "", "", err
	}
	if len(res.Rows) == 0 {
		return "", "", nil
	}
	status, _ = res.Rows[0][0].(string)
	lastErr, _ = res.Rows[0][1].(string)
	return status, lastErr, nil
}

// ready says a version's dictionaries are on a node and loaded. One
// that is there but not loaded yet (ClickHouse loads a dictionary on
// first use, so after a restart) is loaded here, through the engine's
// account, so a search never waits for a City database to load under
// its own time limit. A missing or failed one is not ready.
func ready(ctx context.Context, c *ch.Client, db string, version int) (bool, error) {
	for _, name := range []string{NetDict(version), LocDict(version)} {
		st, _, err := dictState(ctx, c, db, name)
		if err != nil {
			return false, err
		}
		switch st {
		case "LOADED", "LOADED_AND_RELOADING":
		case "NOT_LOADED", "LOADING":
			if err := c.Exec(ctx, "SYSTEM RELOAD DICTIONARY "+q(db)+"."+q(name)); err != nil {
				return false, nil // made again by prepare
			}
			if st, _, err = dictState(ctx, c, db, name); err != nil || st != "LOADED" {
				return false, err
			}
		default:
			return false, nil
		}
	}
	return true, nil
}

// prepare makes a version's dictionaries on one node and loads them,
// once the node's table holds the version's rows whole: on a cluster
// it waits for the node's replica to fetch them first. A node that
// holds fewer is refused, so no search reads a part of a database.
func prepare(ctx context.Context, c *ch.Client, db string, version int, rows int64, replicated bool) error {
	if err := ensureTable(ctx, c, db, replicated, false); err != nil {
		return err
	}
	have, _, err := tableCounts(ctx, c, db, version)
	if err != nil {
		return err
	}
	if have != rows && replicated {
		if err := c.Exec(ctx, "SYSTEM SYNC REPLICA "+q(db)+"."+q(Table)); err != nil {
			return fmt.Errorf("waiting for the GeoIP table's replica: %w", err)
		}
		if have, _, err = tableCounts(ctx, c, db, version); err != nil {
			return err
		}
	}
	if have != rows {
		return fmt.Errorf("the GeoIP table here holds %d of the database's %d rows", have, rows)
	}
	for _, stmt := range dictDDL(c, db, version) {
		name := NetDict(version)
		if strings.Contains(stmt, LocDict(version)) {
			name = LocDict(version)
		}
		// A dictionary made with other credentials, or one that failed,
		// is made again.
		if err := c.Exec(ctx, "DROP DICTIONARY IF EXISTS "+q(db)+"."+q(name)+" SYNC"); err != nil {
			return err
		}
		if err := c.Exec(ctx, stmt); err != nil {
			return err
		}
		if err := c.Exec(ctx, "SYSTEM RELOAD DICTIONARY "+q(db)+"."+q(name)); err != nil {
			return fmt.Errorf("loading the GeoIP dictionary %s: %w", name, err)
		}
		st, lastErr, err := dictState(ctx, c, db, name)
		if err != nil {
			return err
		}
		if st != "LOADED" {
			return fmt.Errorf("the GeoIP dictionary %s did not load (%s): %s", name, st, lastErr)
		}
	}
	return nil
}

var dictRe = regexp.MustCompile(`^geoip_v([0-9]+)_(net|loc)$`)

// dropBelow removes from a node the dictionaries of every version below
// keep (every version when keep is 0), and with partitions their rows
// too; on a cluster one node's partition drop reaches every replica.
func dropBelow(ctx context.Context, c *ch.Client, db string, keep int, partitions bool) error {
	res, err := c.Query(ctx, "SELECT name FROM system.dictionaries WHERE database = "+lit(db)+" AND startsWith(name, 'geoip_v')")
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range res.Rows {
		name, _ := r[0].(string)
		m := dictRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		v, _ := strconv.Atoi(m[1]) // cannot fail: the expression matched digits
		if keep != 0 && v >= keep {
			continue
		}
		if err := c.Exec(ctx, "DROP DICTIONARY IF EXISTS "+q(db)+"."+q(name)); err != nil {
			errs = append(errs, err)
		}
	}
	if !partitions {
		return errors.Join(errs...)
	}
	res, err = c.Query(ctx, "SELECT DISTINCT partition FROM system.parts WHERE database = "+lit(db)+" AND table = "+lit(Table)+" AND active")
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, r := range res.Rows {
		v, err := strconv.Atoi(fmt.Sprint(r[0]))
		if err != nil || (keep != 0 && v >= keep) {
			continue
		}
		if err := c.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %d", q(db), q(Table), v)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
