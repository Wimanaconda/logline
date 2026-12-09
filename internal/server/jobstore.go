// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/state"
)

// ---- jobs kept in ClickHouse ------------------------------------------------------------
// A job that ends is written to ClickHouse: its record, and a done job's
// rows, so it outlives the engine and any engine of a cluster reads it
// (docs/JOBS.md, "Kept in ClickHouse"; D134-1 to 3). On a cluster the
// tables are in the shared state database, replicated at the first
// shard's path as the state table is; on one host in the events
// database.

const (
	// jobHistory is how long a job's record is kept after it ends.
	jobHistory = 7 * 24 * time.Hour
	// jobsInMemory is the most rows a kept job also holds in the
	// engine's memory; a larger result is read from ClickHouse.
	jobsInMemory = 2000
	// jobRowsBatch is how many rows one insert writes.
	jobRowsBatch = 5000
	// jobListMax bounds the kept jobs a list reads.
	jobListMax = 200
)

// jobStore reads and writes the kept jobs. Every method is a no-op
// error when the tables could not be made.
type jobStore struct {
	client *ch.Client
	logger *slog.Logger

	once sync.Once
	db   string
	err  error
}

func newJobStore(client *ch.Client, logger *slog.Logger) *jobStore {
	return &jobStore{client: client, logger: logger}
}

// ready makes the tables once: in logline_meta, replicated, when the
// state's own table there is (a cluster), else in the events database.
func (js *jobStore) ready(ctx context.Context) error {
	js.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		db, engine := js.client.Database, "MergeTree"
		res, err := js.client.Query(ctx, "SELECT engine FROM system.tables WHERE database = '"+state.MetaDatabase+"' AND name = 'documents'")
		if err != nil {
			js.err = err
			return
		}
		replicated := false
		if len(res.Rows) > 0 {
			db = state.MetaDatabase
			e, _ := res.Rows[0][0].(string)
			replicated = strings.HasPrefix(e, "Replicated")
		}
		if db == "" {
			db = "logline"
		}
		js.db = db
		path := func(table string) string {
			if !replicated {
				return engine
			}
			// The first shard's path, written out: one copy for the
			// cluster, whatever shard the engine is on.
			return fmt.Sprintf("ReplicatedMergeTree('/clickhouse/tables/1/%s/%s', '{replica}')", db, table)
		}
		replacing := func(table, version string) string {
			if !replicated {
				return "ReplacingMergeTree(`" + version + "`)"
			}
			return fmt.Sprintf("ReplicatedReplacingMergeTree('/clickhouse/tables/1/%s/%s', '{replica}', `%s`)", db, table, version)
		}
		for _, stmt := range []string{
			fmt.Sprintf("CREATE TABLE IF NOT EXISTS `%s`.`jobs` (\n"+
				"    `id` String,\n    `owner` String,\n    `state` LowCardinality(String),\n"+
				"    `created` DateTime64(3, 'UTC'),\n    `finished` DateTime64(3, 'UTC'),\n    `expires` DateTime64(3, 'UTC'),\n"+
				"    `version` UInt64,\n    `deleted` UInt8,\n    `doc` String CODEC(ZSTD(3))\n"+
				") ENGINE = %s ORDER BY `id` TTL %s", db, replacing("jobs", "version"), jobRecordTTL),
			fmt.Sprintf("CREATE TABLE IF NOT EXISTS `%s`.`job_rows` (\n"+
				"    `id` String,\n    `seq` UInt32,\n    `row` String CODEC(ZSTD(3)),\n    `expires` DateTime64(3, 'UTC')\n"+
				") ENGINE = %s ORDER BY (`id`, `seq`) TTL toDateTime(`expires`)", db, path("job_rows")),
			// A shared job's rows, copied out of job_rows with the share's
			// expiry (jobshare.go, D358-2); sharing again copies them once
			// more with a later expiry, and the newest copy of a row wins.
			fmt.Sprintf("CREATE TABLE IF NOT EXISTS `%s`.`job_rows_shared` (\n"+
				"    `id` String,\n    `seq` UInt32,\n    `row` String CODEC(ZSTD(3)),\n    `expires` DateTime64(3, 'UTC')\n"+
				") ENGINE = %s ORDER BY (`id`, `seq`) TTL toDateTime(`expires`)", db, replacing("job_rows_shared", "expires")),
		} {
			if err := js.client.Exec(ctx, stmt); err != nil {
				js.err = fmt.Errorf("the kept jobs' tables: %w", err)
				return
			}
		}
		js.err = js.migrateRecordTTL(ctx, db)
	})
	return js.err
}

// jobRecordTTL keeps a job's record a week after the job ended, or
// until its result expires when that is later: a shared job's record
// lives as long as its share (D358-2).
const jobRecordTTL = "greatest(toDateTime(`finished`) + toIntervalDay(7), toDateTime(`expires`))"

// migrateRecordTTL moves a jobs table made before 1.4.0, whose record
// lived a week after the job ended whatever its expiry, to
// jobRecordTTL. No part is rewritten (materialize_ttl_after_modify =
// 0): every record written before had an expiry within the hour after
// the job ended, so the TTL its part carries is already the new one's.
// On a cluster the table is replicated and the change reaches every
// replica through Keeper; each engine looks first, so only the first
// to start alters it.
func (js *jobStore) migrateRecordTTL(ctx context.Context, db string) error {
	res, err := js.client.Query(ctx, "SELECT engine_full FROM system.tables WHERE database = "+sqlQuote(db)+" AND name = 'jobs'")
	if err != nil {
		return fmt.Errorf("the kept jobs' table: %w", err)
	}
	if len(res.Rows) == 0 {
		return nil
	}
	if full, _ := res.Rows[0][0].(string); strings.Contains(full, "greatest(") {
		return nil
	}
	if err := js.client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`jobs` MODIFY TTL %s SETTINGS materialize_ttl_after_modify = 0", db, jobRecordTTL)); err != nil {
		return fmt.Errorf("the kept jobs' record lifetime: %w", err)
	}
	js.logger.Info("kept jobs: a record now lives as long as a shared job's result", "database", db)
	return nil
}

// keptJob is a job's record as kept: what the view shows, the request,
// the result's summary without its rows (or the error), the index list
// it ran with, and the column types a slice needs back.
type keptJob struct {
	View    JobView         `json:"view"`
	Owner   jobs.Owner      `json:"owner"`
	Request SearchRequest   `json:"request"`
	Result  *SearchResponse `json:"result,omitempty"`
	Indexes []string        `json:"indexes,omitempty"`
	// Times and Ints name the columns whose values were times and whole
	// numbers in the engine's table.
	Times []string `json:"times,omitempty"`
	Ints  []string `json:"ints,omitempty"`
	// Rows says the rows were written (a done job's).
	Rows bool `json:"rows,omitempty"`
	// Share is the job's share while it is shared (jobshare.go): its
	// rows are then read from job_rows_shared, and View.Expires is the
	// share's end.
	Share *jobShare `json:"share,omitempty"`
}

func dt(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }

// save writes a finished job, and a done one's rows first, so a record
// never names rows that are not there.
func (js *jobStore) save(ctx context.Context, snap jobs.Snapshot) error {
	if err := js.ready(ctx); err != nil {
		return err
	}
	k := keptJob{View: jobView(snap), Owner: snap.Owner, Request: snap.Request.(SearchRequest)}
	k.Owner.IP = ""
	expires := snap.Expires
	if res, ok := snap.Result.(*SearchResponse); ok && snap.State == jobs.Done {
		k.Indexes = res.Indexes
		k.Times, k.Ints = columnKinds(res)
		if err := js.writeRows(ctx, snap.ID, res.Rows, expires); err != nil {
			return err
		}
		k.Rows = true
		sum := *res
		sum.Rows, sum.Table = nil, nil
		k.Result = &sum
	}
	_, err := js.writeRecord(ctx, k)
	return err
}

// writeRecord writes a new version of a job's record from k: its view's
// state, times and expiry in the columns, k whole in the doc. It
// returns the version written.
func (js *jobStore) writeRecord(ctx context.Context, k keptJob) (uint64, error) {
	doc, err := json.Marshal(k)
	if err != nil {
		return 0, err
	}
	var finished, expires time.Time
	if k.View.Finished != nil {
		finished = *k.View.Finished
	}
	if k.View.Expires != nil {
		expires = *k.View.Expires
	}
	version := uint64(time.Now().UnixNano())
	row := map[string]any{"id": k.View.ID, "owner": k.Owner.User, "state": k.View.State, "created": dt(k.View.Created),
		"finished": dt(finished), "expires": dt(expires), "version": version, "deleted": 0, "doc": string(doc)}
	return version, js.client.InsertWith(ctx, "`"+js.db+"`.`jobs`", []map[string]any{row}, map[string]string{"async_insert": "0"})
}

func (js *jobStore) writeRows(ctx context.Context, id string, rows []map[string]any, expires time.Time) error {
	batch := make([]map[string]any, 0, min(len(rows), jobRowsBatch))
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := js.client.InsertWith(ctx, "`"+js.db+"`.`job_rows`", batch, map[string]string{"async_insert": "0"})
		batch = batch[:0]
		return err
	}
	for i, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		batch = append(batch, map[string]any{"id": id, "seq": i, "row": string(b), "expires": dt(expires)})
		if len(batch) == jobRowsBatch {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// columnKinds names the columns whose values in the engine's table were
// all times, or all whole numbers.
func columnKinds(res *SearchResponse) (times, ints []string) {
	if res.Table == nil {
		return nil, nil
	}
	for _, c := range res.Columns {
		isTime, isInt, any := true, true, false
		for _, r := range res.Table.Rows {
			v, ok := r[c]
			if !ok || v == nil {
				continue
			}
			any = true
			switch v.(type) {
			case time.Time:
				isInt = false
			case int, int64, int32, uint64, uint32:
				isTime = false
			default:
				isTime, isInt = false, false
			}
		}
		if any && isTime {
			times = append(times, c)
		} else if any && isInt {
			ints = append(ints, c)
		}
	}
	return times, ints
}

var errNoKeptJob = errors.New("no such kept job")

func sqlQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// get reads a job's record.
func (js *jobStore) get(ctx context.Context, id string) (keptJob, error) {
	if err := js.ready(ctx); err != nil {
		return keptJob{}, err
	}
	res, err := js.client.Query(ctx, "SELECT argMax(doc, version), argMax(deleted, version) FROM `"+js.db+"`.`jobs` WHERE id = "+sqlQuote(id)+" GROUP BY id")
	if err != nil {
		return keptJob{}, err
	}
	if len(res.Rows) == 0 || toInt(res.Rows[0][1]) != 0 {
		return keptJob{}, errNoKeptJob
	}
	var k keptJob
	doc, _ := res.Rows[0][0].(string)
	if err := json.Unmarshal([]byte(doc), &k); err != nil {
		return keptJob{}, fmt.Errorf("job %s: %w", id, err)
	}
	return k, nil
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case uint64:
		return int64(x)
	case string:
		var n int64
		fmt.Sscan(x, &n) // best effort: a value that does not read is 0
		return n
	}
	return 0
}

// list reads the newest records, one owner's or everyone's ("").
func (js *jobStore) list(ctx context.Context, owner string) ([]keptJob, error) {
	if err := js.ready(ctx); err != nil {
		return nil, err
	}
	where := ""
	if owner != "" {
		where = " WHERE owner = " + sqlQuote(owner)
	}
	res, err := js.client.Query(ctx, fmt.Sprintf("SELECT doc FROM (SELECT argMax(doc, version) AS doc, argMax(deleted, version) AS deleted, argMax(created, version) AS created FROM `%s`.`jobs`%s GROUP BY id) WHERE deleted = 0 ORDER BY created DESC LIMIT %d", js.db, where, jobListMax))
	if err != nil {
		return nil, err
	}
	out := make([]keptJob, 0, len(res.Rows))
	for _, r := range res.Rows {
		var k keptJob
		doc, _ := r[0].(string)
		if json.Unmarshal([]byte(doc), &k) == nil {
			out = append(out, k)
		}
	}
	return out, nil
}

// remove forgets a job: its record marked deleted and its rows dropped.
func (js *jobStore) remove(ctx context.Context, id string, owner string) error {
	if err := js.ready(ctx); err != nil {
		return err
	}
	row := map[string]any{"id": id, "owner": owner, "state": "deleted", "created": dt(time.Now()), "finished": dt(time.Now()), "expires": dt(time.Now()),
		"version": uint64(time.Now().UnixNano()), "deleted": 1, "doc": "{}"}
	if err := js.client.InsertWith(ctx, "`"+js.db+"`.`jobs`", []map[string]any{row}, map[string]string{"async_insert": "0"}); err != nil {
		return err
	}
	if err := js.client.Exec(ctx, "DELETE FROM `"+js.db+"`.`job_rows` WHERE id = "+sqlQuote(id)); err != nil {
		return err
	}
	return js.client.Exec(ctx, "DELETE FROM `"+js.db+"`.`job_rows_shared` WHERE id = "+sqlQuote(id))
}

// rowsQuery is the SQL that reads a page of a job's rows in order; count
// 0 is every row from offset. A shared job's are read from its copy,
// where a row shared twice may be there twice until a merge keeps the
// newer: LIMIT 1 BY reads it once.
func (js *jobStore) rowsQuery(id string, offset, count int, shared bool) string {
	table := "job_rows"
	if shared {
		table = "job_rows_shared"
	}
	q := fmt.Sprintf("SELECT `row` FROM `%s`.`%s` WHERE id = %s AND seq >= %d", js.db, table, sqlQuote(id), offset)
	if count > 0 {
		q += fmt.Sprintf(" AND seq < %d", offset+count)
	}
	q += " ORDER BY seq"
	if shared {
		q += " LIMIT 1 BY seq"
	}
	return q
}

// rows reads a page of a job's rows as the API answers them.
func (js *jobStore) rows(ctx context.Context, id string, offset, count int, shared bool) ([]map[string]any, error) {
	if err := js.ready(ctx); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if _, err := js.client.QueryTo(ctx, js.rowsQuery(id, offset, count, shared)+" FORMAT TabSeparatedRaw", &buf); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	sc := bufio.NewScanner(&buf)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	for sc.Scan() {
		var r map[string]any
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.UseNumber()
		if err := dec.Decode(&r); err != nil {
			return nil, err
		}
		out = append(out, plainNumbers(r))
	}
	return out, sc.Err()
}

// plainNumbers turns json.Number back into the int64 or float64 the
// API writes.
func plainNumbers(r map[string]any) map[string]any {
	for k, v := range r {
		r[k] = plainValue(v)
	}
	return r
}

func plainValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64() // cannot fail: the decoder read it as a number
		return f
	case []any:
		for i := range x {
			x[i] = plainValue(x[i])
		}
	}
	return v
}

// stream copies a job's rows from ClickHouse, one JSON object per line,
// to each, a row at a time, as they arrive.
func (js *jobStore) stream(ctx context.Context, id string, shared bool, each func(line []byte) error) error {
	if err := js.ready(ctx); err != nil {
		return err
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := js.client.QueryTo(ctx, js.rowsQuery(id, 0, 0, shared)+" FORMAT TabSeparatedRaw", pw)
		pw.CloseWithError(err)
		done <- err
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	for sc.Scan() {
		if err := each(sc.Bytes()); err != nil {
			pr.CloseWithError(err)
			<-done
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return <-done
}

// table rebuilds a kept job's engine table for a slice: its rows with
// the times and whole numbers as they were.
func (js *jobStore) table(ctx context.Context, k keptJob, shared bool) (*exec.Table, error) {
	rows, err := js.rows(ctx, k.View.ID, 0, 0, shared)
	if err != nil {
		return nil, err
	}
	times := map[string]bool{}
	for _, c := range k.Times {
		times[c] = true
	}
	ints := map[string]bool{}
	for _, c := range k.Ints {
		ints[c] = true
	}
	t := &exec.Table{Columns: k.Result.Columns, Rows: make([]exec.Row, len(rows))}
	for i, r := range rows {
		row := exec.Row{}
		for c, v := range r {
			switch {
			case times[c]:
				if s, ok := v.(string); ok {
					if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
						v = ts
					}
				}
			case !ints[c]:
				if n, ok := v.(int64); ok {
					v = float64(n)
				}
			}
			row[c] = v
		}
		t.Rows[i] = row
	}
	return t, nil
}
