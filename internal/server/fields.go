// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- the fields of an index -----------------------------------------------------
// GET /api/fields?index=web&sourcetype=nginx:access&earliest=-24h&latest=now
// lists the search-time fields that events of that slice carry, with
// how many of the sampled events have each; with field=name it lists
// that field's top values instead. It answers for an index, not for a
// search: the search page shows it, collapsed and labelled "not this
// search", under the fields of the search's own result (which come
// with the job's result), and the query editor completes with it.
// The sample is the newest fieldsSample events in the range,
// so the answer costs about the same whatever the index holds. index
// and sourcetype may repeat (any of them) and take * as a wildcard; no
// index means every index but the platform's own, as a search that
// names none. Answers are kept for a minute per question.

const (
	fieldsSample = 20000
	fieldsTop    = 10
	fieldsTTL    = time.Minute
)

type fieldCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type fieldValue struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// IndexFields is the answer of GET /api/fields.
type IndexFields struct {
	Index      []string  `json:"index"`
	Sourcetype []string  `json:"sourcetype"`
	Earliest   time.Time `json:"earliest"`
	Latest     time.Time `json:"latest"`
	// Sample is how many events were looked at: the newest in the
	// range, at most fieldsSample; for a field's values, the newest
	// that carry the field.
	Sample int64        `json:"sample"`
	Fields []fieldCount `json:"fields,omitempty"`
	Field  string       `json:"field,omitempty"`
	Values []fieldValue `json:"values,omitempty"`
}

// memo keeps recent answers of the read-only endpoints the search page
// opens with (data sources, fields) for a minute, under one lock, so
// that a page opening twice asks ClickHouse once.
type memo struct {
	mu sync.Mutex
	m  map[string]memoEntry
}

type memoEntry struct {
	at time.Time
	v  any
}

func (c *memo) get(key string, ttl time.Duration, refresh bool, fn func() (any, error)) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]memoEntry{}
	}
	if e, ok := c.m[key]; ok && !refresh && time.Since(e.at) < ttl {
		return e.v, nil
	}
	v, err := fn()
	if err != nil {
		return nil, err
	}
	c.m[key] = memoEntry{at: time.Now(), v: v}
	return v, nil
}

// drop forgets a key, so the next get computes it again.
func (c *memo) drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, key)
}

func (s *Server) handleFields(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	loc, err := timeZone(qs.Get("tz"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now()
	earliest, latest := qs.Get("earliest"), qs.Get("latest")
	if earliest == "" {
		earliest = "-24h"
	}
	if latest == "" {
		latest = "now"
	}
	from, err := spl.ParseTimeIn(earliest, now, loc)
	if err != nil {
		writeError(w, http.StatusBadRequest, "earliest: "+err.Error())
		return
	}
	to, err := spl.ParseTimeIn(latest, now, loc)
	if err != nil {
		writeError(w, http.StatusBadRequest, "latest: "+err.Error())
		return
	}
	req := IndexFields{Index: clean(qs["index"]), Sourcetype: clean(qs["sourcetype"]), Earliest: from.UTC(), Latest: to.UTC(), Field: qs.Get("field")}
	// The key rounds the range to the minute so repeated opens share.
	// The caller's index access is in the query, so it is in the key too.
	p, _ := principalFrom(r.Context())
	access := chsql.IndexAccess(p.Access.Indexes)
	key := fmt.Sprintf("fields|%s|%s|%d|%d|%s|%s", strings.Join(req.Index, ","), strings.Join(req.Sourcetype, ","), from.Unix()/60, to.Unix()/60, req.Field, access)
	v, err := s.memo.get(key, fieldsTTL, qs.Get("refresh") == "1", func() (any, error) {
		ctx, cancel := context.WithTimeout(r.Context(), dataSourcesTimeout)
		defer cancel()
		return s.indexFields(ctx, req, access)
	})
	if err != nil {
		s.cfg.Logger.Error("fields failed", "request_id", RequestID(r.Context()), "err", err.Error())
		writeError(w, http.StatusBadGateway, "ClickHouse: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func clean(vals []string) []string {
	out := []string{}
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" && v != "*" {
			out = append(out, v)
		}
	}
	return out
}

// anyOf renders a column matching any of the values, * as a wildcard.
func anyOf(col string, vals []string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		if strings.Contains(v, "*") {
			like := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`, "*", "%").Replace(v)
			parts[i] = "`" + col + "` LIKE " + sqlLit(like)
		} else {
			parts[i] = "`" + col + "` = " + sqlLit(v)
		}
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func sqlLit(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(s) + "'"
}

func sqlIdent(s string) string {
	return "`" + strings.NewReplacer(`\`, `\\`, "`", "\\`").Replace(s) + "`"
}

var coreColumns = map[string]bool{"host": true, "source": true, "sourcetype": true, "index": true}

// indexFields reads the fields of the request's indexes; access is the
// caller's index condition (chsql.IndexAccess), "" for every index.
func (s *Server) indexFields(ctx context.Context, req IndexFields, access string) (*IndexFields, error) {
	out := req
	table := s.eventsRead()
	where := fmt.Sprintf("`_time` >= fromUnixTimestamp64Milli(%d, 'UTC') AND `_time` < fromUnixTimestamp64Milli(%d, 'UTC')", req.Earliest.UnixMilli(), req.Latest.UnixMilli())
	if len(req.Index) > 0 {
		where += " AND " + anyOf("index", req.Index)
	} else {
		where += ` AND ` + "`index`" + ` NOT LIKE '\\_%'`
	}
	if len(req.Sourcetype) > 0 {
		where += " AND " + anyOf("sourcetype", req.Sourcetype)
	}
	if access != "" {
		where += " AND " + access
	}
	q := func(sql string) ([][]any, error) {
		res, err := s.cfg.SearchClient.Query(ctx, sql)
		if err != nil {
			return nil, err
		}
		return res.Rows, nil
	}
	if req.Field != "" {
		ref := "`fields`." + sqlIdent(req.Field)
		if coreColumns[req.Field] {
			ref = sqlIdent(req.Field)
		}
		rows, err := q(fmt.Sprintf("SELECT v, count() AS c, sum(count()) OVER () AS total FROM (SELECT toString(%s) AS v FROM %s WHERE %s AND %s IS NOT NULL ORDER BY `_time` DESC LIMIT %d) GROUP BY v ORDER BY c DESC, v LIMIT %d",
			ref, table, where, ref, fieldsSample, fieldsTop))
		if err != nil {
			return nil, err
		}
		out.Values = []fieldValue{}
		for _, row := range rows {
			out.Values = append(out.Values, fieldValue{Value: asString(row, 0), Count: asInt(row, 1)})
			out.Sample = asInt(row, 2)
		}
		return &out, nil
	}
	sample := fmt.Sprintf("SELECT `fields` FROM %s WHERE %s ORDER BY `_time` DESC LIMIT %d", table, where, fieldsSample)
	rows, err := q("SELECT count() FROM (" + sample + ")")
	if err != nil {
		return nil, err
	}
	if len(rows) > 0 {
		out.Sample = asInt(rows[0], 0)
	}
	out.Fields = []fieldCount{}
	if out.Sample == 0 {
		return &out, nil
	}
	for _, c := range []string{"host", "source", "sourcetype"} {
		out.Fields = append(out.Fields, fieldCount{Name: c, Count: out.Sample})
	}
	rows, err = q("SELECT path, count() AS c FROM (SELECT arrayJoin(JSONAllPaths(`fields`)) AS path FROM (" + sample + ")) GROUP BY path ORDER BY c DESC, path")
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		out.Fields = append(out.Fields, fieldCount{Name: asString(row, 0), Count: asInt(row, 1)})
	}
	return &out, nil
}
