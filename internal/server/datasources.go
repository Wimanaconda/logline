// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/install"
)

// ---- data sources -----------------------------------------------------------
// What the events table holds, for the search page's side panel: every
// index seen in a recent window with its event count, newest event and
// a trend, and under it the sourcetypes, the busiest hosts and sources.
// Four GROUP BY queries over the window's partitions, run as the search
// user, and kept for a minute per window so that opening the search
// page costs ClickHouse nothing most of the time.

const (
	dataSourcesCache   = time.Minute
	dataSourcesTimeout = 20 * time.Second
	dataSourcesTop     = 20 // hosts and sources kept per index
	dataSourcesBuckets = 24 // trend points per index
	dataSourcesMaxHrs  = 24 * 30
)

// sourceCount is a sourcetype, host or source with its events in the
// window; Last is set for sourcetypes.
type sourceCount struct {
	Name  string     `json:"name"`
	Count int64      `json:"count"`
	Last  *time.Time `json:"last,omitempty"`
}

type dataIndex struct {
	Name  string     `json:"name"`
	Count int64      `json:"count"`
	Last  *time.Time `json:"last,omitempty"`
	// Trend is the events per bucket across the window, oldest first.
	Trend       []int64       `json:"trend"`
	Sourcetypes []sourceCount `json:"sourcetypes"`
	Hosts       []sourceCount `json:"hosts"`
	Sources     []sourceCount `json:"sources"`
}

// DataSources is the answer of GET /api/datasources.
type DataSources struct {
	Hours     int         `json:"hours"`
	Buckets   int         `json:"buckets"`
	Events    int64       `json:"events"`
	Indexes   []dataIndex `json:"indexes"`
	CheckedAt time.Time   `json:"checked_at"`
}

// handleDataSources answers GET /api/datasources?hours=24. hours is the
// window, 1 to 720 (the default 24); refresh=1 skips the cache.
func (s *Server) handleDataSources(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > dataSourcesMaxHrs {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("hours must be a number from 1 to %d", dataSourcesMaxHrs))
			return
		}
		hours = n
	}
	data, err := s.memo.get(fmt.Sprintf("datasources|%d", hours), dataSourcesCache, r.URL.Query().Get("refresh") == "1", func() (any, error) {
		ctx, cancel := context.WithTimeout(r.Context(), dataSourcesTimeout)
		defer cancel()
		return s.dataSources(ctx, hours)
	})
	if err != nil {
		s.cfg.Logger.Error("data sources failed", "request_id", RequestID(r.Context()), "err", err.Error())
		writeError(w, http.StatusBadGateway, "ClickHouse: "+err.Error())
		return
	}
	p, _ := principalFrom(r.Context())
	writeJSON(w, http.StatusOK, data.(*DataSources).visibleTo(p.Access.Indexes))
}

// visibleTo is the data sources with only the indexes the patterns reach,
// so an index the caller may not search is not there at all. The cached
// answer is shared, so this makes a copy.
func (d *DataSources) visibleTo(patterns []string) *DataSources {
	if auth.AllIndexes(patterns) {
		return d
	}
	out := *d
	out.Events = 0
	out.Indexes = make([]dataIndex, 0, len(d.Indexes))
	for _, x := range d.Indexes {
		if auth.IndexAllowed(patterns, x.Name) {
			out.Indexes = append(out.Indexes, x)
			out.Events += x.Count
		}
	}
	return &out
}

func (s *Server) dataSources(ctx context.Context, hours int) (*DataSources, error) {
	now := time.Now().UTC()
	span := int64(hours*3600) / dataSourcesBuckets
	if span < 1 {
		span = 1
	}
	start := now.Add(-time.Duration(hours) * time.Hour).Unix()
	table := s.eventsRead()
	where := fmt.Sprintf(" WHERE `_time` >= toDateTime(%d)", start)
	q := func(sql string) ([][]any, error) {
		res, err := s.cfg.SearchClient.Query(ctx, sql)
		if err != nil {
			return nil, err
		}
		return res.Rows, nil
	}
	byName := map[string]*dataIndex{}
	index := func(name string) *dataIndex {
		d := byName[name]
		if d == nil {
			d = &dataIndex{Name: name, Trend: make([]int64, dataSourcesBuckets), Sourcetypes: []sourceCount{}, Hosts: []sourceCount{}, Sources: []sourceCount{}}
			byName[name] = d
		}
		return d
	}
	rows, err := q("SELECT `index`, `sourcetype`, count() AS c, max(`_time`) AS last FROM " + table + where + " GROUP BY `index`, `sourcetype` ORDER BY `index`, c DESC")
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		d := index(asString(row, 0))
		last := asTime(row, 3)
		st := sourceCount{Name: asString(row, 1), Count: asInt(row, 2)}
		if last != nil {
			st.Last = last
			if d.Last == nil || last.After(*d.Last) {
				d.Last = last
			}
		}
		d.Count += st.Count
		d.Sourcetypes = append(d.Sourcetypes, st)
	}
	for _, col := range []string{"host", "source"} {
		rows, err := q("SELECT `index`, `" + col + "`, count() AS c FROM " + table + where + " GROUP BY `index`, `" + col + "` ORDER BY `index`, c DESC LIMIT " + strconv.Itoa(dataSourcesTop) + " BY `index`")
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			d := index(asString(row, 0))
			sc := sourceCount{Name: asString(row, 1), Count: asInt(row, 2)}
			if col == "host" {
				d.Hosts = append(d.Hosts, sc)
			} else {
				d.Sources = append(d.Sources, sc)
			}
		}
	}
	rows, err = q(fmt.Sprintf("SELECT `index`, intDiv(toUnixTimestamp(`_time`) - %d, %d) AS b, count() AS c FROM %s%s GROUP BY `index`, b", start, span, table, where))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		d := index(asString(row, 0))
		b := asInt(row, 1)
		if b < 0 {
			continue
		}
		if b >= dataSourcesBuckets {
			b = dataSourcesBuckets - 1 // an event stamped after the query's now
		}
		d.Trend[b] += asInt(row, 2)
	}
	out := &DataSources{Hours: hours, Buckets: dataSourcesBuckets, Indexes: make([]dataIndex, 0, len(byName)), CheckedAt: now}
	for _, d := range byName {
		out.Events += d.Count
		out.Indexes = append(out.Indexes, *d)
	}
	sort.Slice(out.Indexes, func(i, j int) bool {
		// The platform's own indexes after the data; the busiest first.
		a, b := out.Indexes[i], out.Indexes[j]
		if internal(a.Name) != internal(b.Name) {
			return internal(b.Name)
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Name < b.Name
	})
	return out, nil
}

// eventsRead is the events table the engine's own figures read: the
// data sources, the field list, the inputs' and the HEC tokens' counts.
// On a cluster whose events are split across shards it is every shard's,
// through cluster(), which sends the query to one replica of each and
// merges what they answer, as a search reads them; a node's own table
// holds its shard alone. On one host, or a cluster of replicas, it is the
// local table.
func (s *Server) eventsRead() string {
	table := fmt.Sprintf("`%s`.`events`", s.cfg.Database)
	if s.cfg.Replicas != nil && s.cfg.Replicas.ReadsShards() {
		return "cluster(" + chsql.Literal(install.ClusterName) + ", " + table + ")"
	}
	return table
}

func internal(index string) bool { return len(index) > 0 && index[0] == '_' }

func asString(row []any, i int) string {
	if i >= len(row) || row[i] == nil {
		return ""
	}
	return fmt.Sprint(row[i])
}

func asInt(row []any, i int) int64 {
	if i >= len(row) {
		return 0
	}
	switch v := row[i].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	case string:
		n, _ := strconv.ParseInt(v, 10, 64) // best effort: a count ClickHouse did not write as a number is 0
		return n
	}
	return 0
}

func asTime(row []any, i int) *time.Time {
	if i >= len(row) {
		return nil
	}
	if t, ok := row[i].(time.Time); ok && !t.IsZero() {
		t = t.UTC()
		return &t
	}
	return nil
}
