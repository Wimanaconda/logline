// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/spl"
)

// The two tables (D336-6). A build is a partition of its own, (rule,
// build), written whole by one INSERT ... SELECT and dropped whole when
// a newer build replaces it, so what a search reads never changes under
// it. On a cluster's data nodes they are replicated under the first
// shard's path, so every node holds every build whatever its shard, as
// the GeoIP and threat intelligence tables are: a search compares on the
// node that runs it, after the shards' rows are gathered.
//
// Storage: the model holds a row per tracked entity and season key (168
// for the hour of the week, 24 for the hour of the day, 1 for none), so
// a build is at most entities x 168 rows of about 60 bytes before
// compression, whatever the bucket span; two builds are kept. The values
// table holds a row per entity and value seen in the look-back.

func q(name string) string {
	return "`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(name) + "`"
}

func lit(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

func engineFor(db, table string, replicated bool) string {
	if replicated {
		return "ReplicatedMergeTree(" + lit("/clickhouse/tables/1/"+db+"/"+table) + ", '{replica}')"
	}
	return "MergeTree"
}

func tablesDDL(db string, replicated bool) []string {
	return []string{
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (\n"+
			"    `rule` LowCardinality(String), `build` UInt32, `entity` String, `season` LowCardinality(String), `key` UInt16,\n"+
			"    `expected` Float64, `mad` Float64, `samples` UInt32, `first_seen` DateTime64(3, 'UTC'), `last_seen` DateTime64(3, 'UTC'),\n"+
			"    `total` Float64, `seen` UInt32\n"+
			") ENGINE = %s PARTITION BY (`rule`, `build`) ORDER BY (`rule`, `build`, `entity`, `key`)",
			q(db), q(ModelTable), engineFor(db, ModelTable, replicated)),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (\n"+
			"    `rule` LowCardinality(String), `build` UInt32, `entity` String, `value` String,\n"+
			"    `first_seen` DateTime64(3, 'UTC'), `last_seen` DateTime64(3, 'UTC'), `count` UInt64, `seen` UInt32\n"+
			") ENGINE = %s PARTITION BY (`rule`, `build`) ORDER BY (`rule`, `build`, `entity`, `value`)",
			q(db), q(ValuesTable), engineFor(db, ValuesTable, replicated)),
	}
}

func tableOf(mode string) string {
	if mode == spl.BaselineBand {
		return ModelTable
	}
	return ValuesTable
}

// insertSQL is the build's INSERT: the summary's rows, each entity's
// fields joined into its key.
func insertSQL(db string, r *Rule, build int, summary string, settings map[string]string) string {
	cols := make([]string, len(r.By))
	for i, f := range r.By {
		cols[i] = "toString(" + q(f) + ")"
	}
	key := "arrayStringConcat([" + strings.Join(cols, ", ") + "], char(31))"
	head := fmt.Sprintf("SELECT %s, %d, %s", lit(r.ID), build, key)
	var sql string
	if r.Mode == spl.BaselineBand {
		sql = fmt.Sprintf("INSERT INTO %s.%s (`rule`, `build`, `entity`, `season`, `key`, `expected`, `mad`, `samples`, `first_seen`, `last_seen`, `total`, `seen`)\n"+
			"%s, `season`, `key`, `expected`, `mad`, `samples`, `first_seen`, `last_seen`, `total`, `entities`\nFROM (\n%s\n)", q(db), q(ModelTable), head, summary)
	} else {
		sql = fmt.Sprintf("INSERT INTO %s.%s (`rule`, `build`, `entity`, `value`, `first_seen`, `last_seen`, `count`, `seen`)\n"+
			"%s, toString(%s), `first_seen`, `last_seen`, `count`, `entities`\nFROM (\n%s\n)", q(db), q(ValuesTable), head, q(r.Field), summary)
	}
	if len(settings) > 0 {
		names := make([]string, 0, len(settings))
		for k := range settings {
			names = append(names, k)
		}
		sort.Strings(names)
		var parts []string
		for _, k := range names {
			// The names are the code's own; a value is a whole number
			// as written or a quoted string, never other text (an
			// owner named "nan" or "1e5" is a string, not a number).
			if !settingName(k) {
				continue
			}
			v := settings[k]
			if !wholeNumber(v) {
				v = lit(v)
			}
			parts = append(parts, k+" = "+v)
		}
		sql += "\nSETTINGS " + strings.Join(parts, ", ")
	}
	return sql
}

func part(id string, build int) string { return fmt.Sprintf("(%s, %d)", lit(id), build) }

// settingName reports whether k is a plain setting name: lower-case
// letters and underscores.
func settingName(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		if c := k[i]; c != '_' && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// wholeNumber reports whether v is digits, with an optional minus sign.
func wholeNumber(v string) bool {
	v = strings.TrimPrefix(v, "-")
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

func dropBuild(ctx context.Context, c *ch.Client, db, table, id string, build int) error {
	return c.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %s", q(db), q(table), part(id, build)))
}

// builds lists the builds a node holds of a rule.
func builds(ctx context.Context, c *ch.Client, db, table, id string) ([]int, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT DISTINCT `build` FROM %s.%s WHERE `rule` = %s ORDER BY `build`", q(db), q(table), lit(id)))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, r := range res.Rows {
		if len(r) > 0 {
			out = append(out, int(toInt(r[0])))
		}
	}
	return out, nil
}

// buildCounts are a build's rows, entities and the entities the search
// held.
func buildCounts(ctx context.Context, c *ch.Client, db, table, id string, build int) (rows, entities, seen int64, err error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT count(), uniqExact(`entity`), max(`seen`) FROM %s.%s WHERE `rule` = %s AND `build` = %d", q(db), q(table), lit(id), build))
	if err != nil {
		return 0, 0, 0, err
	}
	if len(res.Rows) != 1 || len(res.Rows[0]) != 3 {
		return 0, 0, 0, fmt.Errorf("no counts for build %d", build)
	}
	r := res.Rows[0]
	return toInt(r[0]), toInt(r[1]), toInt(r[2]), nil
}

// buildBytes is the disk a build takes on a node.
func buildBytes(ctx context.Context, c *ch.Client, db, table, id string, build int) int64 {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT sum(bytes_on_disk) FROM system.parts WHERE database = %s AND table = %s AND active AND partition = %s",
		lit(db), lit(table), lit(fmt.Sprintf("(%s,%d)", lit(id), build))))
	if err != nil || len(res.Rows) != 1 || len(res.Rows[0]) != 1 {
		return 0
	}
	return toInt(res.Rows[0][0])
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64) // best effort: a number ClickHouse quoted
		return n
	case nil:
		return 0
	}
	n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64) // best effort: as above
	return n
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	case nil:
		return 0
	}
	f, _ := strconv.ParseFloat(fmt.Sprint(v), 64) // best effort: a number ClickHouse sent as text
	return f
}

func toTime(v any) time.Time {
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case string:
		for _, layout := range []string{"2006-01-02T15:04:05.000Z", "2006-01-02T15:04:05Z", "2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, x); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

func str(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// EntityQuery pages a rule's entities.
type EntityQuery struct {
	Q      string // a part of the entity, any case
	State  string // ready, warming, suppressed, reset; "" for every one
	Sort   string // volume (default), entity, first_seen, last_seen, samples
	Desc   bool
	Offset int
	Limit  int
}

// Entity is one tracked entity as the page shows it.
type Entity struct {
	Key    string            `json:"key"`
	Label  string            `json:"label"`
	Fields map[string]string `json:"fields"`
	// State is ready, warming up, suppressed or reset.
	State     string    `json:"state"`
	Season    string    `json:"season,omitempty"`
	Samples   int64     `json:"samples"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Total     float64   `json:"total"`
	// Expected and Spread are the band's for the hour now; Values and
	// Top are new and rare mode's: how many values, the commonest.
	Expected   *float64     `json:"expected,omitempty"`
	Spread     *float64     `json:"spread,omitempty"`
	Values     int64        `json:"values,omitempty"`
	Top        []string     `json:"top,omitempty"`
	Suppressed *Suppression `json:"suppressed,omitempty"`
	ResetAt    *time.Time   `json:"reset_at,omitempty"`
}

// EntityPage is a page of entities with the counts per state.
type EntityPage struct {
	Entities []Entity         `json:"entities"`
	Total    int64            `json:"total"`
	States   map[string]int64 `json:"states"`
	Build    int              `json:"build"`
}

// entities reads a page of a rule's entities from a node.
func entities(ctx context.Context, c *ch.Client, db string, r *Rule, eq EntityQuery, now time.Time) (EntityPage, error) {
	page := EntityPage{States: map[string]int64{}, Build: r.Status.Build, Entities: []Entity{}}
	if r.Status.Build == 0 {
		return page, nil
	}
	set := r.Settings()
	var supp, reset []string
	suppBy := map[string]Suppression{}
	for _, s := range r.Suppressed {
		if s.Active(now) {
			supp = append(supp, lit(s.Entity))
			suppBy[s.Entity] = s
		}
	}
	resetAt := map[string]time.Time{}
	for _, rs := range r.Resets {
		if rs.At.After(r.Status.BuildEnd) {
			reset = append(reset, lit(rs.Entity))
			resetAt[rs.Entity] = rs.At
		}
	}
	in := func(xs []string) string {
		if len(xs) == 0 {
			return "0"
		}
		return "`entity` IN (" + strings.Join(xs, ", ") + ")"
	}
	where := fmt.Sprintf("`rule` = %s AND `build` = %d", lit(r.ID), r.Status.Build)
	warmBefore := fmt.Sprintf("fromUnixTimestamp64Milli(%d, 'UTC')", now.Add(-set.Warmup).UnixMilli())
	var inner string
	if r.Mode == spl.BaselineBand {
		lt := now.UTC()
		wd := (int(lt.Weekday()) + 6) % 7
		kw, kd := wd*24+lt.Hour(), lt.Hour()
		if d, _ := spl.BucketSpan(r.Span); d >= 24*time.Hour { // cannot fail: Validate checked it
			kw, kd = wd, 0
		}
		// The columns are renamed first, so the aggregates' names do not
		// shadow the columns they read.
		cur := fmt.Sprintf("m_k = multiIf(m_s = 'week', %d, m_s = 'day', %d, 0)", kw, kd)
		inner = fmt.Sprintf("SELECT `entity`, any(m_s) AS `season`, sum(m_n) AS `samples`, min(m_f) AS `first_seen`, max(m_l) AS `last_seen`, "+
			"sum(m_t) AS `total`, anyIf(m_x, %s) AS `expected`, anyIf(m_d, %s) AS `mad`, anyIf(m_n, %s) AS `now_samples`, toUInt64(0) AS `values`, CAST([], 'Array(String)') AS `top`\n"+
			"FROM (SELECT `entity`, `season` AS m_s, `key` AS m_k, `expected` AS m_x, `mad` AS m_d, `samples` AS m_n, `first_seen` AS m_f, `last_seen` AS m_l, `total` AS m_t FROM %s.%s WHERE %s)\nGROUP BY `entity`",
			cur, cur, cur, q(db), q(ModelTable), where)
	} else {
		inner = fmt.Sprintf("SELECT `entity`, '' AS `season`, sum(m_c) AS `samples`, min(m_f) AS `first_seen`, max(m_l) AS `last_seen`, "+
			"toFloat64(sum(m_c)) AS `total`, 0 AS `expected`, 0 AS `mad`, 0 AS `now_samples`, count() AS `values`, arraySlice(arrayMap(x -> x.2, arrayReverseSort(groupArray((m_c, m_v)))), 1, 5) AS `top`\n"+
			"FROM (SELECT `entity`, `value` AS m_v, `count` AS m_c, `first_seen` AS m_f, `last_seen` AS m_l FROM %s.%s WHERE %s)\nGROUP BY `entity`", q(db), q(ValuesTable), where)
	}
	state := fmt.Sprintf("multiIf(%s, 'suppressed', %s, 'reset', `first_seen` > %s, 'warming up', 'ready')", in(supp), in(reset), warmBefore)
	outer := fmt.Sprintf("SELECT *, %s AS `state` FROM (\n%s\n)", state, inner)
	var conds []string
	if eq.Q != "" {
		conds = append(conds, "positionCaseInsensitiveUTF8(`entity`, "+lit(eq.Q)+") > 0")
	}
	filtered := "SELECT * FROM (\n" + outer + "\n)"
	if len(conds) > 0 {
		filtered += " WHERE " + strings.Join(conds, " AND ")
	}
	// The counts per state, under the text filter.
	res, err := c.Query(ctx, "SELECT `state`, count() FROM (\n"+filtered+"\n) GROUP BY `state`")
	if err != nil {
		return page, err
	}
	for _, row := range res.Rows {
		page.States[str(row[0])] = toInt(row[1])
	}
	stateMap := map[string]string{"ready": "ready", "warming": "warming up", "warming up": "warming up", "suppressed": "suppressed", "reset": "reset"}
	if st, ok := stateMap[eq.State]; ok {
		conds = append(conds, "`state` = "+lit(st))
	}
	for _, n := range page.States {
		page.Total += n
	}
	if eq.State != "" {
		page.Total = page.States[stateMap[eq.State]]
	}
	order := map[string]string{"volume": "`total`", "entity": "`entity`", "first_seen": "`first_seen`", "last_seen": "`last_seen`", "samples": "`samples`", "expected": "`expected`"}[eq.Sort]
	if order == "" {
		order, eq.Desc = "`total`", true
	}
	dir := " ASC"
	if eq.Desc {
		dir = " DESC"
	}
	if eq.Limit <= 0 || eq.Limit > 500 {
		eq.Limit = 50
	}
	if eq.Offset < 0 {
		eq.Offset = 0
	}
	sql := "SELECT `entity`, `state`, `season`, `samples`, `first_seen`, `last_seen`, `total`, `expected`, `mad`, `now_samples`, `values`, `top` FROM (\n" + outer + "\n)"
	if len(conds) > 0 {
		sql += " WHERE " + strings.Join(conds, " AND ")
	}
	sql += fmt.Sprintf(" ORDER BY %s%s, `entity` LIMIT %d OFFSET %d", order, dir, eq.Limit, eq.Offset)
	res, err = c.Query(ctx, sql)
	if err != nil {
		return page, err
	}
	for _, row := range res.Rows {
		if len(row) < 12 {
			continue
		}
		key := str(row[0])
		e := Entity{Key: key, Label: Label(r.By, key), Fields: map[string]string{}, State: str(row[1]), Season: str(row[2]), Samples: toInt(row[3]),
			FirstSeen: toTime(row[4]), LastSeen: toTime(row[5]), Total: toFloat(row[6]), Values: toInt(row[10])}
		vals := strings.Split(key, "\x1f")
		for i, f := range r.By {
			if i < len(vals) {
				e.Fields[f] = vals[i]
			}
		}
		if r.Mode == spl.BaselineBand && toInt(row[9]) > 0 {
			exp, mad := toFloat(row[7]), toFloat(row[8])
			spread := 1.4826 * mad
			floor := 0.1 * math.Abs(exp)
			if r.Metric != "avg" {
				floor = math.Sqrt(max(exp, 1))
			}
			spread = max(spread, floor)
			e.Expected, e.Spread = &exp, &spread
		}
		if arr, ok := row[11].([]any); ok {
			for _, v := range arr {
				e.Top = append(e.Top, str(v))
			}
		}
		if s, ok := suppBy[key]; ok {
			s := s
			e.Suppressed = &s
		}
		if t, ok := resetAt[key]; ok {
			t := t
			e.ResetAt = &t
		}
		page.Entities = append(page.Entities, e)
	}
	return page, nil
}
