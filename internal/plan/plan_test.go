// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/spl"
)

var update = flag.Bool("update", false, "rewrite golden plan.txt and plan.cluster.txt files")

// corpusCluster is the cluster the corpus is planned against for its
// distributed golden files (plan.cluster.txt).
const corpusCluster = "logline"

func corpusDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata", "corpus")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("corpus dir: %v", err)
	}
	return dir
}

func TestCorpusPlans(t *testing.T) {
	dir := corpusDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		t.Run(name, func(t *testing.T) {
			queryBytes, err := os.ReadFile(filepath.Join(dir, name, "query.spl"))
			if err != nil {
				t.Fatal(err)
			}
			query := strings.TrimSpace(string(queryBytes))
			pl, err := spl.Parse(query)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			opts, err := CaseOptions(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			p, err := Build(pl, opts)
			if errors.Is(err, ErrNeedsClickHouse) {
				t.Skip("the subsearch reads events; the e2e test covers this case")
			}
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			got := "-- query: " + query + "\n" + p.Describe()
			golden := filepath.Join(dir, name, "plan.txt")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatalf("missing golden file; run with -update: %v", err)
				}
				if normalize(string(want)) != normalize(got) {
					t.Errorf("plan differs from %s; run go test ./internal/plan -update to accept\n got:\n%s", golden, got)
				}
			}

			// The same search on a cluster of shards (chsql/shards.go):
			// plan.cluster.txt where the SQL differs, no file where it
			// does not (a search that reads no events).
			opts.Cluster = corpusCluster
			pc, err := Build(pl, opts)
			if err != nil {
				t.Fatalf("plan on shards: %v", err)
			}
			gotCluster := "-- query: " + query + "\n" + pc.Describe()
			same := pc.SQL == p.SQL
			clusterGolden := filepath.Join(dir, name, "plan.cluster.txt")
			if *update {
				if same {
					if err := os.Remove(clusterGolden); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
					return
				}
				if err := os.WriteFile(clusterGolden, []byte(gotCluster), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(clusterGolden)
			switch {
			case same && err == nil:
				t.Errorf("%s exists, but the plan on shards is the one-host plan; run go test ./internal/plan -update", clusterGolden)
			case same:
			case err != nil:
				t.Fatalf("missing golden file for the plan on shards; run with -update: %v", err)
			case normalize(string(want)) != normalize(gotCluster):
				t.Errorf("plan on shards differs from %s; run go test ./internal/plan -update to accept\n got:\n%s", clusterGolden, gotCluster)
			}
		})
	}
}

func normalize(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n")
}

// planSQL plans a query and returns its description, failing the test on
// any error.
func planSQL(t *testing.T, query string) string {
	t.Helper()
	pl, err := spl.Parse(query)
	if err != nil {
		t.Fatalf("Parse(%q): %v", query, err)
	}
	p, err := Build(pl, CorpusOptions())
	if err != nil {
		t.Fatalf("Build(%q): %v", query, err)
	}
	return p.Describe()
}

// TestPlanShapes checks fragments of the SQL and residual a query compiles
// to, for behavior the corpus does not pin down on its own.
func TestPlanShapes(t *testing.T) {
	cases := []struct {
		query     string
		want, not []string
	}{
		// A removed search-time field stays removed, even by wildcard.
		{`index=app | fields - trace* | stats count by trace_id`,
			[]string{"NULL AS `trace_id`", "WHERE 0"}, []string{"`fields`.`trace_id`"}},
		// Removing a materialized column does not expose a JSON key of that name.
		{`index=web | fields - host | stats count by host`,
			[]string{"NULL AS `host`"}, []string{"`fields`.`host`"}},
		// Events output carries the removals to the flattened JSON keys.
		{`index=app | fields - trace_id`,
			[]string{"search-time fields: -trace_id"}, nil},
		{`index=app | rename duration_ms AS ms`,
			[]string{"if(t1.`fields`.`duration_ms` IS NULL, NULL, toString(t1.`fields`.`duration_ms`)) AS `ms`", "search-time fields: -duration_ms"}, nil},
		// No residual once the JSON column is gone.
		{`index=app | fields - trace_id | table service`,
			nil, []string{"search-time fields"}},

		// rename with wildcards: a search-time field resolves through the
		// rename, keeping an existing field of the new name where the old
		// one is missing, as Splunk does.
		{`index=web | rename client* AS src_* | stats count by src_ip`,
			[]string{"coalesce(t1.`fields`.`clientip`, t1.`fields`.`src_ip`)"}, nil},
		// The old name is gone.
		{`index=web | rename client* AS src_* | stats count by clientip`,
			[]string{"NULL AS `clientip`"}, []string{"`fields`.`clientip`"}},
		// Renames chain, newest first.
		{`index=web | rename client* AS src_* | rename src_* AS peer_* | stats count by peer_ip`,
			[]string{"coalesce(t1.`fields`.`clientip`, t1.`fields`.`src_ip`, t1.`fields`.`peer_ip`)"}, nil},
		// A removal before the rename still hides the source.
		{`index=web | fields - clientip | rename client* AS src_* | stats count by src_ip`,
			[]string{"toString(t1.`fields`.`src_ip`) AS `src_ip`"}, []string{"`clientip`"}},
		// Events output applies the rename to the flattened JSON keys.
		{`index=web | rename client* AS src_*`,
			[]string{"search-time fields: client* AS src_*"}, nil},
		// Materialized columns are renamed in SQL, in place of the column
		// they land on.
		{`index=web | stats count by host, sourcetype | rename *type AS *_kind`,
			[]string{"SELECT * EXCEPT (`sourcetype`), t2.`sourcetype` AS `source_kind`", "-- schema: host:string count:number source_kind:string"}, nil},
		{`index=web | stats count, dc(source) AS count_src by host | rename *_src AS *`,
			[]string{"SELECT * EXCEPT (`count_src`, `count`), t2.`count_src` AS `count`", "-- schema: host:string count:number"}, nil},
		// stats-style names, unquoted.
		{`index=web | stats avg(bytes), max(bytes) | rename *(bytes) AS bytes_*`,
			[]string{"t2.`avg(bytes)` AS `bytes_avg`", "t2.`max(bytes)` AS `bytes_max`"}, nil},
		// No match among the columns, and no JSON column left: nothing to do.
		{`index=web | stats count by host | rename x* AS y*`,
			nil, []string{"EXCEPT"}},
		// Pairs apply in order.
		{`index=web | stats count by host | rename host AS h, h AS server`,
			[]string{"t2.`host` AS `h`", "t3.`h` AS `server`", "-- schema: count:number server:string"}, nil},
		// A string column holding numbers sorts as numbers, also once
		// table has turned a search-time field into a string.
		{`index=web | sort -bytes | table host, bytes`,
			[]string{"ORDER BY toFloat64OrNull(t3.`bytes`) DESC NULLS LAST, t3.`bytes` DESC"}, nil},
		// A pending sort follows the rename.
		{`index=web | sort host | rename h* AS server_* | head 2`,
			[]string{"ORDER BY toFloat64OrNull(t3.`server_ost`) ASC NULLS LAST, t3.`server_ost` ASC"}, nil},
		// After a timechart pivot, rename runs in-process.
		{`index=web | timechart span=1d count by host | rename web-* AS server*`,
			[]string{"  rename web-* AS server*"}, nil},

		// head (expr): a running count of stopping rows in result order;
		// null is false unless null=true; keeplast keeps the stopping row.
		{`index=web | head (status=200)`,
			[]string{"ifNull((toFloat64OrNull(toString(t1.`fields`.`status`)) = 200), 0)", "OVER (ORDER BY t1.`_time` DESC ROWS", "WHERE t2.`__head_stops` = 0\n", "ORDER BY t2.`__head_pos` ASC"},
			[]string{"LIMIT 10\n", "__head_stop` = 1"}},
		{`index=web | head (status=200) null=true keeplast=true`,
			[]string{"= 200), 1)", "(t2.`__head_stops` = 0 OR (t2.`__head_stops` = 1 AND t2.`__head_stop` = 1))"}, nil},
		// A count caps it as well.
		{`index=web | head limit=3 (status=200)`,
			[]string{"ORDER BY t2.`__head_pos` ASC\n    LIMIT 3"}, nil},
		// A sort before it sets the window order, its ties newest first.
		{`index=web | sort -bytes | head (bytes > 49000)`,
			[]string{"OVER (ORDER BY toFloat64OrNull(toString(t2.`fields`.`bytes`)) DESC NULLS LAST, toString(t2.`fields`.`bytes`) DESC, t2.`_time` DESC ROWS"}, nil},
		// Results without a sort keep the order they came in: stats' groups.
		{`index=web | stats count by host | head (count > 1)`,
			[]string{"OVER (ORDER BY t2.`host` ASC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)"}, nil},
		// dedup N keeps N per combination, newest first for events.
		{`index=os | dedup 3 user, host`,
			[]string{"ORDER BY t1.`_time` DESC\n    LIMIT 3 BY toString(t1.`fields`.`user`), t1.`host`"}, nil},
		// sortby decides which results are kept, ties keep the incoming
		// order, and the output follows it.
		{`index=web | dedup host sortby -bytes`,
			[]string{"ORDER BY toFloat64OrNull(toString(t1.`fields`.`bytes`)) DESC NULLS LAST, toString(t1.`fields`.`bytes`) DESC, t1.`_time` DESC\n    LIMIT 1 BY t1.`host`",
				"ORDER BY toFloat64OrNull(toString(t2.`fields`.`bytes`)) DESC NULLS LAST, toString(t2.`fields`.`bytes`) DESC, t2.`_time` DESC\nLIMIT 1000"}, nil},
		// After a sort, that order breaks the ties, and the sort's own ties
		// keep the events newest first.
		{`index=web | sort host | dedup status sortby -bytes`,
			[]string{"DESC, toFloat64OrNull(t2.`host`) ASC NULLS LAST, t2.`host` ASC, t2.`_time` DESC\n    LIMIT 1 BY toString(t2.`fields`.`status`)"}, nil},
		// On results it orders the results, ties in stats' group order.
		{`index=web | stats count by host, method | dedup host sortby -count`,
			[]string{"ORDER BY t2.`count` DESC, t2.`host` ASC, t2.`method` ASC\nLIMIT 1 BY t2.`host`"}, nil},
		// In events any name may be a search-time field; on results a
		// sortby field that does not exist is skipped.
		{`index=web | dedup host sortby -nosuch`,
			[]string{"ORDER BY toFloat64OrNull(toString(t1.`fields`.`nosuch`))"}, nil},
		{`index=web | stats count by host | dedup host sortby -nosuch`,
			[]string{"ORDER BY t2.`host` ASC\nLIMIT 1 BY t2.`host`"}, []string{"nosuch`"}},
		// top/rare limit=0 keeps every value.
		{`index=web | top limit=0 uri`, []string{"ORDER BY `count` DESC, `uri`"}, []string{"LIMIT"}},
		{`index=web | rare limit=0 uri by host`, []string{"ORDER BY `host`, `count` ASC, `uri`"}, []string{"LIMIT"}},
		// useother ranks the values in each group and folds the rest into
		// one row that sorts last; rare folds the commonest.
		{`index=web | top limit=2 useother=true method by host`,
			[]string{"row_number() OVER (PARTITION BY `host` ORDER BY count() DESC, `method`) AS `__top_rank`",
				"if(t2.`__top_rank` <= 2, t2.`method`, 'OTHER') AS `method`, sum(t2.`count`) AS `count`, sum(t2.`percent`) AS `percent`, min(t2.`__top_rank`) AS `__top_rank`",
				"GROUP BY `host`, `method`\n) AS t3\nORDER BY t3.`host`, t3.`__top_rank`",
				"-- schema: host:string method:string count:number percent:number"}, nil},
		{`index=web | rare limit=1 useother=true otherstr="all else" showcount=false showperc=false uri`,
			[]string{"row_number() OVER (ORDER BY count() ASC, `uri`)", "'all else') AS `uri`", "SELECT * EXCEPT (`count`)", "-- schema: uri:string\n"},
			[]string{"percent"}},
		// A number field becomes a string so it can read OTHER.
		{`index=web | eval kb=round(bytes/1024) | top limit=2 useother=true kb`,
			[]string{"if(t3.`__top_rank` <= 2, toString(t3.`kb`), 'OTHER') AS `kb`", "-- schema: kb:string"}, nil},
		// useother without a limit to cut has nothing to fold.
		{`index=web | top limit=0 useother=true uri`, nil, []string{"__top_rank"}},
		// timechart limits series in the pivot: top 10 and OTHER by default.
		{`index=web | timechart count by uri`,
			[]string{"pivot _time by uri: count; top 10 series by sum of count, the rest as \"OTHER\""}, nil},
		{`index=web | timechart limit=bottom3 useother=false avg(bytes) AS b, count by uri`,
			[]string{"pivot _time by uri: b, count; bottom 3 series by sum of b; empty cells 0 for count, null otherwise\n"}, nil},
		{`index=web | timechart limit=0 count by uri`,
			[]string{"pivot _time by uri: count\n"}, []string{"series by"}},
		// Without BY there are no series to limit.
		{`index=web | timechart limit=1 count`, nil, []string{"pivot"}},
		// rex max_match: every match (0) or the first N, as multivalue
		// fields.
		{`index=web | rex field=uri max_match=0 "/(?<seg>[^/]+)"`,
			[]string{"WITH extractAllGroupsHorizontal(toString(t1.`fields`.`uri`), '/(?P<seg>[^/]+)') AS __rex", "__rex[1] AS `seg`", "seg:array"}, []string{"arraySlice"}},
		{`index=os | rex max_match=3 "(?<a>\d+)-(?<b>\d+)"`,
			[]string{"arraySlice(__rex[1], 1, 3) AS `a`", "arraySlice(__rex[2], 1, 3) AS `b`", "a:array b:array"}, nil},
		{`index=os | rex "(?<a>\d+)"`,
			[]string{"WITH extractGroups(", "if(length(__rex) = 0, NULL, __rex[1]) AS `a`", "a:string"}, nil},
		// rex mode=sed rewrites the field in place.
		{`index=web | rex mode=sed "s/(\d+)/<\1>/"`,
			[]string{"SELECT * EXCEPT (`_raw`), if(t1.`_raw` IS NULL, NULL, replaceRegexpOne(t1.`_raw`, '(\\\\d+)', '<\\\\1>')) AS `_raw`"}, nil},
		{`index=web | rex field=uri mode=sed "s|/API/|/v2/|gi"`,
			[]string{"SELECT *, if(t1.`fields`.`uri` IS NULL, NULL, replaceRegexpAll(toString(t1.`fields`.`uri`), '(?i)/API/', '/v2/')) AS `uri`", "uri:string"}, nil},
		{`index=web | rex field=host mode=sed "y/web/WEB/"`,
			[]string{"translateUTF8(t1.`host`, 'web', 'WEB')"}, nil},
		// A field that is not there stays absent.
		{`index=web | stats count by host | rex field=nosuch mode=sed "s/a/b/"`,
			nil, []string{"nosuch"}},
		// strftime and strptime read %M as minutes, as Splunk does.
		{`index=web | eval t = strftime(_time, "%Y-%m-%d %H:%M:%S %h %r %%M")`,
			[]string{"'%Y-%m-%d %H:%i:%S %b %I:%i:%S %p %%M'"}, nil},
		{`index=web | eval t = strptime("2026-11-03 10:20", "%Y-%m-%d %H:%M")`,
			[]string{"parseDateTimeOrNull('2026-11-03 10:20', '%Y-%m-%d %H:%i', 'UTC')"}, nil},
		// mvfilter: the one field it mentions becomes the lambda variable;
		// a single value counts as a list of one.
		{`index=web | eval p = split(uri, "/"), q = mvfilter(p != "")`,
			[]string{"arrayFilter(__mv -> ifNull((__mv != ''), 0), t2.`p`) AS `q`", "q:array"}, nil},
		{`index=web | eval q = mvfilter(match(uri, "^/api"))`,
			[]string{"arrayFilter(__mv -> ifNull(match(__mv, '^/api'), 0), if(t1.`fields`.`uri` IS NULL, CAST([], 'Array(String)'), [toString(t1.`fields`.`uri`)]))"}, nil},
		// relative_time: offsets and snaps on DateTime64 in UTC.
		{`index=web | eval t = relative_time(_time, "-1mon@w1+2h")`,
			[]string{"addHours(addDays(toDateTime64(toStartOfDay(addMonths(toDateTime64((toFloat64(toUnixTimestamp64Milli(t1.`_time`)) / 1000), 3, 'UTC'), -1)), 3, 'UTC'), -((toDayOfWeek(addMonths(",
				"% 7 - 1 + 7) % 7)), 2)"}, nil},
		{`index=web | eval t = relative_time(now(), "now")`,
			[]string{"(toFloat64(toUnixTimestamp64Milli(toDateTime64(1793880000, 3, 'UTC'))) / 1000) AS `t`"}, nil},
		// tostring formats and tonumber bases.
		{`index=web | eval a = tostring(bytes, "HEX"), b = tostring(bytes, "commas"), c = tostring(bytes, "duration")`,
			[]string{"concat('0x', if(", "arrayStringConcat(arrayMap(__i -> substring(reverse(", "leftPad(toString(intDiv("}, nil},
		{`index=web | eval n = tonumber(x, "16"), m = tonumber(x, 10)`,
			[]string{"arrayFold((__acc, __v) -> __acc * 16 + __v,", "toFloat64OrNull(toString(t2.`fields`.`x`)) AS `m`"}, nil},
		// stats rate over the events that have the field; list keeps 100.
		{`index=web | stats rate(bytes) AS r, list(uri) AS l`,
			[]string{"(argMaxIf(toFloat64OrNull(toString(t1.`fields`.`bytes`)), t1.`_time`, toFloat64OrNull(toString(t1.`fields`.`bytes`)) IS NOT NULL) - argMinIf(",
				"/ nullIf(maxIf((toFloat64(toUnixTimestamp64Milli(t1.`_time`)) / 1000), ",
				"groupArray(100)(toString(t1.`fields`.`uri`)) AS `l`"}, nil},
		// fillnull with fields: each is filled in place, and created where
		// it does not exist; a number column filled with a number stays a
		// number.
		{`index=web | stats count, avg(bytes) AS a by status | fillnull value=0 a, missing`,
			[]string{"SELECT * REPLACE (ifNull(t2.`a`, 0) AS `a`), 0 AS `missing`", "-- schema: status:string count:number a:number missing:number"}, nil},
		{`index=web | stats count, avg(bytes) AS a by status | fillnull value=none a, missing`,
			[]string{"SELECT * REPLACE (if(t2.`a` IS NULL, 'none', toString(t2.`a`)) AS `a`), 'none' AS `missing`", "a:string missing:string"}, nil},
		// A search-time field becomes a string column; the JSON key is
		// read once and missing reads as null.
		{`index=app | fillnull value=- level`,
			[]string{"SELECT *, if(t1.`fields`.`level` IS NULL, '-', toString(t1.`fields`.`level`)) AS `level`", "level:string +fields"}, nil},
		// An empty multivalue field counts as null; time columns are
		// never null.
		{`index=web | timechart span=1d values(uri) AS u | fillnull value=none u, _time`,
			[]string{"SELECT * REPLACE (if(empty(t2.`u`), ['none'], t2.`u`) AS `u`)\n", "-- schema: _time:time u:array\n"}, nil},
		// Without fields every column of a results table is filled, time
		// columns aside, in place.
		{`index=web | timechart span=1d avg(bytes) AS b | fillnull`,
			[]string{"SELECT * REPLACE (ifNull(t2.`b`, 0) AS `b`)\n"}, []string{"`_time`, 0"}},
		// table keeps a missing search-time field null, so fillnull fills it.
		{`index=* | table host, user | fillnull value=none`,
			[]string{"if(t1.`fields`.`user` IS NULL, NULL, toString(t1.`fields`.`user`)) AS `user`", "REPLACE (if(t2.`host` IS NULL, 'none', t2.`host`) AS `host`, if(t2.`user` IS NULL, 'none', t2.`user`) AS `user`)"}, nil},
		// On events it fills the flattened search-time fields in-process.
		{`index=web | fillnull value=x`,
			[]string{"-- residual:\n  fillnull value=\"x\"\n"}, nil},
		// After a pivot it runs in-process too.
		{`index=web | timechart span=1d count by status | fillnull value=0 a`,
			[]string{"  pivot _time by status: count; top 10 series by sum of count, the rest as \"OTHER\"\n  fillnull value=\"0\" a\n"}, nil},
		// count(field) on a search-time field counts only the events that
		// have it; count() of the JSON subcolumn would count every row.
		{`index=* | stats count(bytes) AS n by host`,
			[]string{"countIf(t1.`fields`.`bytes` IS NOT NULL) AS `n`"}, []string{"count(t1.`fields`.`bytes`)"}},
		// chart without a column field is stats by the row field.
		{`index=web | chart count, max(bytes) AS m over host`,
			[]string{"SELECT t1.`host` AS `host`, count() AS `count`, max(toFloat64OrNull(toString(t1.`fields`.`bytes`))) AS `m`", "GROUP BY `host`\nORDER BY `host`"}, []string{"pivot"}},
		// With one, SQL aggregates per pair and the pivot makes the columns;
		// a result without the column field counts under NULL by default.
		{`index=web | chart count over host by status`,
			[]string{"if(t1.`fields`.`status` IS NULL, 'NULL', toString(t1.`fields`.`status`)) AS `status`", "WHERE t1.`host` IS NOT NULL\nGROUP BY `host`, `status`\nORDER BY `host`, `status`",
				"pivot host by status: count; top 10 series by sum of count, the rest as \"OTHER\"; empty cells null"}, nil},
		{`index=web | chart usenull=f limit=0 count by uri, method`,
			[]string{"WHERE t1.`fields`.`uri` IS NOT NULL AND t1.`fields`.`method` IS NOT NULL", "pivot uri by method: count; empty cells null"}, []string{"'NULL'"}},
		{`index=web | chart nullstr=none count over host by nosuch`,
			[]string{"if(t1.`fields`.`nosuch` IS NULL, 'none', toString(t1.`fields`.`nosuch`)) AS `nosuch`"}, nil},
		{`index=web | stats count by host | chart nullstr=none count over host by nosuch`,
			[]string{"'none' AS `nosuch`"}, nil},
		{`index=web | stats count by host | chart count over host by nosuch usenull=false`,
			[]string{"NULL AS `nosuch`", "WHERE t2.`host` IS NOT NULL AND 0"}, nil},
		// A row field that never exists gives nothing, as in stats.
		{`index=web | stats count by host | chart count over nosuch by host`,
			[]string{"NULL AS `nosuch`", "WHERE 0\nGROUP BY `nosuch`, `host`"}, nil},
		// After the pivot, fillnull and table run in-process.
		{`index=web | chart count over host by status | fillnull value=0 | table host, 200`,
			[]string{"  fillnull value=\"0\"\n  table host, 200\n"}, nil},
		// spath with a path: a string unquoted, null for null or missing,
		// any other value as its JSON text; over XML (the event's text an
		// element) the first element's text.
		{`index=app | spath output=lvl path=level`,
			[]string{"SELECT *, if(match(t1.`_raw`, '^\\\\s*<[A-Za-z_:?!](?s:.*)>\\\\s*$'), arrayElementOrNull(",
				"extractAllGroupsVertical(__x.2, '(?s)<level(\\\\s[^>]*?)?(?:/>|>(.*?)</level\\\\s*>)')", "[('', t1.`_raw`)]", "multiIf(JSONType(t1.`_raw`, 'level') = 'String', JSONExtractString(t1.`_raw`, 'level'), JSONType(t1.`_raw`, 'level') = 'Null', NULL, JSONExtractRaw(t1.`_raw`, 'level'))) AS `lvl`", "lvl:string +fields"}, nil},
		// {N} counts from 1 over XML; {@name} reads an attribute, and
		// nothing from JSON.
		{`index=app | spath output=id path=catalog.book{2}{@id}`,
			[]string{"arraySlice(arrayFlatten(", ", 2, 1)", "extractAllGroupsVertical(__x.1, '\\\\sid\\\\s*=", ", CAST(NULL, 'Nullable(String)')) AS `id`"}, nil},
		// {} gives every element; a later {} flattens.
		{`index=app | spath input=payload a{}.b{}.c`,
			[]string{"arrayMap(__j -> if(JSONType(__j) = 'String', JSONExtractString(__j), __j), arrayFilter(__j -> JSONType(__j) != 'Null', arrayMap(__j -> JSONExtractRaw(__j, 'c'), arrayFlatten(arrayMap(__j -> JSONExtractArrayRaw(__j, 'b'), JSONExtractArrayRaw(toString(t1.`fields`.`payload`), 'a'))))))) AS `a{}.b{}.c`", "a{}.b{}.c:array"}, nil},
		// An existing column is replaced in place; a missing input does
		// nothing.
		{`index=app | eval level="x" | spath level`,
			[]string{"SELECT * REPLACE (if(match(t2.`_raw`,", "multiIf(JSONType(t2.`_raw`, 'level')"}, nil},
		{`index=app | stats count by host | spath input=_raw level`, nil, []string{"JSONType"}},
		// Without a path, the JSON object is merged into the search-time
		// fields, which later SQL reads; strings stay strings, and a
		// field there may hold several values, so stats splits by value.
		{`index=app | spath | stats count by ts`,
			[]string{"WITH if(match(t1.`_raw`, '^\\\\s*<[A-Za-z_:?!](?s:.*)>\\\\s*$'), arrayFilter(__p -> __p.1 != '', arrayFold((__a, __t) -> ", " AS __spath_xml\n",
				"SELECT * REPLACE (CAST(JSONMergePatch(toJSONString(t1.`fields`), multiIf(match(t1.`_raw`, ", "JSONType(t1.`_raw`) = 'Object', t1.`_raw`, '{}')), 'JSON') AS `fields`)",
				") AS t1\n    SETTINGS input_format_try_infer_dates = 0, input_format_try_infer_datetimes = 0\n) AS t2",
				"SELECT arrayJoin(arrayMap(__j -> if(JSONType(__j) = 'String', JSONExtractString(__j), __j), ", "[ifNull(toJSONString(t2.`fields`.`ts`), '')])))) AS `ts`"}, nil},
		// Once the JSON column is gone, it runs in-process.
		{`index=app | table _raw | spath | table level`,
			[]string{"-- residual:\n  spath input=_raw\n  table level\n"}, nil},
		// After a pivot, so does spath with a path.
		{`index=app | timechart span=1d count by host | spath input=x output=y path=a`,
			[]string{"  spath input=x output=y path=a\n"}, nil},
		// mvexpand: an ARRAY JOIN in array order; an empty multivalue keeps
		// its row; on events a hidden position breaks the ties of the
		// rows of one event, even through table, and is stripped at the end.
		{`index=web | eval p = split(uri, "/") | mvexpand p limit=2 | table _time, p`,
			[]string{"WITH if(empty(arraySlice(t2.`p`, 1, 2)), [NULL], arraySlice(t2.`p`, 1, 2)) AS __mv_values\n", "SELECT * REPLACE (__mv.1 AS `p`), __mv.2 AS `__mvexpand_pos2`\n",
				"ARRAY JOIN arrayZip(__mv_values, arrayEnumerate(__mv_values)) AS __mv",
				"t3.`__mvexpand_pos2` AS `__mvexpand_pos2`",
				"SELECT * EXCEPT (`__mvexpand_pos2`)\n", "ORDER BY t4.`_time` DESC, t4.`__mvexpand_pos2` ASC\nLIMIT 1000",
				"-- schema: _time:time p:string\n"}, nil},
		// After a sort, the position follows its keys and its ties.
		{`index=web | eval p = split(uri, "/") | sort -bytes | mvexpand p`,
			[]string{"ORDER BY toFloat64OrNull(toString(t4.`fields`.`bytes`)) DESC NULLS LAST, toString(t4.`fields`.`bytes`) DESC, t4.`_time` DESC, t4.`__mvexpand_pos3` ASC"}, nil},
		// stats drops the position and starts its own order.
		{`index=web | eval p = split(uri, "/") | mvexpand p | stats count by p`,
			nil, []string{"EXCEPT (`__mvexpand_pos2`)", "__mvexpand_pos2` ASC"}},
		// A results table keeps the order its command produced (stats'
		// groups), each group's values in their order.
		{`index=web | stats values(uri) AS u by host | mvexpand u`,
			[]string{"SELECT * REPLACE (__mv.1 AS `u`), __mv.2 AS `__mvexpand_pos2`", "ORDER BY t3.`host` ASC, t3.`__mvexpand_pos2` ASC", "-- schema: host:string u:string\n"}, nil},
		// A search-time field is read as JSON: an array gives its elements.
		{`index=web | mvexpand tags`,
			[]string{"WITH if(empty(arrayMap(__j -> if(JSONType(__j) = 'String', JSONExtractString(__j), __j), arrayFilter(__j -> JSONType(__j) != 'Null', if(JSONType(ifNull(toJSONString(t1.`fields`.`tags`), '')) = 'Array', JSONExtractArrayRaw(ifNull(toJSONString(t1.`fields`.`tags`), '')), [ifNull(toJSONString(t1.`fields`.`tags`), '')])))), [NULL],",
				"SELECT *, __mv.1 AS `tags`, __mv.2 AS `__mvexpand_pos1`"}, nil},
		// A single value, or no field at all, has nothing to expand.
		{`index=web | stats count by host | mvexpand host`, nil, []string{"ARRAY JOIN"}},
		{`index=web | stats count by host | mvexpand nosuch`, nil, []string{"ARRAY JOIN"}},
		// After a pivot it runs in-process.
		{`index=web | timechart span=1d count by host | mvexpand x limit=2`,
			[]string{"  mvexpand x limit=2\n"}, nil},
		// eventstats: window aggregates partitioned by the BY fields; a
		// result without one gets no value; a missing search-time field
		// does not share a partition with an empty string.
		{`index=web | eventstats avg(bytes) AS avg_bytes, values(method) AS m by host, user`,
			[]string{"SELECT *, if(t1.`host` IS NULL OR t1.`fields`.`user` IS NULL, NULL, avg(toFloat64OrNull(toString(t1.`fields`.`bytes`))) OVER w) AS `avg_bytes`, if(t1.`host` IS NULL OR t1.`fields`.`user` IS NULL, [], arraySort(groupUniqArray(toString(t1.`fields`.`method`)) OVER w)) AS `m`",
				"WINDOW w AS (PARTITION BY t1.`host`, if(t1.`fields`.`user` IS NULL, NULL, toString(t1.`fields`.`user`)))", "avg_bytes:number m:array +fields"}, nil},
		// Without BY, the whole result; composite aggregations get OVER on
		// every part.
		{`index=web | eventstats count, range(bytes) AS r, rate(bytes) AS rt`,
			[]string{"count() OVER () AS `count`", "max(toFloat64OrNull(toString(t1.`fields`.`bytes`))) OVER () - min(toFloat64OrNull(toString(t1.`fields`.`bytes`))) OVER () AS `r`",
				"(argMaxIf(toFloat64OrNull(toString(t1.`fields`.`bytes`)), t1.`_time`, toFloat64OrNull(toString(t1.`fields`.`bytes`)) IS NOT NULL) OVER () - argMinIf("}, []string{"WINDOW", "if("}},
		// An existing field is replaced in place.
		{`index=web | stats count by host | eventstats sum(count) AS count`,
			[]string{"SELECT * REPLACE (sum(t3.`count`) OVER () AS `count`)"}, nil},
		// A results table is numbered first and put back in its order.
		{`index=web | stats count by host, status | eventstats sum(count) AS total by host`,
			[]string{"SELECT *, row_number() OVER (ORDER BY t2.`host` ASC, t2.`status` ASC) AS `__eventstats_pos2`", "WINDOW w AS (PARTITION BY t3.`host`)\n    ORDER BY t3.`host` ASC, t3.`status` ASC, t3.`__eventstats_pos2` ASC\n",
				"SELECT * EXCEPT (`__eventstats_pos2`)\n", ") AS t4\nORDER BY t4.`host` ASC, t4.`status` ASC, t4.`__eventstats_pos2` ASC"}, nil},
		// Events are ordered at the end anyway.
		{`index=web | eventstats count by host`, nil, []string{"row_number", "__eventstats_pos"}},
		// A BY field that never exists: no result is in a group.
		{`index=web | stats count by host | eventstats sum(count) AS t by nosuch`,
			[]string{"if(1, NULL, sum(t3.`count`) OVER ()) AS `t`"}, nil},
		// streamstats: rows numbered in result order (newest first for
		// events), running aggregates over the rows so far in the group,
		// output kept in that order.
		{`index=web | streamstats count AS n, avg(bytes) AS a by host`,
			[]string{"SELECT *, row_number() OVER (ORDER BY t1.`_time` DESC) AS `__streamstats_pos1`",
				"if(t2.`host` IS NULL, NULL, count() OVER w) AS `n`",
				"WINDOW w AS (PARTITION BY t2.`host` ORDER BY t2.`__streamstats_pos1` ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)\n    ORDER BY t2.`_time` DESC, t2.`__streamstats_pos1` ASC",
				"SELECT * EXCEPT (`__streamstats_pos1`)\n", "ORDER BY t3.`_time` DESC, t3.`__streamstats_pos1` ASC\nLIMIT 1000",
				"n:number a:number +fields"}, nil},
		// current=false: the rows before; an empty frame gives no value.
		{`index=web | streamstats current=f last(uri) AS prev`,
			[]string{"if(count() OVER w = 0, NULL, argMin(toString(t2.`fields`.`uri`), t2.`_time`) OVER w) AS `prev`", "ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)"}, nil},
		// window=N: the last N rows; with BY and global=true, the group's
		// rows among the last N of any group.
		{`index=web | streamstats window=3 sum(bytes) AS s`,
			[]string{"WINDOW w AS (ORDER BY t2.`__streamstats_pos1` ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)"}, nil},
		{`index=web | streamstats window=3 sum(bytes) AS s by host`,
			[]string{"PARTITION BY t2.`host` ORDER BY t2.`__streamstats_pos1` RANGE BETWEEN 2 PRECEDING AND CURRENT ROW"}, nil},
		{`index=web | streamstats current=f window=3 global=f sum(bytes) AS s by host`,
			[]string{"PARTITION BY t2.`host` ORDER BY t2.`__streamstats_pos1` ROWS BETWEEN 3 PRECEDING AND 1 PRECEDING", "if(t2.`host` IS NULL OR count() OVER w = 0, NULL,"}, nil},
		{`index=web | streamstats window=1 count`,
			[]string{"ROWS BETWEEN CURRENT ROW AND CURRENT ROW"}, nil},
		// After a sort, the rows are numbered in its order.
		{`index=web | sort host | streamstats count`,
			[]string{"row_number() OVER (ORDER BY toFloat64OrNull(t2.`host`) ASC NULLS LAST, t2.`host` ASC, t2.`_time` DESC) AS `__streamstats_pos2`"}, nil},
		// A results table keeps the order its command produced.
		{`index=web | stats count by host | streamstats sum(count) AS run`,
			[]string{"row_number() OVER (ORDER BY t2.`host` ASC) AS `__streamstats_pos2`", "ORDER BY t3.`host` ASC, t3.`__streamstats_pos2` ASC\n) AS t4\nORDER BY t4.`host` ASC, t4.`__streamstats_pos2` ASC"}, nil},
		// stats afterwards drops the helper column.
		{`index=web | streamstats count AS n | stats max(n)`,
			nil, []string{"EXCEPT (`__streamstats_pos1`)"}},
		// The helper columns never reach the output.
		{`index=web | head (status=200)`,
			[]string{"-- schema: _time:time _raw:string host:string source:string sourcetype:string index:string _indextime:time +fields"}, nil},
		// An event without the field matches no comparison on it (#386):
		// a search-time field's !=, ="", =* and < test the path, while
		// its = with a value empty text cannot equal keeps its form, and
		// so do the events table's own columns.
		{`index=web status!=404 uri="" clientip=* bytes<9`,
			[]string{
				"(`fields`.`status` IS NOT NULL AND NOT (lowerUTF8(toString(`fields`.`status`)) = '404'))",
				"(`fields`.`uri` IS NOT NULL AND (lowerUTF8(toString(`fields`.`uri`)) = ''))",
				"(`fields`.`clientip` IS NOT NULL AND (toString(`fields`.`clientip`) ILIKE '%'))",
				"(`fields`.`bytes` IS NOT NULL AND (toFloat64OrNull(toString(`fields`.`bytes`)) < 9))",
			}, nil},
		{`index=web status=404 status IN (500, 503) host!=web-01 sourcetype=*`,
			[]string{"(lowerUTF8(toString(`fields`.`status`)) = '404')", "NOT (lowerUTF8(`host`) = 'web-01')", "(`sourcetype` ILIKE '%')"},
			[]string{"IS NOT NULL"}},
		{`index=web status IN (500, "")`,
			[]string{"(`fields`.`status` IS NOT NULL AND ((lowerUTF8(toString(`fields`.`status`)) = '500') OR (lowerUTF8(toString(`fields`.`status`)) = '')))"}, nil},
		// A column made by eval may be null: NOT of a comparison on it
		// matches the rows without it, and an eval of host is not the
		// events table's column any more.
		{`index=web | eval h=host, host=lower(host) | search NOT h=web-01 host!=web-02`,
			[]string{"NOT (t3.`h` IS NOT NULL AND (lowerUTF8(t3.`h`) = 'web-01'))", "(t3.`host` IS NOT NULL AND NOT (lowerUTF8(t3.`host`) = 'web-02'))"}, nil},
		// where and eval read a missing search-time field as null, not
		// as empty text.
		{`index=web | where uri!="/" AND like(uri, "%") AND match(uri, ".")`,
			[]string{"(if(t1.`fields`.`uri` IS NULL, NULL, toString(t1.`fields`.`uri`)) != '/')",
				"like(if(t1.`fields`.`uri` IS NULL, NULL, toString(t1.`fields`.`uri`)), '%')",
				"match(if(t1.`fields`.`uri` IS NULL, NULL, toString(t1.`fields`.`uri`)), '.')"}, nil},
		// Search-time multivalue fields (#345). Before a spath without a
		// path, a search-time field reads as one value everywhere.
		{`index=app | where level="info" | table level | search level=info | stats count by level`,
			[]string{"(if(t1.`fields`.`level` IS NULL, NULL, toString(t1.`fields`.`level`)) = 'info')", "if(t2.`fields`.`level` IS NULL, NULL, toString(t2.`fields`.`level`)) AS `level`", "-- schema: level:string count:number\n"},
			[]string{"arrayExists", "arrayJoin", "Variant", "+multi"}},
		// After one, table keeps each event's values, and where, search
		// and stats read them.
		{`index=app | spath | table tags | where tags="a" | search tags!=b | stats count by tags`,
			[]string{"-- schema: tags:string count:number\n", " AS __values2_0\n",
				"if(length(__values2_0) > 1, CAST(__values2_0, 'Variant(Array(String), String)'), CAST(arrayElementOrNull(__values2_0, 1), 'Variant(Array(String), String)')) AS `tags`",
				"WHERE arrayExists(__l -> (toString(__l) = 'a'), arrayMap(", "ifNull(toJSONString(t4.`tags`), '')",
				"WHERE (notEmpty(arrayMap(", "AND NOT arrayExists(`__v` -> (lowerUTF8(`__v`) = 'b'), arrayMap(",
				"SELECT arrayJoin(arrayMap(", "ifNull(toJSONString(t5.`tags`), '')])))) AS `tags`, count() AS `count`"}, nil},
		// Arithmetic on such a column still reads its one value.
		{`index=app | spath | table duration_ms | eval s=duration_ms/1000`,
			[]string{"(toFloat64OrNull(toString(t3.`duration_ms`)) / nullIf(1000, 0)) AS `s`", "-- schema: duration_ms:dynamic s:number +multi"}, nil},
		// A multivalue column the compiler made: where compares each value
		// and stats groups by each.
		{`index=web | eval seg=split(uri, "/") | where seg="x" | stats count by seg`,
			[]string{"WHERE arrayExists(__l -> (__l = 'x'), t2.`seg`)", "SELECT arrayJoin(t3.`seg`) AS `seg`, count() AS `count`"}, nil},
		{`index=web | eval seg=split(uri, "/") | where seg!="x"`,
			[]string{"WHERE (notEmpty(t2.`seg`) AND NOT arrayExists(__l -> (__l = 'x'), t2.`seg`))"}, nil},
		// Both sides with several values: a pair compares true.
		{`index=web | eval a=split(uri, "/"), b=split(host, ".") | where a=b`,
			[]string{"arrayExists(__l -> arrayExists(__r -> (__l = __r), t3.`b`), t3.`a`)"}, nil},
	}
	for _, c := range cases {
		got := planSQL(t, c.query)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s\nmissing %q in:\n%s", c.query, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s\nunexpected %q in:\n%s", c.query, n, got)
			}
		}
	}
}

func TestPlanTimeZone(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	opts := CorpusOptions()
	opts.TimeZone = ny
	opts.DefaultEarliest = "@d" // the default range resolves in the zone too
	pl, err := spl.Parse(`index=web | eval t = strftime(_time, "%H:%M"), d = relative_time(_time, "@d") | timechart span=1d count`)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Build(pl, opts)
	if err != nil {
		t.Fatal(err)
	}
	got := p.Describe()
	for _, want := range []string{
		"-- range: 2026-11-05T05:00:00Z to 2026-11-05T12:00:00Z\n-- time zone: America/New_York\n",
		"formatDateTime(toDateTime64((toFloat64(toUnixTimestamp64Milli(t1.`_time`)) / 1000), 3, 'America/New_York'), '%H:%i', 'America/New_York')",
		"toStartOfDay(toDateTime64((toFloat64(toUnixTimestamp64Milli(t2.`_time`)) / 1000), 3, 'America/New_York'))",
		// A day bucket starts at the zone's midnight (D132-3).
		"toDateTime64(toStartOfInterval(t3.`_time`, INTERVAL 1 DAY, 'America/New_York'), 3, 'America/New_York')",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	opts.TimeZone = time.Local
	if _, err := Build(pl, opts); err == nil || !strings.Contains(err.Error(), "must be named") {
		t.Errorf("Local zone: err = %v", err)
	}
}

func TestCaseOptions(t *testing.T) {
	dir := t.TempDir()
	opts, err := CaseOptions(dir)
	if err != nil || opts.TimeZone != nil {
		t.Errorf("no tz file: %v, %v", opts.TimeZone, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tz"), []byte("Asia/Kolkata\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if opts, err := CaseOptions(dir); err != nil || opts.TimeZone == nil || opts.TimeZone.String() != "Asia/Kolkata" {
		t.Errorf("tz file: %v, %v", opts.TimeZone, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tz"), []byte("Mars/Olympus"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CaseOptions(dir); err == nil {
		t.Error("bad tz file: expected an error")
	}
}

func TestPlanErrors(t *testing.T) {
	cases := []struct{ in, wantSub string }{
		{`| stats count`, "must start with search terms"},
		{`index=web | transpose`, "not supported yet"},
		{`index=web [search index=os | fields host]`, "subsearches cannot run here"},
		{`index=web | stats foo(bytes)`, "not supported yet"},
		{`index=web | eval x = relative_time(_time, "yesterday")`, "relative_time(): \"yesterday\" is not a relative time modifier"},
		{`index=web | eval x = relative_time(_time, f)`, "needs a literal string"},
		{`index=web | eval x = tostring(bytes, "binary")`, "not one of hex, commas, duration"},
		{`index=web | eval x = tonumber(s, 37)`, "base from 2 to 36"},
		{`index=web | eval x = tonumber(s, b)`, "needs a literal string"},
		{`index=web | eval x = mvfilter(a = b)`, "exactly one field, found 2"},
		{`index=web | eval x = mvfilter(1 = 1)`, "exactly one field, found 0"},
		{`index=web | eval x = mvfilter(a, b)`, "takes 1 argument"},
		{`index=web | stats count | stats rate(count)`, "rate needs the _time field"},
		{`index=web | eval x = nosuchfn(1)`, "not supported yet"},
		{`index=web | eval x = if(1, 2)`, "takes 3 argument"},
		{`index=web earliest=-1h latest=-2h`, "must be after"},
		{`index=web earliest=yesterday`, "unrecognized time modifier"},
		{`index=web | stats count | timechart count`, "needs the _time field"},
		{`index=web | table host | search error`, "needs _raw"},
		{`index=web | stats count by host | rename *host AS *`, "empty name"},
		{`index=web | head (nosuchfn(x))`, "head: the eval function nosuchfn() is not supported yet"},
		{`index=web | rex mode=sed "s/(?<=a)b/c/"`, "rex mode=sed: error parsing regexp"},
		{`index=web | rex max_match=0 "(\d+)"`, "no named groups"},
		{`index=web | chart count, count over host by status`, "chart: the output field count is produced twice"},
		{`index=web | chart foo(bytes) over host by status`, "chart: the aggregation function foo is not supported yet"},
		{`index=web | eventstats count, count by host`, "eventstats: the output field count is produced twice"},
		{`index=web | eventstats nosuchfn(bytes)`, "eventstats: the aggregation function nosuchfn is not supported yet"},
		{`index=web | streamstats count, count by host`, "streamstats: the output field count is produced twice"},
		{`index=web | timechart span=1d count by host | search earliest=-1h`, "earliest= and latest= are only allowed in the first search"},
		{`index=web | timechart span=1d count by host | transpose`, "command transpose after a timechart pivot: transpose cannot run in-process yet"},
		{`index=web | iplocation clientip | stats count by Country`, "iplocation needs a GeoIP database, and none is loaded; an administrator loads one under Settings, Lookups, GeoIP"},
		{`index=web | transaction host | iplocation clientip`, "command iplocation after transaction: iplocation reads the GeoIP database in ClickHouse, so it must come before the commands that run in the engine"},
		{`index=web | ioc clientip | stats count by ioc_value`, "ioc needs threat intelligence indicators, and none are loaded"},
		{`index=web | transaction host | ioc clientip`, "command ioc after transaction: ioc reads the threat intelligence indicators in ClickHouse"},
	}
	for _, c := range cases {
		pl, err := spl.Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		_, err = Build(pl, CorpusOptions())
		if err == nil {
			t.Errorf("Build(%q): expected error containing %q", c.in, c.wantSub)
			continue
		}
		if !strings.Contains(err.Error(), c.wantSub) {
			t.Errorf("Build(%q): error %q does not contain %q", c.in, err, c.wantSub)
		}
	}
}

// The automatic enrichment: an events search takes ioc's fields over the
// events it keeps, after its order and cap; a search of results, one
// that runs ioc itself, and one with no indicators loaded do not.
func TestPlanIntelEnrichment(t *testing.T) {
	opts := CorpusOptions()
	def := &chsql.IntelDef{Net: "intel_v3_net", Val: "intel_v3_val", Ind: "intel_v3_ind", Fields: []string{"clientip"}, Auto: true}
	opts.Intel = func() (*chsql.IntelDef, error) { return def, nil }
	build := func(q string) *Plan {
		t.Helper()
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Build(pl, opts)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return p
	}
	p := build(`index=web status=500`)
	if !strings.Contains(p.SQL, "intel_v3_ind") || !p.Events {
		t.Fatalf("an events search is not enriched:\n%s", p.SQL)
	}
	limit := strings.Index(p.SQL, "LIMIT 1000")
	if limit < 0 || strings.Index(p.SQL, "intel_v3_net") > limit || !strings.HasSuffix(strings.TrimSpace(p.SQL), ".`_time` DESC") {
		t.Fatalf("the enrichment is not after the cap, or the order is lost:\n%s", p.SQL)
	}
	if !slices.Contains(p.Schema.Names(), "ioc_value") {
		t.Fatalf("the schema lacks the ioc fields: %v", p.Schema.Names())
	}
	if p := build(`index=web | stats count by clientip`); strings.Contains(p.SQL, "intel_v3") {
		t.Fatalf("a results search is enriched:\n%s", p.SQL)
	}
	if p := build(`index=web | ioc only=true clientip`); strings.Count(p.SQL, "AS `ioc_value`") != 1 {
		t.Fatalf("a search with ioc is enriched again:\n%s", p.SQL)
	}
	def.Auto = false
	if p := build(`index=web status=500`); strings.Contains(p.SQL, "intel_v3") {
		t.Fatalf("the enrichment ran while off:\n%s", p.SQL)
	}
	def.Auto = true
	opts.Intel = func() (*chsql.IntelDef, error) { return nil, chsql.ErrNoIntel }
	if p := build(`index=web status=500`); strings.Contains(p.SQL, "ioc") {
		t.Fatalf("enriched with no indicators:\n%s", p.SQL)
	}
}

// A results table gets a LIMIT when the search caps its rows; events keep
// their own cap, and a table keeps the order its last layer produced.
func TestPlanResultLimit(t *testing.T) {
	build := func(q string) string {
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		opts := CorpusOptions()
		opts.ResultLimit = 501
		p, err := Build(pl, opts)
		if err != nil {
			t.Fatal(err)
		}
		return p.SQL
	}
	if got := build(`index=web | stats count by host`); !strings.HasSuffix(got, ") AS t2\nLIMIT 501") || strings.Contains(got, "t2.`host` ASC") {
		t.Errorf("stats:\n%s", got)
	}
	if got := build(`index=web | sort -bytes | table host, bytes`); !strings.HasSuffix(got, "LIMIT 1000") || strings.Contains(got, "LIMIT 501") {
		// table keeps events output; the event cap applies.
		t.Errorf("events:\n%s", got)
	}
	if got := build(`index=web | stats count by host | sort -count`); !strings.HasSuffix(got, "\nLIMIT 501") {
		t.Errorf("sorted results:\n%s", got)
	}
	// With helper columns the table re-sorts, then caps.
	if got := build(`index=web | stats values(uri) AS u by host | sort host | mvexpand u`); !strings.Contains(got, "ORDER BY toFloat64OrNull(t4.`host`) ASC NULLS LAST, t4.`host` ASC, t4.`__mvexpand_pos3` ASC\nLIMIT 501") {
		t.Errorf("hidden columns:\n%s", got)
	}
}
