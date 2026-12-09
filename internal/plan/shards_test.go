// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// planOnShards plans a query for a cluster of shards and returns its SQL.
func planOnShards(t *testing.T, query string) string {
	t.Helper()
	pl, err := spl.Parse(query)
	if err != nil {
		t.Fatalf("Parse(%q): %v", query, err)
	}
	// Any case directory gives the corpus options with the test lookups.
	opts, err := CaseOptions(filepath.Join("..", "..", "testdata", "corpus", "lookup_output"))
	if err != nil {
		t.Fatal(err)
	}
	opts.Cluster = "logline"
	p, err := Build(pl, opts)
	if err != nil {
		t.Fatalf("Build(%q): %v", query, err)
	}
	return p.SQL
}

// TestShardShapes pins the distributed forms (chsql/shards.go): where the
// shard-side query ends, which commands run twice and which aggregate in
// two stages. The corpus goldens (plan.cluster.txt) hold the whole SQL.
func TestShardShapes(t *testing.T) {
	const gather = "FROM cluster('logline', view("
	cases := []struct {
		query string
		want  map[string]int // fragment -> how many times it appears
	}{
		// An events search gathers at the end, with the order and the cap
		// on each shard and on the union.
		{`index=web error`, map[string]int{gather: 1, "ORDER BY t1.`_time` DESC": 1, "ORDER BY t2.`_time` DESC": 1, "LIMIT 1000": 2}},
		// stats: states on the shards, merged on the initiator, grouped
		// by the same keys both times.
		{`index=web | stats count, dc(clientip) AS ips by host`, map[string]int{gather: 1, "countState() AS `__s1`": 1, "uniqExactState(": 1, "countMerge(`__s1`) AS `count`": 1, "uniqExactMerge(`__s2`) AS `ips`": 1, "GROUP BY `host`": 2}},
		// Parametric and composite aggregates keep their parameters and
		// their arithmetic on the merge side.
		{`index=web | stats median(bytes) AS med, range(bytes) AS r, mode(status) AS m, values(host) AS hosts, list(status) AS l`,
			map[string]int{"quantileExactState(0.5)(": 1, "quantileExactMerge(0.5)(`__s1`)": 1, "maxMerge(`__s2`) - minMerge(`__s3`)": 1, "arrayElement(topKMerge(1)(`__s4`), 1)": 1, "arraySort(groupUniqArrayMerge(`__s5`))": 1, "groupArrayState(100)(": 1, "groupArrayMerge(100)(`__s6`)": 1}},
		// fieldsummary: each shard counts its (field, value) rows; the
		// statistics run over the merged counts on the initiator.
		{`index=web | fieldsummary status host`, map[string]int{gather: 1, "ARRAY JOIN [('host', ": 1, "countState() AS `__s1`, countIfState(__fs_i = 1) AS `__s2`": 1,
			"countMerge(`__s1`) AS `__fs_c`, countIfMerge(`__s2`) AS `__fs_e`": 1, "GROUP BY `field`, `value`": 2, "groupArraySorted(100)(": 1}},
		// Streaming commands stay on the shard side: the eval is inside
		// the view, the stats merge outside.
		{`index=web | eval kb = bytes / 1024 | stats sum(kb) by host`, map[string]int{gather: 1, "sumState(": 1, "sumMerge(`__s1`)": 1}},
		// timechart without a split fills the buckets on the merge side.
		{`index=web | timechart span=1d count`, map[string]int{"countState()": 1, "countMerge(`__s1`) AS `count`": 1, "WITH FILL": 1}},
		// top: the count merges, the percent and the limit run over the merged counts.
		{`index=web | top 3 status`, map[string]int{"countState()": 1, "countMerge(`__s1`) * 100 / sum(countMerge(`__s1`)) OVER ()": 1, "LIMIT 3": 1}},
		{`index=web | top limit=2 useother=true status by host`, map[string]int{"countState()": 1, "ORDER BY countMerge(`__s1`) DESC": 1}},
		// head, dedup and a limited sort run on each shard, then on the union.
		{`index=web | head 5`, map[string]int{gather: 1, "LIMIT 5": 2}},
		{`index=web | dedup host`, map[string]int{gather: 1, "LIMIT 1 BY": 2}},
		// The sort gathers the shards; the head after it runs once, on the union.
		{`index=web | sort - bytes | head 10`, map[string]int{gather: 1, "LIMIT 10000": 2, "LIMIT 10\n": 1}},
		// An unlimited sort sorts the union once: no order inside the view.
		{`index=web | sort 0 host`, map[string]int{gather: 1, "LIMIT 10000": 0, "ORDER BY toFloat64OrNull(t1.`host`)": 1}},
		// Window commands gather first and run on the initiator.
		{`index=web | eventstats count by host`, map[string]int{gather: 1, "OVER w": 1}},
		{`index=web | streamstats count`, map[string]int{gather: 1}},
		{`index=web | head (status=200)`, map[string]int{gather: 1, "row_number() OVER": 1}},
		// A lookup before the aggregation runs on each shard; the shard's
		// own copy of the table is joined inside the view.
		{`index=web | lookup hosts host OUTPUT team | stats count by team`, map[string]int{gather: 1, "LEFT ANY JOIN": 1, "countState()": 1}},
		// Once gathered, the rest runs on the initiator as on one host.
		{`index=web | stats count by host | sort - count | head 3`, map[string]int{gather: 1, "LIMIT 3": 1}},
		// A search from a lookup table reads nothing from the shards.
		{`| inputlookup hosts | stats count by team`, map[string]int{gather: 0, "countState": 0}},
	}
	for _, c := range cases {
		sql := planOnShards(t, c.query)
		for frag, n := range c.want {
			if got := strings.Count(sql, frag); got != n {
				t.Errorf("%s:\n  %q appears %d times, want %d\n%s", c.query, frag, got, n, sql)
			}
		}
	}
}

// The one-host plan is untouched by the distributed forms: planning with
// and without a cluster differs only inside the cluster plan.
func TestShardsLeaveOneHostAlone(t *testing.T) {
	for _, q := range []string{`index=web | stats count by host`, `index=web | head 5`, `index=web | top status`} {
		sql := planSQL(t, q)
		if strings.Contains(sql, "cluster(") || strings.Contains(sql, "State(") || strings.Contains(sql, "Merge(") {
			t.Errorf("%s: the one-host plan carries a distributed form:\n%s", q, sql)
		}
	}
}
