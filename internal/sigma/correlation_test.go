// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// correlationCorpus are the corpus cases (testdata/corpus) made from the
// correlation rules in testdata/rules/correlation.yml over the sample
// dataset's SSH and web events: the search a rule converts to, with its
// range written into the query, so the planner's golden SQL (one host
// and the cluster form) and the results from a real ClickHouse pin what
// the converter writes. Regenerate with go test ./internal/sigma
// -update, then the plans and the expected results.
var correlationCorpus = []struct {
	dir, title string
	every      int
	earliest   string
	latest     string
	test       bool
}{
	// An hourly run at 18:00 reads the hour's window before its own
	// hour, 16:00 to 18:00, and reports the windows that end from 17:00:
	// 198.51.100.77's, which began before 17:00, and none of the
	// earlier ones the test form below finds.
	{"correlation_event_count", "SSH password guessing from one address", 60, "11/02/2026:16:00:00", "11/02/2026:18:00:00", false},
	{"correlation_value_count", "One address trying many accounts over SSH", 60, "11/02/2026:09:00:00", "11/02/2026:12:00:00", false},
	// The run at 11:00 reports 203.0.113.9: a failed password at 09:41
	// and a page not found at 10:07, a window that straddles the run
	// at 10:00. 198.51.100.77's pair at 09:35 belongs to that run.
	{"correlation_temporal", "An address probing the web site and guessing SSH passwords", 60, "11/02/2026:09:30:00", "11/02/2026:11:00:00", false},
	// The test form: every window over a day.
	{"correlation_event_count_test", "SSH password guessing from one address", 60, "11/02/2026:00:00:00", "11/03/2026:00:00:00", true},
}

func TestCorrelationCorpus(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("testdata", "rules", "correlation.yml"))
	if err != nil {
		t.Fatal(err)
	}
	docs := ReadFile(string(src))
	table := NewTable(nil)
	for _, cc := range correlationCorpus {
		var rule *Rule
		for _, d := range docs {
			if d.Rule != nil && d.Rule.Title == cc.title {
				rule = d.Rule
			}
		}
		if rule == nil || rule.Correlation == nil {
			t.Fatalf("%s: no correlation rule titled %q", cc.dir, cc.title)
		}
		res := ConvertCorrelation(rule, fileRefs(docs, rule.Correlation.Rules, table), cc.every)
		if len(res.Problems) > 0 {
			t.Fatalf("%s: %v", cc.dir, res.Problems)
		}
		q := res.Query
		if cc.test {
			q = res.Test
		}
		q = "earliest=" + cc.earliest + " latest=" + cc.latest + " " + q
		if _, err := spl.Parse(q); err != nil {
			t.Fatalf("%s: %v", cc.dir, err)
		}
		dir := filepath.Join("..", "..", "testdata", "corpus", cc.dir)
		path := filepath.Join(dir, "query.spl")
		if *update {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(q+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", cc.dir, err)
		}
		if strings.TrimSpace(strings.ReplaceAll(string(want), "\r\n", "\n")) != q {
			t.Errorf("%s: the corpus query is not what the rule converts to; run go test ./internal/sigma -update\n got: %s", cc.dir, q)
		}
	}
}

func TestParseTimespan(t *testing.T) {
	for in, want := range map[string]int{"30s": 30, "5m": 300, "1h": 3600, "1d": 86400, " 2 h": 7200} {
		if got, err := ParseTimespan(in); err != nil || got != want {
			t.Errorf("%q: got %d %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "5", "m", "0m", "1w", "1.5h", "-5m"} {
		if _, err := ParseTimespan(in); err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
}

func TestCorrelationParseErrors(t *testing.T) {
	for _, src := range []string{
		"title: t\ncorrelation: event_count\n",
		"title: t\ncorrelation:\n  rules: [a]\n  timespan: 5m\n",
		"title: t\ncorrelation:\n  type: event_count\n  timespan: 5m\n",
		"title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n",
		"title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5 minutes\n",
		"title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5m\n  condition:\n    gte: many\n",
		"title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5m\n  condition:\n    about: 3\n",
		"title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5m\n  generate: sometimes\n",
		"title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5m\ndetection:\n  s:\n    a: 1\n  condition: s\n",
	} {
		docs := ReadFile(src)
		if len(docs) != 1 || docs[0].Err == "" {
			t.Errorf("read without an error: %q", src)
		}
	}
}

// TestCorrelationRenames checks a group-by field the rule's events carry
// under another name (a logsource row's rename) is copied to the
// correlation's own name, so the alert, the hold and the inbox all
// speak of the field the rule names.
func TestCorrelationRenames(t *testing.T) {
	src := "title: base\nname: base\nlogsource: {category: firewall}\ndetection:\n  s:\n    action: blocked\n  condition: s\n---\n" +
		"title: c\ncorrelation:\n  type: value_count\n  rules: base\n  group-by: SourceIp\n  timespan: 10m\n  condition:\n    field: DestinationPort\n    gte: 20\n"
	docs := ReadFile(src)
	table := NewTable(nil)
	res := ConvertCorrelation(docs[1].Rule, fileRefs(docs, []string{"base"}, table), 15)
	if len(res.Problems) > 0 {
		t.Fatal(res.Problems)
	}
	for _, want := range []string{"| eval SourceIp=src, DestinationPort=dest_port | sort 0 _time", "dc(DestinationPort) AS value_count by SourceIp", "where _time>=info_max_time-900 AND value_count>=20"} {
		if !strings.Contains(res.Query, want) {
			t.Errorf("missing %q in %s", want, res.Query)
		}
	}
	if res.Events != `index=* sourcetype IN ("cisco:asa", "paloalto:firewall", "fortinet:fortigate", "pfsense:filterlog", "unifi") action="blocked" | eval SourceIp=src, DestinationPort=dest_port` {
		t.Errorf("events: %s", res.Events)
	}
}
