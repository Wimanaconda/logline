// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/spl"
)

// The summary golden plans (testdata/summaries): each case directory
// holds query.spl, and optionally tz, searchtime.json and options.json
// ({"no_summary": true, "indexes": [...]}); the summaries the cases may
// read are summaries.json, their coverage relative to FixedNow. plan.txt
// is the plan on one host, plan.cluster.txt on a cluster of shards,
// written with -update as the corpus's are.

type summaryFixture struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Query   string `json:"query"`
	Span    string `json:"span"`
	Covered []struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"covered"`
}

type summaryCaseOptions struct {
	NoSummary bool     `json:"no_summary"`
	Indexes   []string `json:"indexes"`
	Earliest  string   `json:"earliest"`
	Latest    string   `json:"latest"`
}

// summaryCaseOptions are the corpus options with the case's zone,
// search-time fields and options.
func summaryOptionsFor(t *testing.T, dir string) Options {
	t.Helper()
	opts := CorpusOptions()
	if b, err := os.ReadFile(filepath.Join(dir, "tz")); err == nil {
		loc, err := time.LoadLocation(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		opts.TimeZone = loc
	}
	if data, err := os.ReadFile(filepath.Join(dir, "searchtime.json")); err == nil {
		var sts map[string]*ingest.SearchTime
		if err := json.Unmarshal(data, &sts); err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(sts))
		for n := range sts {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			opts.SearchTime = append(opts.SearchTime, SearchTimeDefOf(n, sts[n]))
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "options.json")); err == nil {
		var co summaryCaseOptions
		if err := json.Unmarshal(data, &co); err != nil {
			t.Fatal(err)
		}
		opts.NoSummary = co.NoSummary
		if co.Indexes != nil {
			opts.Indexes = co.Indexes
		}
		if co.Earliest != "" {
			opts.DefaultEarliest = co.Earliest
		}
		if co.Latest != "" {
			opts.DefaultLatest = co.Latest
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return opts
}

// summaryDefs compiles the fixture's summaries under opts, the table
// names those of one host or of a cluster.
func summaryDefs(t *testing.T, fixtures []summaryFixture, opts Options, cluster bool) []SummaryDef {
	t.Helper()
	var defs []SummaryDef
	for _, f := range fixtures {
		sh, err := CompileSummary(f.Query, f.Span, opts)
		if err != nil {
			t.Fatalf("summary %s: %v", f.Name, err)
		}
		table := "`logline`.`summary_" + f.ID + "`"
		if cluster {
			table = "`logline`.`summary_" + f.ID + "_all`"
		}
		d := SummaryDef{ID: f.ID, Name: f.Name, Query: f.Query, Span: f.Span, Table: table, Template: sh.Template, States: sh.States}
		for _, c := range f.Covered {
			from, err := spl.ParseTimeIn(c.From, FixedNow, time.UTC)
			if err != nil {
				t.Fatal(err)
			}
			r := chsql.TimeRange{From: from.UTC()}
			if c.To != "" {
				to, err := spl.ParseTimeIn(c.To, FixedNow, time.UTC)
				if err != nil {
					t.Fatal(err)
				}
				r.To = to.UTC()
			}
			d.Covered = append(d.Covered, r)
		}
		defs = append(defs, d)
	}
	return defs
}

func TestSummaryPlans(t *testing.T) {
	dir := filepath.Join("testdata", "summaries")
	data, err := os.ReadFile(filepath.Join(dir, "summaries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []summaryFixture
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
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
			caseDir := filepath.Join(dir, name)
			q, err := os.ReadFile(filepath.Join(caseDir, "query.spl"))
			if err != nil {
				t.Fatal(err)
			}
			query := strings.TrimSpace(string(q))
			for _, cluster := range []bool{false, true} {
				opts := summaryOptionsFor(t, caseDir)
				opts.Summaries = summaryDefs(t, fixtures, opts, cluster)
				golden := filepath.Join(caseDir, "plan.txt")
				if cluster {
					opts.Cluster = corpusCluster
					golden = filepath.Join(caseDir, "plan.cluster.txt")
				}
				pl, err := spl.Parse(query)
				if err != nil {
					t.Fatal(err)
				}
				var got string
				p, err := Build(pl, opts)
				if err != nil {
					got = "-- query: " + query + "\n-- error: " + err.Error() + "\n"
				} else {
					got = "-- query: " + query + "\n" + p.Describe()
				}
				if *update {
					if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatalf("missing golden file; run with -update: %v", err)
				}
				if normalize(string(want)) != normalize(got) {
					t.Errorf("plan differs from %s; run go test ./internal/plan -update to accept\n got:\n%s", golden, got)
				}
			}
		})
	}
}

func TestSplitCovered(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 11, 1, h, 0, 0, 0, time.UTC) }
	e, l := at(0).Add(-17*time.Minute), at(10).Add(23*time.Minute)
	in, out := SplitCovered([]chsql.TimeRange{{From: at(2), To: at(4)}, {From: at(4), To: at(6)}, {From: at(8)}}, e, l, time.Hour)
	if len(in) != 2 || !in[0].From.Equal(at(2)) || !in[0].To.Equal(at(6)) || !in[1].From.Equal(at(8)) || !in[1].To.Equal(at(10)) {
		t.Fatalf("covered %v", in)
	}
	if len(out) != 3 || !out[0].From.Equal(e) || !out[0].To.Equal(at(2)) || !out[1].From.Equal(at(6)) || !out[2].To.Equal(l) {
		t.Fatalf("rest %v", out)
	}
	// Coverage that starts inside a bucket starts at the next one.
	in, _ = SplitCovered([]chsql.TimeRange{{From: at(1).Add(5 * time.Minute)}}, at(0), at(3), time.Hour)
	if len(in) != 1 || !in[0].From.Equal(at(2)) || !in[0].To.Equal(at(3)) {
		t.Fatalf("covered %v", in)
	}
	// Nothing whole: nothing covered.
	if in, _ := SplitCovered([]chsql.TimeRange{{From: at(1).Add(5 * time.Minute), To: at(1).Add(50 * time.Minute)}}, at(0), at(3), time.Hour); len(in) != 0 {
		t.Fatalf("covered %v", in)
	}
}

func TestMergeRanges(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 11, 1, h, 0, 0, 0, time.UTC) }
	got := MergeRanges([]chsql.TimeRange{{From: at(5), To: at(6)}, {From: at(1), To: at(3)}, {From: at(3), To: at(4)}, {From: at(8)}, {From: at(9), To: at(10)}})
	if len(got) != 3 || !got[0].To.Equal(at(4)) || !got[1].From.Equal(at(5)) || !got[2].Open() {
		t.Fatalf("%v", got)
	}
}

func TestValidSummarySpan(t *testing.T) {
	for _, ok := range []string{"1m", "5m", "15m", "1h", "2h", "1d"} {
		if _, err := ValidSummarySpan(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"30s", "7m", "5h", "2d", "1mon", "x"} {
		if _, err := ValidSummarySpan(bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func TestSummaryIndexes(t *testing.T) {
	for q, want := range map[string]string{
		"index=web status>=500":                "web",
		"(index=web OR index=proxy) error":     "proxy web",
		"index IN (b, a) | stats count":        "a b",
		"status=500 index=web index=other":     "web",
		"error":                                "",
		"index=web* error":                     "",
		"(index=web OR sourcetype=x) | x":      "",
		"index!=web":                           "",
		"NOT index=web":                        "",
		"index=web OR index=proxy | stats sum": "proxy web",
	} {
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		got := strings.Join(SummaryIndexes(pl.Commands[0].(*spl.SearchCmd)), " ")
		if got != want {
			t.Errorf("%s: got %q, want %q", q, got, want)
		}
	}
}

func TestCompileSummaryRefuses(t *testing.T) {
	opts := CorpusOptions()
	for q, want := range map[string]string{
		"index=web | stats list(host) by status":             "list",
		"index=web | stats mode(host)":                       "mode",
		"status>=500 | stats count by host":                  "name the indexes",
		"index=web earliest=-1d | stats count":               "earliest=",
		"index=web | sort host | stats count by host":        "one stats or timechart",
		"index=web | stats count by host | sort count":       "ends with stats or timechart",
		"index=web | stats count by _time":                   "_time",
		"index=web | transaction host | stats count by host": "one stats or timechart",
	} {
		_, err := CompileSummary(q, "5m", opts)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error saying %q", q, err, want)
		}
	}
	if _, err := CompileSummary("index=web | stats count", "7m", opts); err == nil {
		t.Error("a span that does not divide a day was taken")
	}
}

func TestCompileSummaryModes(t *testing.T) {
	opts := CorpusOptions()
	sh, err := CompileSummary("index=web status>=500 | timechart count, avg(bytes) by host", "5m", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !sh.Viewable || sh.Kind != "timechart" || strings.Join(sh.Keys, ",") != "_time,host" || len(sh.States) != 2 {
		t.Fatalf("%+v", sh)
	}
	if strings.Contains(sh.Template, "_time` >=") {
		t.Errorf("the template has a time range:\n%s", sh.Template)
	}
	// Search-time fields: a roll-up fills it.
	st := &ingest.SearchTime{Extract: []string{`sshd\[\d+\]: (?<ssh_outcome>Accepted|Failed) `}}
	opts.SearchTime = []SearchTimeDef{SearchTimeDefOf("linux_secure", st)}
	sh, err = CompileSummary("index=os | stats count by ssh_outcome", "1h", opts)
	if err != nil {
		t.Fatal(err)
	}
	if sh.Viewable || !strings.Contains(sh.Why, "search-time") {
		t.Fatalf("%+v", sh)
	}
	fill, err := SummaryFill("index=os | stats count by ssh_outcome", "1h", []chsql.TimeRange{{From: FixedNow.Add(-time.Hour), To: FixedNow}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fill, "`_time` >= fromUnixTimestamp64Milli(") || !strings.Contains(fill, "countState()") {
		t.Errorf("fill:\n%s", fill)
	}
}

// A search matches a summary whatever the order of its BY fields and
// whatever subset of the aggregates it asks for, and not when its filter
// differs. It matches by some of the summary's BY fields when every
// event it reads has the others, and top, rare and chart match a stats
// summary.
func TestMatchesSummary(t *testing.T) {
	opts := CorpusOptions()
	q := "index=web status>=500 | stats count, sum(bytes), dc(clientip) by host, status"
	sh, err := CompileSummary(q, "1h", opts)
	if err != nil {
		t.Fatal(err)
	}
	def := SummaryDef{ID: "x", Name: "x", Query: q, Span: "1h", Template: sh.Template, States: sh.States}
	for query, want := range map[string]bool{
		"index=web status>=500 | stats count by status, host":                true,
		"index=web status>=500 | stats dc(clientip) AS users by host status": true,
		"index=web status>=500 earliest=-90d | stats count by host status":   true,
		"index=web status>=400 | stats count by host, status":                false,
		"index=web status>=500 | timechart count by host":                    false,
		"index=web status>=500 | stats count by host, status | sort -count":  true,
		"index=web status>=500 | eval x=1 | stats count by host, status":     false,
		// status>=500 keeps only events with a status, and every event
		// has a host: either may be merged over.
		"index=web status>=500 | stats count by host":   true,
		"index=web status>=500 | stats sum(bytes)":      true,
		"index=web status>=500 | stats count by status": true,
		"index=web status>=500 | stats count by method": false,
		// top, rare and chart are counts and aggregates by their fields.
		"index=web status>=500 | top host":                           true,
		"index=web status>=500 | rare limit=3 status by host":        true,
		"index=web status>=500 | top useother=t limit=2 host":        true,
		"index=web status>=500 | chart count over host by status":    true,
		"index=web status>=500 | chart count by status":              true,
		"index=web status>=500 | chart span=10 count over status":    false,
		"index=web status>=500 | top host by method":                 false,
		"index=web status>=500 | chart dc(clientip) over host by st": false,
	} {
		if got := MatchesSummary(query, def, opts); got != want {
			t.Errorf("%s: got %v, want %v", query, got, want)
		}
	}

	// A summary whose filter does not keep only events with a status:
	// merging over status would count the events it left out.
	q = "index=web | stats count by host, status"
	if sh, err = CompileSummary(q, "1h", opts); err != nil {
		t.Fatal(err)
	}
	def = SummaryDef{ID: "y", Name: "y", Query: q, Span: "1h", Template: sh.Template, States: sh.States}
	for query, want := range map[string]bool{
		"index=web | stats count by status":                       true,
		"index=web | stats count by host":                         false,
		"index=web | top host":                                    false,
		"index=web | chart count over host by status":             false,
		"index=web | chart usenull=f count over host by status":   true,
		"index=web | chart count over status by host":             true,
		"index=web | stats count":                                 false,
		"index=web | eval host=lower(host) | stats count by host": false,
	} {
		if got := MatchesSummary(query, def, opts); got != want {
			t.Errorf("%s: got %v, want %v", query, got, want)
		}
	}

	// A timechart split by a field serves the same timechart without the
	// split when it counted the events without the field (usenull, the
	// default) or there are none.
	for _, c := range []struct {
		summary, query string
		want           bool
	}{
		{"index=web | timechart count by status", "index=web | timechart span=1h count", true},
		{"index=web | timechart usenull=f count by status", "index=web | timechart span=1h count", false},
		{"index=web status=* | timechart usenull=f count by status", "index=web status=* | timechart span=1h count", true},
		{"index=web NOT status=500 | timechart usenull=f count by status", "index=web NOT status=500 | timechart span=1h count", false},
		{"index=web status=5* | timechart usenull=f count by status", "index=web status=5* | timechart span=1h count", true},
		{"index=web | timechart usenull=f count by host", "index=web | timechart span=1h count", true},
	} {
		sh, err := CompileSummary(c.summary, "1h", opts)
		if err != nil {
			t.Fatal(err)
		}
		def := SummaryDef{ID: "z", Name: "z", Query: c.summary, Span: "1h", Template: sh.Template, States: sh.States}
		if got := MatchesSummary(c.query, def, opts); got != c.want {
			t.Errorf("%s from %s: got %v, want %v", c.query, c.summary, got, c.want)
		}
	}
}

// requiresField answers yes for any comparison on the field, which an
// event without it cannot pass (D386-1), and no for NOT of one.
func TestRequiresField(t *testing.T) {
	for q, want := range map[string]bool{
		"index=web status=500":                    true,
		"index=web status>=500":                   true,
		"index=web status<abc":                    true,
		"index=web status!=500":                   true,
		"index=web NOT status=500":                false,
		"index=web NOT status!=500":               false,
		`index=web (status!=500 OR status="")`:    true,
		`index=web status=""`:                     true,
		"index=web status=*":                      true,
		"index=web status=5*":                     true,
		"index=web status IN (500, 503)":          true,
		"index=web status IN (500, *)":            true,
		"index=web (status=500 OR status=503)":    true,
		"index=web (status=500 OR host=a)":        false,
		"index=web Status=500":                    false,
		"index=web error status=404 host=www*":    true,
		"index=web (status=500 OR (status>=400))": true,
	} {
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := requiresField(pl.Commands[0].(*spl.SearchCmd).Expr, "status"); got != want {
			t.Errorf("%s: got %v, want %v", q, got, want)
		}
	}
}

// present follows the field through the commands before the stats:
// eval, rename and the like may change it after the term that kept it.
func TestPresent(t *testing.T) {
	opts := CorpusOptions()
	for q, want := range map[string]bool{
		"index=web status=500 | stats count":                        true,
		"index=web | search status=500 | stats count":               true,
		"index=web | where bytes > 0 | stats count":                 false,
		"index=web status=500 | where bytes > 0 | stats count":      true,
		"index=web status=500 | eval x=1 | stats count":             true,
		"index=web status=500 | eval status=null() | stats count":   false,
		"index=web status=500 | rename code AS status | stats c":    false,
		"index=web | eval status=500 | search status=500 | stats c": true,
	} {
		pl, err := spl.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		_, prefix := summaryPrefix(pl)
		if got := opts.present("status", prefix); got != want {
			t.Errorf("%s: got %v, want %v", q, got, want)
		}
	}
	// The events' own columns are always there, unless a search-time
	// field of the name replaces one.
	pl, err := spl.Parse("index=web | stats count by host")
	if err != nil {
		t.Fatal(err)
	}
	_, prefix := summaryPrefix(pl)
	if !opts.present("host", prefix) || !opts.present("sourcetype", prefix) || opts.present("clientip", prefix) {
		t.Error("the events' columns are present, other fields are not")
	}
	opts.SearchTime = []SearchTimeDef{{Sourcetype: "x", Extract: []string{`host=(?<host>\S+)`}, Fields: []string{"host"}}}
	if opts.present("host", prefix) {
		t.Error("host is present though a search-time field replaces it")
	}
}
