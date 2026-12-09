// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/search"
)

// `bench search` measures what the events table's skip indexes
// (schema.Indexes) are worth to a needle search over everything the
// table holds: it plants a few events carrying words nothing else has,
// then runs a search for each needle form the planner compiles
// differently (a bare word, a quoted phrase, a wildcard) with the skip
// indexes off and on, and reports the time, the rows and bytes
// ClickHouse read and the granules it selected for each. A common word
// goes with them to show what an index cannot do for a term that is in
// every block.

// SearchOptions configures Search.
type SearchOptions struct {
	// Client is the engine's account: it plants the needles and reads
	// system.query_log. SearchClient runs the searches as the engine
	// does, as the search account under its limits; nil uses Client.
	Client, SearchClient *ch.Client
	Limits               limits.Limits
	Database             string
	// Needles is how many events each needle is planted in, spread over
	// the days the table holds (default 3); Repeat how many times each
	// search runs for the median (default 3).
	Needles, Repeat int
	// Common is a word expected in many events, searched for contrast
	// (default "error").
	Common string
	// Clean deletes the planted events afterwards (a mutation).
	Clean bool
}

// SearchReport is what Search measured.
type SearchReport struct {
	At   time.Time `json:"at"`
	Rows int64     `json:"rows"`
	// From and To bound the table's events; Days is how many days hold
	// one; Bytes is the table on disk and Granules its marks, the unit
	// a skip index selects or skips.
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Days     int       `json:"days"`
	Bytes    int64     `json:"bytes"`
	Granules int64     `json:"granules"`
	// Indexes are the table's skip indexes, "name type".
	Indexes []string `json:"indexes"`
	// Planted is how many needle events were inserted, in which index.
	Planted      int            `json:"planted"`
	PlantedIndex string         `json:"planted_index"`
	Cleaned      bool           `json:"cleaned,omitempty"`
	Results      []NeedleResult `json:"results"`
}

// NeedleResult is one search, with the skip indexes off and on.
type NeedleResult struct {
	Query string `json:"query"`
	// Kind says what the needle is (a word, a phrase, a wildcard, a
	// common word) and Form the predicate the planner compiled it to.
	Kind string    `json:"kind"`
	Form string    `json:"form"`
	Off  SearchRun `json:"indexes_off"`
	On   SearchRun `json:"indexes_on"`
}

// SearchRun is the median time of a search's runs and what the last
// run read, from system.query_log.
type SearchRun struct {
	Ms        float64 `json:"ms"`
	Rows      int     `json:"rows"` // rows the search returned
	ReadRows  int64   `json:"read_rows"`
	ReadBytes int64   `json:"read_bytes"`
	Granules  int64   `json:"granules"` // selected marks
	Error     string  `json:"error,omitempty"`
}

// Search plants the needles, runs the searches and reports.
func Search(ctx context.Context, o SearchOptions) (*SearchReport, error) {
	if o.SearchClient == nil {
		o.SearchClient = o.Client
	}
	if o.Needles <= 0 {
		o.Needles = 3
	}
	if o.Repeat <= 0 {
		o.Repeat = 3
	}
	if o.Common == "" {
		o.Common = "error"
	}
	if o.Limits == (limits.Limits{}) {
		o.Limits = limits.Defaults()
	}
	table := fmt.Sprintf("`%s`.`events`", o.Database)
	r := &SearchReport{At: time.Now().UTC()}

	res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT count(), min(`_time`), max(`_time`), uniqExact(toDate(`_time`)) FROM %s", table))
	if err != nil {
		return nil, fmt.Errorf("reading the table: %w", err)
	}
	if len(res.Rows) == 1 && len(res.Rows[0]) == 4 {
		r.Rows = toInt64(res.Rows[0][0])
		r.From, _ = res.Rows[0][1].(time.Time) // best effort: a zero time when ClickHouse's answer was not one
		r.To, _ = res.Rows[0][2].(time.Time)   // best effort: as above
		r.Days = int(toInt64(res.Rows[0][3]))
	}
	res, err = o.Client.Query(ctx, fmt.Sprintf("SELECT sum(bytes_on_disk), sum(marks) FROM system.parts WHERE active AND database = %s AND table = 'events'", lit(o.Database)))
	if err != nil {
		return nil, fmt.Errorf("reading system.parts: %w", err)
	}
	if len(res.Rows) == 1 && len(res.Rows[0]) == 2 {
		r.Bytes, r.Granules = toInt64(res.Rows[0][0]), toInt64(res.Rows[0][1])
	}
	res, err = o.Client.Query(ctx, fmt.Sprintf("SELECT name, type_full FROM system.data_skipping_indices WHERE database = %s AND table = 'events' ORDER BY name", lit(o.Database)))
	if err != nil {
		return nil, fmt.Errorf("reading the indexes: %w", err)
	}
	for _, row := range res.Rows {
		if len(row) == 2 {
			r.Indexes = append(r.Indexes, fmt.Sprintf("%v %v", row[0], row[1]))
		}
	}

	// The needles go into the index with the most events, among the
	// ordinary ones, so the search reads where the data is.
	r.PlantedIndex = "main"
	res, err = o.Client.Query(ctx, fmt.Sprintf("SELECT `index` FROM %s WHERE `index` NOT LIKE '\\_%%' GROUP BY `index` ORDER BY count() DESC LIMIT 1", table))
	if err == nil && len(res.Rows) == 1 && len(res.Rows[0]) == 1 {
		r.PlantedIndex = fmt.Sprint(res.Rows[0][0])
	}
	id := randomHex(4)
	word := "bqz" + id
	phrase := "cerulean kettle " + id
	now := time.Now().UTC()
	from, to := r.From, r.To
	if from.IsZero() || to.IsZero() {
		from, to = now, now
	}
	rows := make([]map[string]any, 0, o.Needles)
	for i := 0; i < o.Needles; i++ {
		t := from.Add(time.Duration(float64(to.Sub(from)) * float64(i+1) / float64(o.Needles+1)))
		stamp := t.Format("2006-01-02 15:04:05.000")
		rows = append(rows, map[string]any{
			"_time": stamp, "_indextime": stamp, "index": r.PlantedIndex, "host": "bench", "source": plantedSource, "sourcetype": plantedSourcetype,
			"_raw":   fmt.Sprintf("%s bench needle %s %s", t.Format(time.RFC3339), word, phrase),
			"fields": map[string]any{},
		})
	}
	if err := o.Client.Insert(ctx, table, rows); err != nil {
		return nil, fmt.Errorf("planting the needles: %w", err)
	}
	r.Planted = len(rows)

	// The whole table: a day more than it spans, so the range prunes
	// nothing and the indexes are what is measured.
	days := int(now.Sub(from).Hours()/24) + 2
	earliest := fmt.Sprintf("-%dd", days)
	needles := []NeedleResult{
		{Query: "index=* " + word, Kind: "a word", Form: "hasToken(lower(_raw), ...)"},
		{Query: `index=* "` + phrase + `"`, Kind: "a phrase", Form: "lower(_raw) LIKE '%...%'"},
		{Query: "index=* cerulean*" + id, Kind: "a wildcard", Form: "lower(_raw) LIKE '%cerulean%...%'"},
		{Query: "index=* " + o.Common, Kind: "a common word", Form: "hasToken(lower(_raw), ...)"},
	}
	if !isWord(o.Common) {
		needles[3].Form = "lower(_raw) LIKE '%...%'"
	}
	for i := range needles {
		n := &needles[i]
		n.Off = o.run(ctx, n.Query, earliest, "0")
		n.On = o.run(ctx, n.Query, earliest, "1")
	}
	r.Results = needles

	if o.Clean {
		if err := o.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s DELETE WHERE `sourcetype` = %s AND `source` = %s", table, lit(plantedSourcetype), lit(plantedSource))); err != nil {
			return r, fmt.Errorf("deleting the planted needles: %w", err)
		}
		r.Cleaned = true
	}
	return r, nil
}

const (
	plantedSource     = "logline bench search"
	plantedSourcetype = "bench:needle"
)

// run searches Repeat times with use_skip_indexes set, as the engine
// searches, and reports the median time with what the last run read.
func (o SearchOptions) run(ctx context.Context, query, earliest, useSkipIndexes string) SearchRun {
	var out SearchRun
	var times []float64
	var lastID string
	for i := 0; i < o.Repeat; i++ {
		lastID = "bench-search-" + randomHex(8)
		opts := search.Options{Database: o.Database, Earliest: earliest, Latest: "now", Limit: min(1000, o.Limits.Events),
			TableRows: o.Limits.TableRows, MaxBytes: o.Limits.TableBytes, QueryID: lastID, Killer: o.Client, Indexes: chsql.EveryIndex,
			Settings: map[string]string{"use_skip_indexes": useSkipIndexes}}
		sctx, cancel := context.WithTimeout(ctx, o.Limits.EngineTimeout())
		start := time.Now()
		res, err := search.Run(sctx, o.SearchClient, query, opts)
		cancel()
		times = append(times, float64(time.Since(start).Microseconds())/1000)
		if err != nil {
			out.Error = err.Error()
			return out
		}
		out.Rows = len(res.Rows)
	}
	sort.Float64s(times)
	out.Ms = times[len(times)/2]
	// The query log is written in batches; flush it, or wait for it.
	_ = o.Client.Exec(ctx, "SYSTEM FLUSH LOGS") // best effort: an account without the grant waits for the flush below
	for attempt := 0; attempt < 10; attempt++ {
		res, err := o.Client.Query(ctx, "SELECT read_rows, read_bytes, ProfileEvents['SelectedMarks'] FROM system.query_log WHERE type = 'QueryFinish' AND query_id = "+lit(lastID)+" ORDER BY event_time DESC LIMIT 1")
		if err != nil {
			out.Error = "system.query_log: " + err.Error()
			return out
		}
		if len(res.Rows) == 1 && len(res.Rows[0]) == 3 {
			out.ReadRows, out.ReadBytes, out.Granules = toInt64(res.Rows[0][0]), toInt64(res.Rows[0][1]), toInt64(res.Rows[0][2])
			return out
		}
		select {
		case <-ctx.Done():
			out.Error = ctx.Err().Error()
			return out
		case <-time.After(2 * time.Second):
		}
	}
	out.Error = "the run did not reach system.query_log in 20 seconds"
	return out
}

// FormatSearch writes a report as text with a table for BENCH.md.
func FormatSearch(r *SearchReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Searches over everything the table holds: %s events over %d day%s (%s to %s), %s on disk, %s granules; skip indexes: %s.\n",
		commas(float64(r.Rows)), r.Days, plural(r.Days), r.From.Format("2006-01-02"), r.To.Format("2006-01-02"), bytesHuman(r.Bytes), commas(float64(r.Granules)), strings.Join(r.Indexes, ", "))
	fmt.Fprintf(&b, "%d needle event%s planted in index %s (sourcetype %s)", r.Planted, plural(r.Planted), r.PlantedIndex, plantedSourcetype)
	if r.Cleaned {
		b.WriteString(", deleted afterwards")
	}
	b.WriteString(".\n\n")
	b.WriteString("| Search | Compiled to | Skip indexes off | Skip indexes on | Faster |\n|---|---|---|---|---|\n")
	for _, n := range r.Results {
		fmt.Fprintf(&b, "| `%s` (%s) | `%s` | %s | %s | %s |\n", n.Query, n.Kind, n.Form, runCell(n.Off, r.Granules), runCell(n.On, r.Granules), faster(n.Off, n.On))
	}
	return b.String()
}

func runCell(s SearchRun, granules int64) string {
	if s.Error != "" {
		return "failed: " + s.Error
	}
	cell := fmt.Sprintf("%s, %d row%s; read %s rows, %s", ms(s.Ms), s.Rows, plural(s.Rows), commas(float64(s.ReadRows)), bytesHuman(s.ReadBytes))
	if granules > 0 {
		cell += fmt.Sprintf(", %s of %s granules", commas(float64(s.Granules)), commas(float64(granules)))
	}
	return cell
}

func faster(off, on SearchRun) string {
	if off.Error != "" || on.Error != "" || on.Ms <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1fx", off.Ms/on.Ms)
}

// isWord says whether the planner compiles a term to hasToken: ASCII
// letters and digits only (chsql.isToken).
func isWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // cannot fail: crypto/rand.Read never returns an error (Go 1.24+)
	return hex.EncodeToString(b)
}

func lit(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case string:
		var n int64
		_, _ = fmt.Sscan(x, &n) // best effort: a figure that does not parse reads as 0
		return n
	}
	return 0
}
