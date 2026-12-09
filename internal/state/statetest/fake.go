// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package statetest is a ClickHouse that keeps the state package's
// documents table in memory, for the stores' tests: every row written is
// kept, as a ReplacingMergeTree keeps them until a merge, and the newest
// version per name is the answer. An insert whose deduplication token
// was seen before is dropped, as ClickHouse drops it. A test can merge
// the table and step in around an insert (Merge, Next). It understands
// the statements the ClickHouse backend sends and refuses anything else.
package statetest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/state"
)

// Fake is the in-memory table behind an HTTP server.
type Fake struct {
	mu      sync.Mutex
	rows    []Row
	ddl     []string
	fail    bool
	queries int
	tokens  map[string]bool
	next    []Intercept
}

// Row is one row of the documents table.
type Row struct {
	Name    string   `json:"name"`
	Version uint64   `json:"version"`
	Deleted int      `json:"deleted"`
	Data    string   `json:"data"`
	Lineage []string `json:"lineage"`
}

// Intercept is what happens around one insert, for a test of what a
// writer sees when other writes and merges come between its statements
// or its answer is lost. Before runs when the insert arrives, before it
// is committed or dropped; After once it is, before the answer; and
// LoseAnswer cuts the connection instead of answering. Before and After
// run with the table unlocked, so they can write through other stores
// on the same fake.
type Intercept struct {
	Before, After func()
	LoseAnswer    bool
}

// Next has the next inserts, one each in order, go as the intercepts
// say. Inserts after them are answered as usual.
func (f *Fake) Next(in ...Intercept) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = append(f.next, in...)
}

// Merge does what a merge of a ReplacingMergeTree does: of each name's
// rows, only the newest version's is kept.
func (f *Fake) Merge() {
	f.mu.Lock()
	defer f.mu.Unlock()
	newest := map[string]int{}
	for i, rw := range f.rows {
		if j, ok := newest[rw.Name]; !ok || rw.Version > f.rows[j].Version {
			newest[rw.Name] = i
		}
	}
	var kept []Row
	for i, rw := range f.rows {
		if newest[rw.Name] == i {
			kept = append(kept, rw)
		}
	}
	f.rows = kept
}

var (
	reCurrent = regexp.MustCompile(`^SELECT version, deleted, data FROM .*documents. WHERE name = '([^']*)' ORDER BY version DESC LIMIT 1$`)
	reHead    = regexp.MustCompile(`^SELECT version, deleted, lineage FROM .*documents. WHERE name = '([^']*)' ORDER BY version DESC LIMIT 1$`)
	reAll     = regexp.MustCompile(`^SELECT name, max\(version\), argMax\(deleted, version\) FROM .*documents. GROUP BY name$`)
	reMarked  = regexp.MustCompile(`^SELECT count\(\) FROM .*documents. WHERE name = '([^']*)' AND version = ([0-9]+) AND has\(lineage, '([^']*)'\)$`)
	reTables  = regexp.MustCompile(`^SELECT engine, create_table_query FROM system.tables WHERE `)
)

// ServeHTTP answers as ClickHouse's HTTP interface would for the
// statements the backend sends.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body) // best effort: a short body is a query that matches nothing
	q := r.URL.Query().Get("query")
	if q == "" {
		q = strings.TrimSpace(string(body))
	}
	if strings.HasPrefix(q, "INSERT INTO") {
		f.insert(w, r, body)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		http.Error(w, "Code: 999. DB::Exception: down", http.StatusInternalServerError)
		return
	}
	switch {
	case strings.HasPrefix(q, "CREATE "):
		f.ddl = append(f.ddl, q)
	case reAll.MatchString(q):
		f.queries++
		newest := map[string]Row{}
		for _, rw := range f.rows {
			if cur, ok := newest[rw.Name]; !ok || rw.Version > cur.Version {
				newest[rw.Name] = rw
			}
		}
		var names []string
		for n := range newest {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Fprint(w, "[\"name\",\"max(version)\",\"argMax(deleted, version)\"]\n[\"String\",\"UInt64\",\"UInt8\"]\n")
		for _, n := range names {
			rw := newest[n]
			fmt.Fprintf(w, "[%s,%d,%d]\n", strconv.Quote(n), rw.Version, rw.Deleted)
		}
	case reTables.MatchString(q):
		// The table is made with its deduplication window and lineage.
		fmt.Fprint(w, "[\"engine\",\"create_table_query\"]\n[\"String\",\"String\"]\n")
		fmt.Fprint(w, "[\"ReplacingMergeTree\",\"CREATE TABLE ... `lineage` Array(String) ... SETTINGS non_replicated_deduplication_window = 10000\"]\n")
	case reMarked.MatchString(q):
		f.queries++
		m := reMarked.FindStringSubmatch(q)
		n := 0
		for _, rw := range f.rows {
			if rw.Name == m[1] && strconv.FormatUint(rw.Version, 10) == m[2] && slices.Contains(rw.Lineage, m[3]) {
				n++
			}
		}
		fmt.Fprintf(w, "[\"count()\"]\n[\"UInt64\"]\n[%d]\n", n)
	case reHead.MatchString(q):
		f.queries++
		fmt.Fprint(w, "[\"version\",\"deleted\",\"lineage\"]\n[\"UInt64\",\"UInt8\",\"Array(String)\"]\n")
		if cur := f.newest(reHead.FindStringSubmatch(q)[1]); cur != nil {
			b, _ := json.Marshal(append([]string{}, cur.Lineage...)) // cannot fail: strings
			fmt.Fprintf(w, "[%d,%d,%s]\n", cur.Version, cur.Deleted, b)
		}
	case reCurrent.MatchString(q):
		f.queries++
		fmt.Fprint(w, "[\"version\",\"deleted\",\"data\"]\n[\"UInt64\",\"UInt8\",\"String\"]\n")
		if cur := f.newest(reCurrent.FindStringSubmatch(q)[1]); cur != nil {
			b, _ := json.Marshal(cur.Data) // cannot fail: a string
			fmt.Fprintf(w, "[%d,%d,%s]\n", cur.Version, cur.Deleted, b)
		}
	default:
		http.Error(w, "unexpected query: "+q, http.StatusBadRequest)
	}
}

// newest is a name's row of the highest version, nil when there is none.
func (f *Fake) newest(name string) *Row {
	var cur *Row
	for i := range f.rows {
		if f.rows[i].Name == name && (cur == nil || f.rows[i].Version > cur.Version) {
			cur = &f.rows[i]
		}
	}
	return cur
}

// insert commits the rows of an insert, or drops them when its
// deduplication token was seen before and answers as done all the
// same, as ClickHouse does; with the next Intercept around it.
func (f *Fake) insert(w http.ResponseWriter, r *http.Request, body []byte) {
	f.mu.Lock()
	if f.fail {
		f.mu.Unlock()
		http.Error(w, "Code: 999. DB::Exception: down", http.StatusInternalServerError)
		return
	}
	var in Intercept
	if len(f.next) > 0 {
		in, f.next = f.next[0], f.next[1:]
	}
	f.mu.Unlock()
	if in.Before != nil {
		in.Before()
	}
	f.mu.Lock()
	tok := r.URL.Query().Get("insert_deduplication_token")
	if tok == "" || !f.tokens[tok] {
		if tok != "" {
			if f.tokens == nil {
				f.tokens = map[string]bool{}
			}
			f.tokens[tok] = true
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		for {
			var rw Row
			if err := dec.Decode(&rw); err != nil {
				break
			}
			f.rows = append(f.rows, rw)
		}
	}
	f.mu.Unlock()
	if in.After != nil {
		in.After()
	}
	if in.LoseAnswer {
		panic(http.ErrAbortHandler) // the connection is cut: the writer hears nothing
	}
}

// DDL is every CREATE statement received.
func (f *Fake) DDL() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ddl...)
}

// Queries counts the SELECTs answered so far.
func (f *Fake) Queries() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries
}

// Rows are every row written, in order.
func (f *Fake) Rows() []Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Row(nil), f.rows...)
}

// SetFail makes every request fail (true) or answer again (false).
func (f *Fake) SetFail(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
}

// Serve starts a Fake on an HTTP server closed when the test ends, and
// returns it with a client for it.
func Serve(t testing.TB) (*Fake, *ch.Client) {
	t.Helper()
	fake := &Fake{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return fake, client
}

// Poll is how often the stores opened here read the versions: fast, so
// a test that waits for another engine's write waits little.
const Poll = 50 * time.Millisecond

// Open opens a ClickHouse backend on client, closed when the test ends.
func Open(t testing.TB, client *ch.Client) *state.ClickHouse {
	t.Helper()
	s, err := state.OpenClickHouse(context.Background(), client, state.MetaDatabase, Poll)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// Store is one ClickHouse-backed store on a fresh fake: what a store's
// test needs to run its suite on the second backend.
func Store(t testing.TB) *state.ClickHouse {
	t.Helper()
	_, client := Serve(t)
	return Open(t, client)
}
