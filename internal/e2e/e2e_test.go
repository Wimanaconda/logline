// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

// Package e2e runs the corpus against a real ClickHouse loaded with the
// sample dataset. Set LOGLINE_CH_DSN (for example
// http://default:logline@127.0.0.1:8123) to enable it. With
// LOGLINE_CH_SEARCH_DSN set too, the dataset is loaded through the first
// and the searches run through the second, an account under the search
// profile (see docs/SEARCH-LIMITS.md), as the engine runs them. With
// LOGLINE_CH_CLUSTER set to a cluster in the server's remote_servers, the
// dataset is loaded ON CLUSTER through the Distributed table, so each
// host's events sit on the shard its hash picks, the lookup tables are
// pushed to every node of the cluster (LOGLINE_CH_CA, the cluster's CA,
// /etc/logline/tls/ca.crt by default, lets the suite reach the other
// nodes' ClickHouse over HTTPS), and the searches are planned in their
// distributed forms (chsql/shards.go), reading the shards through
// `cluster(<name>, view(...))`: the results must be the ones expected.json
// holds, on one shard and on two.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/geoip/geoiptest"
	"github.com/Wimanaconda/logline/internal/intel/inteltest"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/state"
)

var update = flag.Bool("update", false, "rewrite expected.json files")

const testDB = "logline_test"

// corpusOptions are the planning options the corpus runs with: the
// corpus defaults, on the cluster LOGLINE_CH_CLUSTER names when set.
func corpusOptions() plan.Options {
	opts := plan.CorpusOptions()
	opts.Cluster = os.Getenv("LOGLINE_CH_CLUSTER")
	return opts
}

func TestCorpusResults(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	// The database may not exist yet, so connect without one for setup.
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	clusterName := os.Getenv("LOGLINE_CH_CLUSTER")
	if _, err := devdata.LoadOn(ctx, client, testDB, true, clusterName); err != nil {
		t.Fatal(err)
	}
	client.Database = testDB
	lookups, err := plan.LoadLookupDir(filepath.Join("..", "..", "testdata", "lookups"))
	if err != nil {
		t.Fatal(err)
	}
	// The lookup join runs on each shard against the copy of the lookup
	// table on the replica cluster() picks (D129-5), and every engine
	// keeps its own node's copy, so the suite pushes to every node.
	for _, sc := range nodeClients(t, ctx, client, clusterName) {
		syncer := &lookup.Syncer{Client: sc, DB: testDB}
		for name, tab := range lookups {
			if err := syncer.Push(ctx, tab, tab.Hash()); err != nil {
				t.Fatalf("lookup %s: %v", name, err)
			}
		}
	}
	// The GeoIP database the iplocation cases read (geoiptest's,
	// version 1, as plan.CaseOptions names it), on every node.
	loadGeoIP(t, ctx, nodeClients(t, ctx, client, clusterName))
	// The threat intelligence the ioc cases read (inteltest's, build 1,
	// as plan.CaseOptions names it), on every node.
	inteltest.Load(t, ctx, testDB, nodeClients(t, ctx, client, clusterName))
	if sdsn := os.Getenv("LOGLINE_CH_SEARCH_DSN"); sdsn != "" {
		if client, err = ch.Open(sdsn, testDB); err != nil {
			t.Fatal(err)
		}
		t.Logf("searching as %s", client.User())
	}

	// Sanity checks computed independently of the SQL compiler.
	events := devdata.Events()
	counts := map[string]int{}
	for _, e := range events {
		counts[e.Index]++
	}
	for idx, want := range counts {
		got := count(t, client, "index="+idx)
		if got != want {
			t.Errorf("index=%s: got %d events, want %d", idx, got, want)
		}
	}
	if got := count(t, client, "*"); got != len(events) {
		t.Errorf("all events: got %d, want %d", got, len(events))
	}

	dir := filepath.Join("..", "..", "testdata", "corpus")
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
			opts, err := plan.CaseOptions(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			opts.Cluster = os.Getenv("LOGLINE_CH_CLUSTER")
			got := run(t, client, strings.TrimSpace(string(queryBytes)), opts)
			expected := filepath.Join(dir, name, "expected.json")
			if *update {
				if err := os.WriteFile(expected, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(expected)
			if err != nil {
				t.Fatalf("missing expected.json; run with -update: %v", err)
			}
			if !bytes.Equal(bytes.TrimSpace(normalizeNewlines(want)), bytes.TrimSpace(got)) {
				t.Errorf("results differ from %s; run with -update to accept\n got:\n%s", expected, got)
			}
		})
	}
}

// nodeClients is a client for every replica of every shard of cluster:
// the given client for its own node, and for the others a client for
// that node's HTTPS port with the cluster's CA. Without a cluster it is
// the given client alone.
func nodeClients(t *testing.T, ctx context.Context, client *ch.Client, clusterName string) []*ch.Client {
	t.Helper()
	if clusterName == "" {
		return []*ch.Client{client}
	}
	res, err := client.Query(ctx, "SELECT shard_num, host_address, is_local FROM system.clusters WHERE cluster = '"+clusterName+"' ORDER BY shard_num, replica_num")
	if err != nil {
		t.Fatalf("system.clusters: %v", err)
	}
	var caPEM []byte
	out := []*ch.Client{}
	shards := map[string]bool{}
	for _, row := range res.Rows {
		shard, host, local := fmt.Sprint(row[0]), fmt.Sprint(row[1]), fmt.Sprint(row[2]) == "1"
		shards[shard] = true
		if local {
			out = append(out, client)
			continue
		}
		if caPEM == nil {
			caPath := os.Getenv("LOGLINE_CH_CA")
			if caPath == "" {
				caPath = "/etc/logline/tls/ca.crt"
			}
			if caPEM, err = os.ReadFile(caPath); err != nil {
				t.Fatalf("the cluster's CA, to reach the other nodes over HTTPS (LOGLINE_CH_CA): %v", err)
			}
		}
		c, err := client.ForServer("https://" + net.JoinHostPort(host, strconv.Itoa(cluster.HTTPSPort))).WithCA(caPEM)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Ping(ctx); err != nil {
			t.Fatalf("shard %s node %s: %v", shard, host, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		t.Fatalf("cluster %s has no nodes in system.clusters", clusterName)
	}
	t.Logf("%d node(s) in %d shard(s) on cluster %s", len(out), len(shards), clusterName)
	return out
}

// loadGeoIP loads geoiptest's DB-IP file into the test database as
// version 1, through the loader the engine uses.
func loadGeoIP(t *testing.T, ctx context.Context, clients []*ch.Client) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var nodes []geoip.Node
	for i, c := range clients {
		nodes = append(nodes, geoip.Node{Name: fmt.Sprintf("node%d", i+1), Client: c})
	}
	m := &geoip.Manager{State: st, DB: testDB, Nodes: func() []geoip.Node { return nodes }}
	meta, err := m.LoadFile(ctx, geoiptest.DBIP(t, t.TempDir(), false), "dbip-city-lite-2026-11.csv", "e2e")
	if err != nil {
		t.Fatalf("the GeoIP database: %v", err)
	}
	if meta.Version != 1 {
		t.Fatalf("the GeoIP database is version %d; the corpus plans read version 1", meta.Version)
	}
}

func normalizeNewlines(b []byte) []byte {
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

func count(t *testing.T, client *ch.Client, search string) int {
	t.Helper()
	rows := table(t, client, search+" | stats count", corpusOptions())
	if len(rows.Rows) != 1 {
		t.Fatalf("%s: expected one row, got %d", search, len(rows.Rows))
	}
	n, _ := rows.Rows[0]["count"].(int64)
	return int(n)
}

func table(t *testing.T, client *ch.Client, query string, opts plan.Options) *exec.Table {
	t.Helper()
	opts.Database = testDB
	return tableIn(t, client, query, opts)
}

// tableIn is table on the database opts names.
func tableIn(t *testing.T, client *ch.Client, query string, opts plan.Options) *exec.Table {
	t.Helper()
	res, err := search.Run(context.Background(), client, query, search.Options{Database: opts.Database, Earliest: opts.DefaultEarliest, Latest: opts.DefaultLatest, Limit: opts.EventLimit, Now: opts.Now, TimeZone: opts.TimeZone, Indexes: opts.Indexes, Lookups: opts.Lookups, Cluster: opts.Cluster, SearchTime: opts.SearchTime, GeoIP: opts.GeoIP, Intel: opts.Intel})
	if err != nil {
		var qe *search.QueryError
		if errors.As(err, &qe) {
			t.Fatalf("query %q: %v\n%s", query, err, qe.SQL)
		}
		t.Fatalf("search %q: %v", query, err)
	}
	return &exec.Table{Columns: res.Columns, Rows: res.Rows}
}

func run(t *testing.T, client *ch.Client, query string, opts plan.Options) []byte {
	t.Helper()
	tab := table(t, client, query, opts)
	type doc struct {
		Columns []string         `json:"columns"`
		Rows    []map[string]any `json:"rows"`
	}
	d := doc{Columns: tab.Columns}
	for _, r := range tab.Rows {
		m := map[string]any{}
		for _, c := range tab.Columns {
			m[c] = jsonValue(r[c])
		}
		d.Rows = append(d.Rows, m)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func jsonValue(v any) any {
	switch x := v.(type) {
	case time.Time:
		return x.UTC().Format("2006-01-02T15:04:05.000Z")
	case float64:
		// Round so tiny floating point differences between ClickHouse
		// versions do not churn the fixtures; to the nearest, negative
		// numbers too (adding a half and truncating took -63 to -62.999999).
		return math.Round(x*1e6) / 1e6
	}
	return v
}
