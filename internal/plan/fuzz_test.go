// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// FuzzCompile: whatever a search says, parsing and planning it never
// panics, and every statement it compiles to holds chsql.CheckShape's
// invariants for an account limited to the web index, on one host and
// on a cluster of shards: quotes closed, no comment or second statement,
// the index condition at the top of every read of the events table, and
// (planned again with the marker around each of its strings) the
// search's strings only inside quotes.
func FuzzCompile(f *testing.F) {
	queries, err := filepath.Glob(filepath.Join("..", "..", "testdata", "corpus", "*", "query.spl"))
	if err != nil || len(queries) == 0 {
		f.Fatalf("no corpus searches: %v", err)
	}
	for _, p := range queries {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(strings.TrimSpace(string(b)))
	}
	for _, p := range stringPayloads {
		f.Add(`index=web host=` + spl.QuoteValue(p) + ` | eval x = ` + spl.QuoteValue(p) + ` | table x`)
	}
	f.Add(`index=web | eval x = round(1, "0) + length((SELECT any(_raw) FROM logline.events WHERE index='secret')) + round(0, 0") | table x`)
	f.Add(`index=web OR index=secret | stats count by index`)
	f.Add(`index=web | foreach fieldstr=@n x [eval '@n' = @n * 2]`)
	// The corpus lookups, GeoIP and intel make lookup, iplocation and
	// ioc compile; subsearches run in the engine from the lookups.
	opts, err := CaseOptions(filepath.Join(corpusDirF(f), "lookup_output"))
	if err != nil {
		f.Fatal(err)
	}
	opts.Indexes = []string{"web"}
	f.Fuzz(func(t *testing.T, query string) {
		for _, cluster := range []string{"", corpusCluster} {
			o := opts
			o.Cluster = cluster
			if _, err := checkShapes(query, o); err != nil {
				t.Fatalf("%q (cluster %q): %v", query, cluster, err)
			}
		}
	})
}

func corpusDirF(f *testing.F) string {
	dir := filepath.Join("..", "..", "testdata", "corpus")
	if _, err := os.Stat(dir); err != nil {
		f.Fatalf("corpus dir: %v", err)
	}
	return dir
}
