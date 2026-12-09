// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/spl"
)

// marked is the search with the marker at both ends of every one of its
// double-quoted strings, so CheckShape can tell where they went.
func marked(q string) string {
	var out []byte
	at := 0
	for _, r := range splStrings(q) {
		out = append(out, q[at:r[0]+1]...)
		out = append(out, marker...)
		out = append(out, q[r[0]+1:r[1]-1]...)
		out = append(out, marker...)
		at = r[1] - 1
	}
	return string(append(out, q[at:]...))
}

// checkShapes plans query and its marked form under opts and checks
// every statement that compiles with chsql.CheckShape. It reports how
// many it checked and the first problem.
func checkShapes(query string, opts Options) (int, error) {
	n := 0
	for _, c := range []struct {
		query, marker string
	}{{query, ""}, {marked(query), marker}} {
		pl, err := spl.ParseExpanded(c.query)
		if err != nil {
			continue
		}
		p, err := Build(pl, opts)
		if err != nil {
			continue
		}
		n++
		if err := chsql.CheckShape(p.SQL, chsql.ShapeOptions{Database: opts.Database, Indexes: opts.Indexes, Marker: c.marker}); err != nil {
			return n, err
		}
	}
	return n, nil
}

// Every corpus search compiles to statements of the shape CheckShape
// holds them to: with every index and limited to the web index, on one
// host and on a cluster of shards, as written and with its strings
// marked. Limited to web, every read of the events table ANDs the index
// list's condition at the top of its WHERE.
func TestCorpusSQLShape(t *testing.T) {
	dir := corpusDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		query, base := corpusCase(t, filepath.Join(dir, e.Name()))
		for _, indexes := range [][]string{base.Indexes, {"web"}, {"web", "_*"}} {
			for _, cluster := range []string{"", corpusCluster} {
				opts := base
				opts.Indexes, opts.Cluster = indexes, cluster
				n, err := checkShapes(query, opts)
				if err != nil {
					t.Errorf("%s (indexes %v, cluster %q): %v", e.Name(), indexes, cluster, err)
				}
				checked += n
			}
		}
	}
	if checked < 1000 {
		t.Errorf("only %d statements checked", checked)
	}
}
