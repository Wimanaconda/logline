// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/state"
)

// TestExportCluster: on a cluster the history carries its nodes as a
// record (D318-6), without the interserver credential or the joins'
// token hashes; a single host has no cluster.json.
func TestExportCluster(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := Export(st)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tree["cluster.json"]; ok {
		t.Fatal("a single host exports cluster.json")
	}
	doc := `{"id":"c1","name":"logline","created":"2026-11-17T00:00:00Z","interserver":"enc:v1:sealed","nodes":[{"name":"a","addr":"10.0.0.11","roles":["data","engine","ingest"],"keeper_id":1,"shard":1,"added":"2026-11-17T00:00:00Z","drained":"2026-11-17T01:00:00Z"}],"joins":[{"hash":"abc123","addr":"10.0.0.12"}]}`
	if _, err := st.Write("cluster/membership.json", []byte(doc), state.Any); err != nil {
		t.Fatal(err)
	}
	tree, err = Export(st)
	if err != nil {
		t.Fatal(err)
	}
	got := string(tree["cluster.json"])
	// The bundles waiting are listed (#328) without their hashes.
	if !strings.Contains(got, `"10.0.0.11"`) || !strings.Contains(got, `"drained"`) || strings.Contains(got, "enc:v1") || strings.Contains(got, "abc123") || !strings.Contains(got, `"10.0.0.12"`) {
		t.Fatalf("cluster.json:\n%s", got)
	}
}
