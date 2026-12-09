// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestRestoreLookups: a lookup is exported as its description and, for
// a small file lookup, its rows; a KV store lookup's rows stay out, so
// writing one commits nothing; a restore brings back a deleted file
// lookup with its rows and definition, removes one added since, and
// names a KV store lookup it cannot bring back (D130-6).
func TestRestoreLookups(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := lookup.OpenStore(st)
	if err != nil {
		t.Fatal(err)
	}
	table, err := lookup.Parse("hosts", strings.NewReader("host,owner\nweb-*,web team\ndb-1,dba\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ls.Put(table, "Who owns which host", "pat"); err != nil {
		t.Fatal(err)
	}
	if _, err := ls.Define("hosts", &lookup.Definition{Match: map[string]string{"host": "wildcard"}}, "pat"); err != nil {
		t.Fatal(err)
	}
	if _, err := ls.CreateKV("seen", []string{"ip", "first"}, "First sightings", "pat"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ls.KVWrite("seen", "a", lookup.KVInsert, map[string]string{"ip": "10.0.0.1", "first": "x"}, "pat"); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	meta := string(tree["lookups/hosts.json"])
	if !strings.Contains(meta, `"description": "Who owns which host"`) || !strings.Contains(meta, `"WILDCARD"`) || strings.Contains(meta, "hash") || strings.Contains(meta, "updated_at") {
		t.Errorf("lookups/hosts.json = %s", meta)
	}
	if string(tree["lookups/hosts.csv"]) != "host,owner\nweb-*,web team\ndb-1,dba\n" {
		t.Errorf("lookups/hosts.csv = %q", tree["lookups/hosts.csv"])
	}
	if _, ok := tree["lookups/seen.csv"]; ok {
		t.Error("a KV store lookup's rows are in the history")
	}
	if !strings.Contains(string(tree["lookups/seen.json"]), `"kind": "kv"`) {
		t.Errorf("lookups/seen.json = %s", tree["lookups/seen.json"])
	}
	if err := Scan(tree); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "lookup.create", Target: "seen", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, err := r.Log(ctx, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	base := first[0].SHA

	// A KV row write changes nothing the history holds.
	if _, _, _, err := ls.KVWrite("seen", "b", lookup.KVInsert, map[string]string{"ip": "10.0.0.2", "first": "y"}, "pat"); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "lookup.update", Target: "seen", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	if again, _ := r.Log(ctx, 1, ""); again[0].SHA != base {
		t.Errorf("a KV row write made commit %s", again[0].Subject)
	}

	// Delete both, add another, then restore the lookups.
	for _, n := range []string{"hosts", "seen"} {
		if err := ls.Delete(n); err != nil {
			t.Fatal(err)
		}
	}
	extra, _ := lookup.Parse("extra", strings.NewReader("a\n1\n"))
	if _, err := ls.Put(extra, "", "pat"); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "lookup.delete", Target: "hosts", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, Stores{}, RestoreOptions{Ref: base, Paths: []string{"lookups/"}, Actor: "admin"}); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Errorf("restore without the lookup store: %v", err)
	}
	plan, err := r.Restore(ctx, Stores{Lookups: ls}, RestoreOptions{Ref: base, Paths: []string{"lookups/"}, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range plan.Changes {
		got = append(got, c.Status+" "+c.Path)
	}
	if strings.Join(got, ", ") != "D lookups/extra.csv, D lookups/extra.json, A lookups/hosts.csv, A lookups/hosts.json, A lookups/seen.json" {
		t.Errorf("plan = %v", got)
	}
	res, err := r.Restore(ctx, Stores{Lookups: ls}, RestoreOptions{Ref: base, Paths: []string{"lookups/"}, Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "lookup seen was not restored") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	m, err := ls.Get("hosts")
	if err != nil || m.Description != "Who owns which host" || m.Rows != 2 || m.Definition == nil || m.Definition.Match["host"] != "WILDCARD" {
		t.Errorf("hosts after the restore: %+v %v", m, err)
	}
	if _, err := ls.Get("extra"); err != lookup.ErrNotFound {
		t.Errorf("extra after the restore: %v", err)
	}
}
