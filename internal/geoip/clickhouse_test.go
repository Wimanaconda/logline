// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package geoip_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/geoip/geoiptest"
	"github.com/Wimanaconda/logline/internal/state"
)

const testDB = "logline_geoip_test"

func setup(t *testing.T) (*geoip.Manager, *ch.Client) {
	t.Helper()
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	ctx := context.Background()
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+testDB+" SYNC"); err != nil {
		t.Fatal(err)
	}
	if err := admin.Exec(ctx, "CREATE DATABASE "+testDB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+testDB+" SYNC") })
	c, err := ch.Open(dsn, testDB)
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := &geoip.Manager{State: st, DB: testDB, Dir: dir, Nodes: func() []geoip.Node { return []geoip.Node{{Name: "local", Client: c}} }}
	return m, c
}

// where reads iplocation's fields for each address the way the
// compiled search does.
func where(t *testing.T, c *ch.Client, def *chsql.GeoIPDef, addrs ...string) map[string][3]string {
	t.Helper()
	var lits []string
	for _, a := range addrs {
		lits = append(lits, "'"+a+"'")
	}
	q := fmt.Sprintf(`SELECT a, dictGet('%[1]s.%[2]s', 'city', l), dictGet('%[1]s.%[2]s', 'country', l), dictGet('%[1]s.%[2]s', 'postal', l)
FROM (SELECT a, dictGet('%[1]s.%[3]s', 'loc', tuple(ifNull(toIPv6OrNull(trimBoth(a)), toIPv6('::')))) AS l FROM (SELECT arrayJoin([%[4]s]) AS a))`,
		testDB, def.Loc, def.Net, strings.Join(lits, ", "))
	res, err := c.Query(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][3]string{}
	for _, r := range res.Rows {
		out[fmt.Sprint(r[0])] = [3]string{fmt.Sprint(r[1]), fmt.Sprint(r[2]), fmt.Sprint(r[3])}
	}
	return out
}

func dictionaries(t *testing.T, c *ch.Client) string {
	t.Helper()
	res, err := c.Query(context.Background(), "SELECT name FROM system.dictionaries WHERE database = '"+testDB+"' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range res.Rows {
		names = append(names, fmt.Sprint(r[0]))
	}
	return strings.Join(names, " ")
}

// A load, a replace and a remove, with the addresses each database
// places checked through the dictionaries a search reads.
func TestLoadReplaceRemove(t *testing.T) {
	m, c := setup(t)
	ctx := context.Background()
	if _, err := m.Resolve(ctx, m.Nodes()); !errors.Is(err, chsql.ErrNoGeoIP) {
		t.Fatalf("no database: %v", err)
	}
	meta, err := m.LoadFile(ctx, geoiptest.DBIP(t, t.TempDir(), true), "dbip-city-lite-2026-11.csv.gz", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if meta.Version != 1 || meta.Format != geoip.FormatDBIP || meta.Date != "2026-11" || meta.Rows != 9 || meta.Skipped != 1 || meta.Reserved != 2 || meta.LoadedBy != "alice" {
		t.Errorf("meta %+v", meta)
	}
	def, err := m.Resolve(ctx, m.Nodes())
	if err != nil {
		t.Fatal(err)
	}
	got := where(t, c, def, "1.0.0.7", " 1.0.2.9 ", "10.1.2.3", "203.0.113.5", "0.1.2.3", "2001:200::1", "2a02:c7c:1::5", "::1", "junk", "", "::ffff:45.33.40.1", "45.33.40.1")
	for addr, want := range map[string][3]string{
		"1.0.0.7": {"Testfield", "Australia", ""}, " 1.0.2.9 ": {"Samplecity", "China", ""},
		"10.1.2.3": {}, "203.0.113.5": {}, "0.1.2.3": {}, "::1": {}, "junk": {}, "": {},
		"2001:200::1": {"Demoville", "Japan", ""}, "2a02:c7c:1::5": {"Sampleton, Upper", "United Kingdom", ""},
		"::ffff:45.33.40.1": {"Testville", "United States", ""}, "45.33.40.1": {"Testville", "United States", ""},
	} {
		if got[addr] != want {
			t.Errorf("%q: got %q, want %q", addr, got[addr], want)
		}
	}
	if d := dictionaries(t, c); d != "geoip_v1_loc geoip_v1_net" {
		t.Errorf("dictionaries %q", d)
	}

	// The replace: a second version, read whole once geoip.json names
	// it; the first's dictionaries and rows go.
	meta, err = m.LoadFile(ctx, geoiptest.MaxMind(t, t.TempDir()), "GeoLite2-City-CSV_20261110.zip", "bob")
	if err != nil {
		t.Fatal(err)
	}
	if meta.Version != 2 || meta.Format != geoip.FormatGeoLite2 || meta.Date != "2026-11-10" || meta.Rows != 4 || meta.Reserved != 1 {
		t.Errorf("meta %+v", meta)
	}
	def, err = m.Resolve(ctx, m.Nodes())
	if err != nil {
		t.Fatal(err)
	}
	got = where(t, c, def, "45.33.40.1", "5.9.1.1", "192.168.1.1", "2001:200::1", "1.0.0.7")
	for addr, want := range map[string][3]string{
		"45.33.40.1": {"Testville", "United States", "94536"}, "5.9.1.1": {"", "Germany", ""},
		"192.168.1.1": {}, "2001:200::1": {"Demoville", "Japan", "100-0001"}, "1.0.0.7": {},
	} {
		if got[addr] != want {
			t.Errorf("v2 %q: got %q, want %q", addr, got[addr], want)
		}
	}
	if d := dictionaries(t, c); d != "geoip_v2_loc geoip_v2_net" {
		t.Errorf("after the replace: dictionaries %q", d)
	}
	res, err := c.Query(ctx, "SELECT DISTINCT version FROM "+testDB+".geoip ORDER BY version")
	if err != nil || len(res.Rows) != 1 || fmt.Sprint(res.Rows[0][0]) != "2" {
		t.Errorf("versions left: %v %v", res, err)
	}

	// A dictionary lost (a ClickHouse that dropped it) is made again by
	// the next search once the minute's answer runs out.
	if err := c.Exec(ctx, "DROP DICTIONARY "+testDB+".geoip_v2_loc"); err != nil {
		t.Fatal(err)
	}
	fresh := &geoip.Manager{State: m.State, DB: testDB, Nodes: m.Nodes}
	if _, err := fresh.Resolve(ctx, fresh.Nodes()); err != nil {
		t.Fatalf("made again: %v", err)
	}
	if d := dictionaries(t, c); d != "geoip_v2_loc geoip_v2_net" {
		t.Errorf("made again: dictionaries %q", d)
	}

	was, err := m.Remove(ctx)
	if err != nil || was.Version != 2 {
		t.Fatalf("remove: %+v %v", was, err)
	}
	if d := dictionaries(t, c); d != "" {
		t.Errorf("after the remove: dictionaries %q", d)
	}
	if _, err := m.Resolve(ctx, m.Nodes()); !errors.Is(err, chsql.ErrNoGeoIP) {
		t.Errorf("after the remove: %v", err)
	}
	if _, err := m.Remove(ctx); !errors.Is(err, geoip.ErrNone) {
		t.Errorf("a second remove: %v", err)
	}
}

// An upload is kept and reviewed, then loaded in the background with
// its progress to follow; a version is never reused after a remove.
func TestStageAndStart(t *testing.T) {
	m, _ := setup(t)
	f, err := os.Open(geoiptest.DBIP(t, t.TempDir(), false))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rv, err := m.Stage(f, "dbip-city-lite-2026-11.csv")
	if err != nil {
		t.Fatal(err)
	}
	if rv.ID == "" || rv.Rows != 9 || rv.IPv6 != 2 || rv.Date != "2026-11" {
		t.Errorf("review %+v", rv)
	}
	if _, _, err := m.Staged(rv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start("0123456789abcdef", "alice"); !errors.Is(err, geoip.ErrNoUpload) {
		t.Errorf("unknown upload: %v", err)
	}
	st, err := m.Start(rv.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "running" || st.Total != 9 {
		t.Errorf("status %+v", st)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		st = m.Status()
		if st.State != "running" || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.State != "done" || st.Rows != 9 || st.Version != 1 || st.NodeDone != 1 {
		t.Fatalf("status %+v", st)
	}
	if _, _, err := m.Staged(rv.ID); !errors.Is(err, geoip.ErrNoUpload) {
		t.Errorf("the loaded upload is still kept: %v", err)
	}
	if _, err := m.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	meta, err := m.LoadFile(context.Background(), geoiptest.DBIP(t, t.TempDir(), false), "dbip-city-lite-2026-11.csv", "alice")
	if err != nil || meta.Version != 2 {
		t.Errorf("after a remove: %+v %v", meta, err)
	}
}
