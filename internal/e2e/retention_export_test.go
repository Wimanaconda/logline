// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/schema"
)

const exportDB = "logline_export_test"

// TestRetentionExport: the days of an exported index that are past its
// retention go to the target as Parquet, sealed with the passphrase; a
// second run writes nothing new; the day already leaving the table is
// exported and reported missed; a fetched day loads back into ClickHouse
// with every event (D133-3 to 5).
func TestRetentionExport(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+exportDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+exportDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(exportDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 11, 3, 0, 0, 0, time.UTC)
	today := now.Truncate(24 * time.Hour)
	// web keeps 10 days: the days 11, 12 and 13 days back are due (13 is
	// already leaving); 9 days back is not; app is not exported.
	var rows []map[string]any
	add := func(index string, daysBack, n int) {
		for i := 0; i < n; i++ {
			ts := today.AddDate(0, 0, -daysBack).Add(time.Duration(i) * time.Hour)
			rows = append(rows, map[string]any{"_time": ts.Format("2006-01-02 15:04:05.000"), "_indextime": ts.Format("2006-01-02 15:04:05.000"),
				"index": index, "host": fmt.Sprintf("h%d", i%3), "source": "s", "sourcetype": "st", "_raw": fmt.Sprintf("%s %d %d", index, daysBack, i), "fields": map[string]any{"n": i}})
		}
	}
	add("web", 9, 5)
	add("web", 11, 7)
	add("web", 12, 6)
	add("web", 13, 2)
	add("app", 11, 4)
	if err := client.Insert(ctx, "`"+exportDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	p := install.Paths{Root: root}
	if err := os.MkdirAll(p.Backups(), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &install.BackupTarget{Type: install.TargetPath, Path: filepath.Join(root, "target"), Passphrase: []byte("correct horse battery staple export")}
	if err := os.MkdirAll(target.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	pol := retention.Policy{DefaultDays: 30, Indexes: map[string]int{"web": 10}, Export: []string{"web"}}
	log := &install.Log{Out: &bytes.Buffer{}}
	opt := install.ExportOptions{Client: client, Target: target, Policy: &pol, Now: now, DB: exportDB}
	st, err := install.ExportExpiring(ctx, log, p, opt)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, d := range st.Exported {
		got[d.Day] = d.Rows
	}
	want := map[string]int64{today.AddDate(0, 0, -11).Format("2006-01-02"): 7, today.AddDate(0, 0, -12).Format("2006-01-02"): 6, today.AddDate(0, 0, -13).Format("2006-01-02"): 2}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("exported %v, want %v", got, want)
	}
	if len(st.Missed) != 1 || !strings.HasSuffix(st.Missed[0], today.AddDate(0, 0, -13).Format("2006-01-02")) {
		t.Errorf("missed %v", st.Missed)
	}
	// Sealed on the target: the bytes there are not Parquet.
	raw, err := os.ReadFile(filepath.Join(target.Path, "exports", "web", today.AddDate(0, 0, -11).Format("2006-01-02")+".parquet"))
	if err != nil || bytes.HasPrefix(raw, []byte("PAR1")) {
		t.Fatalf("the object on the target: %v, starts %q", err, raw[:min(len(raw), 8)])
	}
	// Run again: everything due is there already.
	again, err := install.ExportExpiring(ctx, log, p, opt)
	if err != nil || len(again.Exported) != 0 {
		t.Errorf("second run: %v %+v", err, again.Exported)
	}
	list, err := install.ListExports(ctx, target, "")
	if err != nil || len(list) != 3 || list[0].Index != "web" {
		t.Fatalf("list: %v %+v", err, list)
	}
	// Fetch one, opened with the passphrase, and load it back.
	day := today.AddDate(0, 0, -11).Format("2006-01-02")
	files, err := install.FetchExport(ctx, target, "web", day, filepath.Join(root, "web.parquet"))
	if err != nil || len(files) != 1 {
		t.Fatalf("fetch: %v %v", err, files)
	}
	pq, err := os.ReadFile(files[0])
	if err != nil || !bytes.HasPrefix(pq, []byte("PAR1")) || !bytes.HasSuffix(pq, []byte("PAR1")) {
		t.Fatalf("the fetched file is not Parquet: %v", err)
	}
	if err := client.Exec(ctx, "CREATE TABLE `"+exportDB+"`.`back` AS `"+exportDB+"`.`events`"); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dsn)
	q := u.Query()
	q.Set("query", "INSERT INTO `"+exportDB+"`.`back` FORMAT Parquet")
	u.RawQuery = q.Encode()
	resp, err := http.Post(u.String(), "application/octet-stream", bytes.NewReader(pq))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("loading it back: %v %v", err, resp)
	}
	resp.Body.Close()
	res, err := client.Query(ctx, "SELECT count(), uniqExact(host), sum(toInt64(fields.n)) FROM `"+exportDB+"`.`back`")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(res.Rows[0]) != "[7 3 21]" {
		t.Errorf("loaded back: %v", res.Rows[0])
	}
}
