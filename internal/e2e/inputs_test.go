// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/server"
)

const inputsDB = "logline_inputs_test"

// The Inputs page's state on a real ClickHouse: events counted per input
// by fields.input_id, and those stored before the field by the source the
// input's tagging gives them; and Vector's own errors tied to an input
// by span.component_id, as Vector writes them.
func TestInputsState(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP TABLE IF EXISTS `"+inputsDB+"`.`events`"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(inputsDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	var rows []map[string]any
	add := func(ago time.Duration, index, source, sourcetype string, fields map[string]any) {
		ts := now.Add(-ago).Format("2006-01-02 15:04:05.000")
		rows = append(rows, map[string]any{"_time": ts, "_indextime": ts, "index": index, "host": "h", "source": source, "sourcetype": sourcetype, "_raw": "x", "fields": fields})
	}
	for i := 0; i < 5; i++ {
		add(time.Duration(i)*time.Minute, "os", "syslog:5514", "syslog", map[string]any{})
	}
	add(3*time.Hour, "os", "syslog:5514", "syslog", map[string]any{}) // newer than a day, older than an hour
	add(2*time.Minute, "app", "/var/log/app/checkout.log", "json", map[string]any{})
	// Events that carry the input that took them in (fields.input_id) are
	// counted by it, whatever their source: two whose sender set a
	// source of its own, and one whose source the syslog input's tagging
	// would give but which another input took in.
	add(time.Minute, "app", "checkout-service", "json", map[string]any{"input_id": "app-files"})
	add(time.Minute, "app", "checkout-service", "json", map[string]any{"input_id": "app-files"})
	add(time.Minute, "os", "syslog:5514", "syslog", map[string]any{"input_id": "quiet"})
	add(time.Minute, "_internal", "vector", "vector", map[string]any{"level": "ERROR", "message": "Mapping failed with event.",
		"span": map[string]any{"component_id": "tag_syslog_main", "component_kind": "transform"}})
	add(time.Minute, "_internal", "vector", "vector", map[string]any{"level": "INFO", "message": "fine", "span": map[string]any{"component_id": "in_syslog_main"}})
	if err := client.Insert(ctx, "`"+inputsDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	client.Database = inputsDB

	dir := t.TempDir()
	store, _ := ingest.NewStore(dir)
	if err := store.SaveInputs([]ingest.Input{
		{ID: "syslog-main", Type: ingest.InputSyslog, Port: 5514, Enabled: true, Index: "os"},
		{ID: "app-files", Type: ingest.InputFile, Path: "/var/log/app/*.log", Enabled: true, Index: "app"},
		{ID: "quiet", Type: ingest.InputTCP, Port: 5600, Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	st, _ := auth.Open(dir)
	if _, err := st.CreateUser("admin", "", auth.RoleAdmin, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.New(server.Config{Client: client, Database: inputsDB, Store: store, Auth: st, Audit: auth.NewAudit(dir), Logger: logx.Discard(), Root: t.TempDir()}))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	req, _ := http.NewRequest("POST", srv.URL+"/api/auth/login", strings.NewReader(`{"username":"admin","password":"a-long-enough-password"}`))
	req.Header.Set(server.ClientHeader, "test")
	if resp, err := c.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("login: %v", err)
	}
	resp, err := c.Get(srv.URL + "/api/inputs?state=1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	var body struct {
		Inputs []struct {
			ID        string     `json:"id"`
			Events1h  int64      `json:"events_1h"`
			Events24h int64      `json:"events_24h"`
			Hourly    []int64    `json:"hourly"`
			Newest    *time.Time `json:"newest"`
			Errors1h  int64      `json:"errors_1h"`
			LastError string     `json:"last_error"`
		} `json:"inputs"`
		StateError string `json:"state_error"`
	}
	if err := json.Unmarshal(b, &body); err != nil || body.StateError != "" {
		t.Fatalf("%v %s", err, b)
	}
	got := map[string]int64{}
	for _, in := range body.Inputs {
		got[in.ID] = in.Events1h
		switch in.ID {
		case "syslog-main":
			if in.Errors1h != 1 || in.LastError != "Mapping failed with event." || in.Newest == nil {
				t.Errorf("syslog-main: %+v", in)
			}
			// The day by the hour, oldest first: five in the last hour,
			// one three hours back.
			if in.Events24h != 6 || len(in.Hourly) != 24 || in.Hourly[23] != 5 || in.Hourly[20] != 1 {
				t.Errorf("syslog-main's day: %d %v", in.Events24h, in.Hourly)
			}
		case "quiet":
			if in.Newest == nil || in.Errors1h != 0 {
				t.Errorf("quiet: %+v", in)
			}
		}
	}
	if got["syslog-main"] != 5 || got["app-files"] != 3 || got["quiet"] != 1 {
		t.Errorf("events: %v", got)
	}
}
