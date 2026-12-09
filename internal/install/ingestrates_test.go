// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// The samples of the last 24 hours turn into one row per enabled
// input: its rate now, the estimates for the hour and the day, when it
// last received anything, and whether it is receiving, silent (it did
// today, not in the last 15 minutes), quiet (nothing today) or unknown
// (no samples). The check warns on the silent ones only.
func TestInputRatesAndCheck(t *testing.T) {
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-10 * time.Second)
	samples := map[string]componentSample{
		"in_hec":    {nowPS: 12.5, nowBPS: 2048, max15m: 20, max24h: 40, avg1h: 10, avg24h: 8, lastActive: recent, lastSample: recent},
		"in_syslog": {nowPS: 0, max15m: 0, max24h: 30, avg1h: 0, avg24h: 5, lastActive: now.Add(-2 * time.Hour), lastSample: recent, firstSample: now.Add(-24 * time.Hour), activeHours: 22, sampledHours: 24},
		"in_udp":    {nowPS: 0, max15m: 0, max24h: 0, lastSample: recent},
		"in_rare":   {nowPS: 0, max15m: 0, max24h: 1, avg24h: 0.0001, lastActive: now.Add(-3 * time.Hour), lastSample: recent},
	}
	inputs := []ingest.Input{
		{ID: "hec", Type: ingest.InputHEC, Enabled: true},
		{ID: "syslog", Type: ingest.InputSyslog, Enabled: true},
		{ID: "udp", Type: ingest.InputUDP, Enabled: true},
		{ID: "rare", Type: ingest.InputTCP, Enabled: true},
		{ID: "new-one", Type: ingest.InputTCP, Enabled: true},
		{ID: "off", Type: ingest.InputTCP, Enabled: false},
	}
	rates := inputRates(inputs, samples, now)
	if len(rates) != 5 {
		t.Fatalf("rates = %+v", rates)
	}
	got := map[string]InputRate{}
	for _, r := range rates {
		got[r.Input] = r
	}
	if r := got["hec"]; r.Status != InputReceiving || r.EventsPS != 12.5 || r.BytesBPS != 2048 || r.Events1h != 36000 || r.Events24h != 691200 || !r.LastActive.Equal(recent) || r.Component != "in_hec" {
		t.Errorf("hec = %+v", r)
	}
	if r := got["syslog"]; r.Status != InputSilent || r.Events24h != 432000 || r.LastActive.IsZero() {
		t.Errorf("syslog = %+v", r)
	}
	if r := got["udp"]; r.Status != InputQuiet || !r.LastActive.IsZero() {
		t.Errorf("udp = %+v", r)
	}
	// A few events a day is not an input that normally receives data:
	// idle, not silent, and no warning.
	if r := got["rare"]; r.Status != InputIdle {
		t.Errorf("rare = %+v", r)
	}
	if r := got["new-one"]; r.Status != InputUnknown {
		t.Errorf("new-one = %+v", r)
	}
	if rates[0].Input != "hec" {
		t.Errorf("the busiest input comes first: %v", rates[0])
	}
	// A new engine's first half hour is not a habit: its own logs came in
	// a burst at start and then paused. And a source that talks in bursts
	// over the day, a few hours in 24, is idle when it pauses (#456).
	fresh := map[string]componentSample{"in_hec": {max15m: 0, max24h: 30, avg24h: 2, lastActive: now.Add(-20 * time.Minute), lastSample: recent, firstSample: now.Add(-35 * time.Minute), activeHours: 1, sampledHours: 1}}
	if r := inputRates(inputs[:1], fresh, now)[0]; r.Status != InputIdle {
		t.Errorf("fresh engine's burst = %+v, want idle", r)
	}
	bursty := map[string]componentSample{"in_hec": {max15m: 0, max24h: 30, avg24h: 2, lastActive: now.Add(-time.Hour), lastSample: recent, firstSample: now.Add(-24 * time.Hour), activeHours: 5, sampledHours: 24}}
	if r := inputRates(inputs[:1], bursty, now)[0]; r.Status != InputIdle {
		t.Errorf("bursty source = %+v, want idle", r)
	}
	// A sample that stopped 20 minutes ago says nothing about the input:
	// the collector is down, not the sender.
	stale := map[string]componentSample{"in_hec": {max24h: 40, lastSample: now.Add(-20 * time.Minute)}}
	if r := inputRates(inputs[:1], stale, now)[0]; r.Status != InputUnknown {
		t.Errorf("stale samples = %+v", r)
	}
}

// The check runs the one query and reads the rows ClickHouse answers
// with: receiving inputs make an ok line with the total rate, a silent
// one a warning naming it, no samples a warning about the collector.
func TestDoctorInputs(t *testing.T) {
	var mu sync.Mutex
	rows, query := "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body) // cannot fail: an in-memory test request
		query = string(b)
		io.WriteString(w, "[\"component\",\"now\",\"bps\",\"max15\",\"max24\",\"avg1h\",\"avg24h\",\"last_active\",\"last_sample\",\"first_sample\",\"active_hours\",\"sampled_hours\"]\n"+
			"[\"String\",\"Float64\",\"Float64\",\"Float64\",\"Float64\",\"Float64\",\"Float64\",\"DateTime64(3)\",\"DateTime64(3)\",\"DateTime64(3)\",\"UInt64\",\"UInt64\"]\n"+rows)
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := ingest.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []ingest.Input{{ID: "hec", Type: ingest.InputTCP, Enabled: true, Port: 5514}, {ID: "syslog", Type: ingest.InputSyslog, Enabled: true, Port: 514, Protocol: "udp"}} {
		if err := store.AddInput(in); err != nil {
			t.Fatal(err)
		}
	}
	check := func() health.Check {
		c := &checker{p: Paths{Root: t.TempDir()}, sys: &Sys{Log: &Log{Out: io.Discard}}, client: client, db: "logline"}
		inputs, err := store.Inputs()
		if err != nil {
			t.Fatal(err)
		}
		c.inputs(context.Background(), inputs)
		if len(c.r) != 1 {
			t.Fatalf("checks = %+v", c.r)
		}
		return c.r[0]
	}
	// No samples at all: the collector is not reading Vector.
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "no Vector component samples") || !strings.Contains(got.Fix, "LOGLINE_VECTOR_METRICS") {
		t.Errorf("no samples: %+v", got)
	}
	for _, want := range []string{"`index` = '_metrics'", "`source` = 'vector_component'", "toString(`fields`.`kind`) = 'source'", "INTERVAL 24 HOUR", "INTERVAL 15 MINUTE", "GROUP BY component"} {
		if !strings.Contains(query, want) {
			t.Errorf("the query lacks %s:\n%s", want, query)
		}
	}
	nowS := time.Now().UTC().Format("2006-01-02 15:04:05.000")
	day := ",\"" + time.Now().UTC().Add(-24*time.Hour).Format("2006-01-02 15:04:05.000") + "\",24,24"
	mu.Lock()
	rows = "[\"in_hec\",12.5,2048,20,40,10,8,\"" + nowS + "\",\"" + nowS + "\"" + day + "]\n" +
		"[\"in_syslog\",3,0,3,30,2,5,\"" + nowS + "\",\"" + nowS + "\"" + day + "]\n"
	mu.Unlock()
	if got := check(); got.Status != health.OK || got.Message != "2 receiving, 15.5 events/s in all" {
		t.Errorf("receiving: %+v", got)
	}
	mu.Lock()
	rows = "[\"in_hec\",12.5,2048,20,40,10,8,\"" + nowS + "\",\"" + nowS + "\"" + day + "]\n" +
		"[\"in_syslog\",0,0,0,30,0,5,\"" + time.Now().UTC().Add(-2*time.Hour).Format("2006-01-02 15:04:05.000") + "\",\"" + nowS + "\"" + day + "]\n"
	mu.Unlock()
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "silent: syslog (normally receiving") || !strings.Contains(got.Fix, "source=vector_component") {
		t.Errorf("silent: %+v", got)
	}
	// Three events a day that stopped: idle, said on the ok line.
	mu.Lock()
	rows = "[\"in_hec\",12.5,2048,20,40,10,8,\"" + nowS + "\",\"" + nowS + "\"" + day + "]\n" +
		"[\"in_syslog\",0,0,0,1,0,0.00003,\"" + time.Now().UTC().Add(-2*time.Hour).Format("2006-01-02 15:04:05.000") + "\",\"" + nowS + "\"" + day + "]\n"
	mu.Unlock()
	if got := check(); got.Status != health.OK || got.Message != "1 receiving, 12.5 events/s in all; idle (a few events today, none lately): syslog" {
		t.Errorf("idle: %+v", got)
	}
}
