// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// TestHalted is the front while resource protection holds new events
// back: an event or raw request with a good token is answered 503
// "Server is busy" (code 9) with Retry-After and the reason, before its
// body reaches Vector; health says busy too; a bad token is still
// refused as before; and once the halt lifts the requests go through.
func TestHalted(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	var halted atomic.Bool
	halted.Store(true)
	upstream := strings.TrimPrefix(up.URL, "http://")
	f := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: func(*ingest.Input) string { return upstream },
		Halt: func() (bool, string) { return halted.Load(), "the filesystem at /var/lib/logline is 91.0% full" }, HaltRetry: 30})
	in := &ingest.Input{ID: "hec", Type: ingest.InputHEC, Enabled: true, Port: 8088, Tokens: testTokens}
	srv := httptest.NewServer(f.Handler(in, upstream))
	defer srv.Close()

	for _, path := range []string{"/services/collector/event", "/services/collector/raw", "/services/collector"} {
		resp, body := post(t, srv.URL+path, `{"event":"held"}`, map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "c1"})
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "30" || !strings.Contains(body, `"code":9`) || !strings.Contains(body, "91.0% full") {
			t.Errorf("%s halted: %d %q %s", path, resp.StatusCode, resp.Header.Get("Retry-After"), body)
		}
	}
	v.mu.Lock()
	reached := len(v.requests)
	v.mu.Unlock()
	if reached != 0 {
		t.Errorf("%d halted requests reached Vector", reached)
	}
	resp, err := http.Get(srv.URL + "/services/collector/health")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("health while halted: %v %v", err, resp)
	}
	// Health asks for no token: it says busy, not which disk is how full.
	hb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(hb), "ingestion is halted") || strings.Contains(string(hb), "/var/lib/logline") {
		t.Errorf("health's answer while halted: %s", hb)
	}
	// The token is checked first: a sender Vector would refuse is told so.
	resp2, _ := post(t, srv.URL+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": "Splunk wrong"})
	if resp2.StatusCode != http.StatusForbidden {
		t.Errorf("a bad token while halted: %d", resp2.StatusCode)
	}
	halted.Store(false)
	resp3, body := post(t, srv.URL+"/services/collector/event", `{"event":"again"}`, map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "c1"})
	if resp3.StatusCode != http.StatusOK || !strings.Contains(body, "Success") {
		t.Errorf("after the halt: %d %s", resp3.StatusCode, body)
	}
}
