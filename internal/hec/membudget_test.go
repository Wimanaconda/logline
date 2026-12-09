// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
)

func TestMemBudgetFor(t *testing.T) {
	for _, c := range []struct{ mem, want int64 }{
		{0, maxMemBudget},
		{512 << 20, minMemBudget},
		{1 << 30, minMemBudget},
		{1536 << 20, 192 << 20},
		{64 << 30, maxMemBudget},
	} {
		if got := memBudgetFor(c.mem); got != c.want {
			t.Errorf("memBudgetFor(%d) = %d, want %d", c.mem, got, c.want)
		}
	}
}

// heldVector answers each request only once it is let go, so the front
// holds the bodies meanwhile.
type heldVector struct {
	fakeVector
	arrived chan struct{}
	release chan struct{}
}

func (v *heldVector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.arrived <- struct{}{}
	<-v.release
	v.fakeVector.ServeHTTP(w, r)
}

// TestMemBudget: requests past the front's budget of held bytes get 503
// with Retry-After, which senders retry, and go through once the room is
// back; a request bigger than the whole budget gets 413.
func TestMemBudget(t *testing.T) {
	v := &heldVector{arrived: make(chan struct{}, 16), release: make(chan struct{})}
	up := httptest.NewServer(v)
	defer up.Close()
	upstream := strings.TrimPrefix(up.URL, "http://")
	f := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: func(*ingest.Input) string { return upstream }, MemBudget: 5 << 20})
	in := &ingest.Input{ID: "hec", Type: ingest.InputHEC, Enabled: true, Port: 8088, Tokens: testTokens}
	srv := httptest.NewServer(f.Handler(in, upstream))
	defer srv.Close()

	// An event body of 1.5 MiB takes two steps of the budget: two are
	// held at Vector, the third finds no room.
	big := `{"event":"` + strings.Repeat("x", 3<<19) + `"}`
	hdr := map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "11111111-2222-3333-4444-555555555555"}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _ := post(t, srv.URL+"/services/collector/event", big, hdr)
			codes <- resp.StatusCode
		}()
	}
	for range 2 {
		select {
		case <-v.arrived:
		case <-time.After(10 * time.Second):
			t.Fatal("the first two requests did not reach Vector")
		}
	}
	if used := f.mem.inUse(); used != 4<<20 {
		t.Errorf("held %d bytes, want 4 MiB", used)
	}
	resp, body := post(t, srv.URL+"/services/collector/event", big, hdr)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || !strings.Contains(body, `"code":9`) {
		t.Errorf("past the budget: %d %q Retry-After %q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}
	// The same through /raw, packed: its unpacked bytes count.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(strings.Repeat("a line of text\n", 1<<17))) // best effort: a bytes.Buffer takes everything
	zw.Close()                                                  // best effort: likewise
	resp, body = post(t, srv.URL+"/services/collector/raw", gz.String(), map[string]string{"Authorization": auth, "Content-Encoding": "gzip"})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("raw past the budget: %d %q", resp.StatusCode, body)
	}
	close(v.release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Errorf("a held request answered %d", c)
		}
	}
	if used := f.mem.inUse(); used != 0 {
		t.Errorf("%d bytes still held after every answer", used)
	}
	// With the room back, the retry goes through.
	go func() {
		for range v.arrived {
		}
	}()
	if resp, body := post(t, srv.URL+"/services/collector/event", big, hdr); resp.StatusCode != http.StatusOK {
		t.Errorf("the retry: %d %q", resp.StatusCode, body)
	}
	// Bigger than the whole budget: 413, retrying would never help.
	huge := `{"event":"` + strings.Repeat("y", 6<<20) + `"}`
	if resp, body := post(t, srv.URL+"/services/collector/event", huge, hdr); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("bigger than the budget: %d %q", resp.StatusCode, body)
	}
	close(v.arrived)
}
