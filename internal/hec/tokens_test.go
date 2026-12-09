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
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// A request without one of the input's live tokens is answered by the
// front before its body is read, and never reaches Vector.
func TestTokenCheckedFirst(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	upstream := strings.TrimPrefix(up.URL, "http://")
	f := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: func(*ingest.Input) string { return upstream }})
	past := time.Now().Add(-time.Hour)
	in := &ingest.Input{ID: "hec", Type: ingest.InputHEC, Enabled: true, Port: 8088, Tokens: []ingest.HECToken{
		{Name: "live", Enabled: true, Secret: "live-secret"},
		{Name: "off", Enabled: false, Secret: "off-secret"},
		{Name: "old", Enabled: true, Secret: "old-secret", Expires: &past},
	}}
	srv := httptest.NewServer(f.Handler(in, upstream))
	defer srv.Close()

	for _, path := range []string{"/services/collector/raw", "/services/collector/event", "/services/collector"} {
		cases := []struct {
			header string
			status int
			text   string
		}{
			{"", 401, "Token is required"},
			{"Splunk nope", 403, "Invalid token"},
			{"Splunk off-secret", 403, "Invalid token"},
			{"Splunk old-secret", 403, "Invalid token"},
			{"Splunk live-secretX", 403, "Invalid token"},
		}
		for _, c := range cases {
			hdr := map[string]string{"X-Splunk-Request-Channel": "c"}
			if c.header != "" {
				hdr["Authorization"] = c.header
			}
			resp, body := post(t, srv.URL+path, `{"event":"x"}`, hdr)
			if resp.StatusCode != c.status || !strings.Contains(body, c.text) {
				t.Errorf("%s with %q: %d %s", path, c.header, resp.StatusCode, body)
			}
		}
		if len(v.requests) != 0 {
			t.Fatalf("%s: %d refused requests reached Vector", path, len(v.requests))
		}
		// The live token, under the usual scheme or another, goes on.
		for _, h := range []string{"Splunk live-secret", "Bearer live-secret"} {
			if resp, body := post(t, srv.URL+path, `{"event":"x"}`, map[string]string{"Authorization": h, "X-Splunk-Request-Channel": "c"}); resp.StatusCode != 200 {
				t.Errorf("%s with %q: %d %s", path, h, resp.StatusCode, body)
			}
		}
		v.requests, v.bodies = nil, nil
	}

	// A token added later is taken at the next reconcile, without a
	// restart of the listener; one removed is refused from then on.
	in.Tokens = []ingest.HECToken{{Name: "new", Enabled: true, Secret: "new-secret"}}
	f.Reconcile([]ingest.Input{*in})
	defer f.Close()
	if resp, body := post(t, srv.URL+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": "Splunk new-secret", "X-Splunk-Request-Channel": "c"}); resp.StatusCode != 200 {
		t.Errorf("new token: %d %s", resp.StatusCode, body)
	}
	if resp, _ := post(t, srv.URL+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": "Splunk live-secret"}); resp.StatusCode != 403 {
		t.Errorf("removed token: %d", resp.StatusCode)
	}
	// An input that is gone accepts nothing.
	f.Reconcile(nil)
	if resp, _ := post(t, srv.URL+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": "Splunk new-secret"}); resp.StatusCode != 403 {
		t.Errorf("removed input: %d", resp.StatusCode)
	}
}

// bomb is a gzip body of n zero bytes: about a thousandth of n.
func bomb(t *testing.T, n int) []byte {
	t.Helper()
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for written := 0; written < n; written += len(chunk) {
		zw.Write(chunk) // cannot fail: a bytes.Buffer
	}
	zw.Close() // cannot fail: likewise
	return b.Bytes()
}

// allocated returns the bytes the process allocated while f ran.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A small gzip body that unpacks past the cap is refused with 413 once
// the cap is read, not unpacked whole; without a token it is not
// unpacked at all.
func TestRawGzipBomb(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	_, srv := newFront(t, strings.TrimPrefix(up.URL, "http://"))

	const expanded = 512 << 20
	body := bomb(t, expanded)
	send := func(hdr map[string]string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/services/collector/raw", bytes.NewReader(body))
		req.Header.Set("Content-Encoding", "gzip")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body) // best effort: the status is what counts
		resp.Body.Close()
		return resp
	}

	var resp *http.Response
	n := allocated(func() { resp = send(map[string]string{"Authorization": auth}) })
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("bomb with a token: %d, want 413", resp.StatusCode)
	}
	// The cap is 32 MiB; reading up to it allocates a few times that at
	// most, far below the 512 MiB the body unpacks to.
	t.Logf("the bomb with a token allocated %d MiB", n>>20)
	if n > 160<<20 {
		t.Errorf("the bomb allocated %d MiB", n>>20)
	}
	n = allocated(func() { resp = send(nil) })
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bomb without a token: %d, want 401", resp.StatusCode)
	}
	if n > 16<<20 {
		t.Errorf("the bomb without a token allocated %d MiB", n>>20)
	}
	if len(v.requests) != 0 {
		t.Errorf("%d bomb requests reached Vector", len(v.requests))
	}

	// A body that unpacks to just the cap still goes through.
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write(bytes.Repeat([]byte("a line of text\n"), (maxRawBody-1)/15)) // cannot fail: a bytes.Buffer
	zw.Close()                                                            // cannot fail: likewise
	body = zb.Bytes()
	if resp := send(map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "c"}); resp.StatusCode != 200 {
		t.Errorf("a body under the cap: %d", resp.StatusCode)
	}
}
