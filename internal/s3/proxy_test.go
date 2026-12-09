// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package s3_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/s3"
)

// TestBackupThroughProxy: the backup's bucket client follows the
// environment's proxy as the backup process sees it (engine.env's
// variables, which every logline command loads), D404-1.
func TestBackupThroughProxy(t *testing.T) {
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "3")
		w.Header().Set("ETag", `"x"`)
		w.WriteHeader(200)
	}))
	defer store.Close()
	var seen atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		su, _ := url.Parse(store.URL) // cannot fail: httptest's URL
		out, err := http.NewRequest(r.Method, su.Scheme+"://"+su.Host+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		resp, err := egress.Direct().RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body) // best effort: a test relay
	}))
	defer proxy.Close()
	saved := egress.Default.Getenv
	defer func() { egress.Default.Getenv = saved }()
	egress.Default.Getenv = func(k string) string {
		if k == "HTTP_PROXY" {
			return proxy.URL
		}
		return ""
	}
	c, err := s3.New(s3.Config{Endpoint: "http://backups.example.test:9000", Bucket: "logline-backups", AccessKey: "a", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Head(context.Background(), "hosts/one/x.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if seen.Load() != 1 {
		t.Fatalf("the proxy saw %d requests", seen.Load())
	}
}
