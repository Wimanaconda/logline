// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package s3test is an in-memory S3 for tests: it checks every request's
// Signature Version 4 against the credentials it was given, keeps the
// objects of one bucket, and lists them two at a time so continuation
// tokens are exercised.
package s3test

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/s3"
)

// Server is the fake store.
type Server struct {
	URL       string
	AccessKey string
	SecretKey string
	Region    string
	Bucket    string
	// Refuse, when set, is the code every request fails with (403).
	Refuse string

	t     testing.TB
	mu    sync.Mutex
	objs  map[string][]byte
	calls []string
}

// New starts a store for one bucket; it stops with the test.
func New(t testing.TB, accessKey, secretKey, region, bucket string) *Server {
	s := &Server{AccessKey: accessKey, SecretKey: secretKey, Region: region, Bucket: bucket, t: t, objs: map[string][]byte{}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Config is a client configuration for the store with a prefix.
func (s *Server) Config(prefix string) s3.Config {
	return s3.Config{Endpoint: s.URL, Region: s.Region, Bucket: s.Bucket, Prefix: prefix, AccessKey: s.AccessKey, SecretKey: s.SecretKey}
}

// Objects is a copy of what the store holds.
func (s *Server) Objects() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	for k, v := range s.objs {
		out[k] = v
	}
	return out
}

// Put stores an object directly, as a test's tampering.
func (s *Server) Put(key string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objs[key] = data
}

// Keys lists the stored keys, sorted.
func (s *Server) Keys() []string {
	var keys []string
	for k := range s.Objects() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Calls lists the requests seen so far, method and URI.
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, msg)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, r.Method+" "+r.URL.RequestURI())
	body, _ := io.ReadAll(r.Body) // best effort: a body that cannot be read hashes as what was read, and the payload check refuses it
	if s.Refuse != "" {
		fail(w, 403, s.Refuse, "refused by the test")
		return
	}
	sum := sha256.Sum256(body)
	if r.Header.Get("x-amz-content-sha256") != hex.EncodeToString(sum[:]) {
		fail(w, 400, "XAmzContentSHA256Mismatch", "the payload hash does not match")
		return
	}
	if !s.verify(r) {
		fail(w, 403, "SignatureDoesNotMatch", "the signature does not match")
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	if parts[0] != s.Bucket {
		fail(w, 404, "NoSuchBucket", "no such bucket")
		return
	}
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	etag := func(b []byte) string { m := md5.Sum(b); return `"` + hex.EncodeToString(m[:]) + `"` }
	switch {
	case r.Method == "PUT":
		s.objs[key] = body
		w.Header().Set("ETag", etag(body))
		w.WriteHeader(200)
	case r.Method == "HEAD" || r.Method == "GET" && key != "":
		b, ok := s.objs[key]
		if !ok {
			fail(w, 404, "NoSuchKey", "no such key")
			return
		}
		w.Header().Set("ETag", etag(b))
		w.Header().Set("Last-Modified", time.Date(2026, 11, 8, 2, 30, 0, 0, time.UTC).Format(http.TimeFormat))
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		w.WriteHeader(200)
		if r.Method == "GET" {
			w.Write(b)
		}
	case r.Method == "DELETE":
		if _, ok := s.objs[key]; !ok {
			fail(w, 404, "NoSuchKey", "no such key")
			return
		}
		delete(s.objs, key)
		w.WriteHeader(204)
	case r.Method == "GET" && r.URL.Query().Get("list-type") == "2":
		prefix, token := r.URL.Query().Get("prefix"), r.URL.Query().Get("continuation-token")
		var keys []string
		for k := range s.objs {
			if strings.HasPrefix(k, prefix) && k > token {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		type obj struct {
			Key          string `xml:"Key"`
			Size         int64  `xml:"Size"`
			ETag         string `xml:"ETag"`
			LastModified string `xml:"LastModified"`
		}
		out := struct {
			XMLName               xml.Name `xml:"ListBucketResult"`
			IsTruncated           bool     `xml:"IsTruncated"`
			NextContinuationToken string   `xml:"NextContinuationToken,omitempty"`
			Contents              []obj    `xml:"Contents"`
		}{}
		if len(keys) > 2 {
			out.IsTruncated, out.NextContinuationToken, keys = true, keys[1], keys[:2]
		}
		for _, k := range keys {
			out.Contents = append(out.Contents, obj{Key: k, Size: int64(len(s.objs[k])), ETag: etag(s.objs[k]), LastModified: "2026-11-08T02:30:00.000Z"})
		}
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(out)
	default:
		fail(w, 400, "InvalidRequest", "unexpected request")
	}
}

// verify signs a copy of the request with the store's credentials and
// compares the Authorization headers.
func (s *Server) verify(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	date, err := time.Parse("20060102T150405Z", r.Header.Get("x-amz-date"))
	if err != nil {
		return false
	}
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	clone.Header.Del("Authorization")
	s3.Sign(clone, s.AccessKey, s.SecretKey, s.Region, r.Header.Get("x-amz-content-sha256"), date)
	return clone.Header.Get("Authorization") == auth
}
