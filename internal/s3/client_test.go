// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package s3_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/s3"
	"github.com/Wimanaconda/logline/internal/s3/s3test"
)

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// TestClient drives every call against the signature-checking fake.
func TestClient(t *testing.T) {
	store := s3test.New(t, "AKTEST", "secret-for-the-test", "eu-central-1", "logline-backups")
	c, err := s3.New(store.Config("hosts/one"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	put := func(name string, data []byte) {
		t.Helper()
		sum := sha256.Sum256(data)
		if _, err := c.Put(ctx, c.Config().Key(name), bytes.NewReader(data), int64(len(data)), hex.EncodeToString(sum[:])); err != nil {
			t.Fatal(err)
		}
	}
	put("logline-1.tar.gz", []byte("archive one"))
	put("logline-1/clickhouse/data/a b.bin", bytes.Repeat([]byte{7}, 3000))
	put("logline-2.tar.gz", []byte("archive two"))
	put("logline-2/clickhouse/.backup", []byte("<x/>"))
	put("other/thing", []byte("not ours"))
	// Head and Get say what was stored; a missing key is ErrNotFound.
	o, err := c.Head(ctx, "hosts/one/logline-1/clickhouse/data/a b.bin")
	if err != nil || o.Size != 3000 || o.LastModified.IsZero() {
		t.Errorf("head: %+v %v", o, err)
	}
	rc, n, err := c.Get(ctx, "hosts/one/logline-1.tar.gz")
	if err != nil || n != 11 {
		t.Fatalf("get: %d %v", n, err)
	}
	data, _ := io.ReadAll(rc)
	rc.Close()
	if string(data) != "archive one" {
		t.Errorf("got %q", data)
	}
	if _, err := c.Head(ctx, "hosts/one/nope"); !errors.Is(err, s3.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	// Listing pages through; keys come back sorted.
	list, err := c.List(ctx, "hosts/one/logline-")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range list {
		keys = append(keys, strings.TrimPrefix(o.Key, "hosts/one/"))
	}
	if strings.Join(keys, ",") != "logline-1.tar.gz,logline-1/clickhouse/data/a b.bin,logline-2.tar.gz,logline-2/clickhouse/.backup" {
		t.Errorf("list: %v", keys)
	}
	if list[1].Size != 3000 || list[0].LastModified.IsZero() {
		t.Errorf("list entries: %+v", list[:2])
	}
	// Delete, twice over: the second is not an error.
	if err := c.Delete(ctx, "hosts/one/logline-2.tar.gz"); err != nil {
		t.Error(err)
	}
	if err := c.Delete(ctx, "hosts/one/logline-2.tar.gz"); err != nil {
		t.Errorf("deleting again: %v", err)
	}
	if _, ok := store.Objects()["hosts/one/logline-2.tar.gz"]; ok {
		t.Error("still stored")
	}
	// A wrong payload hash is refused by the store, with its code.
	_, err = c.Put(ctx, "hosts/one/bad", strings.NewReader("abc"), 3, emptyHash)
	var se *s3.Error
	if !errors.As(err, &se) || se.Status != 400 || se.Code != "XAmzContentSHA256Mismatch" {
		t.Errorf("bad hash: %v", err)
	}
	// A wrong secret is refused.
	cfg := store.Config("")
	cfg.SecretKey = "other"
	bad, _ := s3.New(cfg)
	if _, err := bad.List(ctx, "hosts/one/"); !errors.As(err, &se) || se.Status != 403 || se.Code != "SignatureDoesNotMatch" {
		t.Errorf("wrong secret: %v", err)
	}
	// A store that refuses everything says why.
	store.Refuse = "AccessDenied"
	if _, err := c.List(ctx, "hosts/one/"); !errors.As(err, &se) || se.Code != "AccessDenied" {
		t.Errorf("refused: %v", err)
	}
	// A HEAD refusal has no body: the status alone says what happened.
	if _, err := c.Head(ctx, "hosts/one/logline-1.tar.gz"); !errors.As(err, &se) || se.Status != 403 {
		t.Errorf("refused head: %v", err)
	}
}

// TestPutChecksETag: a store that answers with another ETag than the
// upload's MD5 is reported.
func TestPutChecksETag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("ETag", `"00000000000000000000000000000000"`)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, _ := s3.New(s3.Config{Endpoint: srv.URL, Bucket: "bucket", AccessKey: "a", SecretKey: "s"})
	sum := sha256.Sum256([]byte("abc"))
	if _, err := c.Put(context.Background(), "k", strings.NewReader("abc"), 3, hex.EncodeToString(sum[:])); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("etag mismatch: %v", err)
	}
}
