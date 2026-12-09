// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRealStore runs the client against a real S3-compatible store that
// checks signatures (MinIO, versitygw, AWS), named by
// LOGLINE_S3_TEST_ENDPOINT with LOGLINE_S3_TEST_ACCESS_KEY and
// LOGLINE_S3_TEST_SECRET_KEY; the bucket logline-test is created when the
// store allows it.
func TestRealStore(t *testing.T) {
	endpoint := os.Getenv("LOGLINE_S3_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("LOGLINE_S3_TEST_ENDPOINT not set")
	}
	c, err := New(Config{Endpoint: endpoint, Bucket: "logline-test", Prefix: "it/" + time.Now().UTC().Format("20060102T150405Z"), AccessKey: os.Getenv("LOGLINE_S3_TEST_ACCESS_KEY"), SecretKey: os.Getenv("LOGLINE_S3_TEST_SECRET_KEY")})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if resp, err := c.do(ctx, "PUT", "", nil, nil, 0, emptyHash, nil); err == nil {
		resp.Body.Close()
	} else if !strings.Contains(err.Error(), "BucketAlreadyOwnedByYou") && !strings.Contains(err.Error(), "BucketAlreadyExists") {
		t.Fatalf("creating the bucket: %v", err)
	}
	data := bytes.Repeat([]byte("logline "), 100000)
	sum := sha256.Sum256(data)
	key := c.Config().Key("one/two three.bin")
	if _, err := c.Put(ctx, key, bytes.NewReader(data), int64(len(data)), hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	o, err := c.Head(ctx, key)
	if err != nil || o.Size != int64(len(data)) {
		t.Fatalf("head: %+v %v", o, err)
	}
	rc, _, err := c.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	back, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(back, data) {
		t.Error("the object read back differs")
	}
	list, err := c.List(ctx, c.Config().Key(""))
	if err != nil || len(list) != 1 || list[0].Key != key {
		t.Errorf("list: %+v %v", list, err)
	}
	if _, err := c.Put(ctx, key+"-bad", bytes.NewReader(data), int64(len(data)), emptyHash); err == nil {
		t.Error("a wrong payload hash was accepted")
	}
	if err := c.Delete(ctx, key); err != nil {
		t.Error(err)
	}
	if _, err := c.Head(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	bad, _ := New(Config{Endpoint: endpoint, Bucket: "logline-test", AccessKey: os.Getenv("LOGLINE_S3_TEST_ACCESS_KEY"), SecretKey: "wrong"})
	if _, err := bad.Head(ctx, key); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("wrong secret: %v", err)
	}
}
