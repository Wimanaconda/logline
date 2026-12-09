// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQueryMaxBytes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"x\"]\n[\"String\"]\n")
		for i := 0; i < 100; i++ {
			io.WriteString(w, "[\"0123456789\"]\n") // 15 bytes a row
		}
	}))
	defer srv.Close()
	c, _ := Open(srv.URL, "")
	res, err := c.QueryWith(context.Background(), "SELECT x", QueryOptions{MaxBytes: 200})
	if err != nil {
		t.Fatal(err)
	}
	// The header is 20 bytes; rows end at 35, 50, ... so 12 rows fit.
	if !res.Truncated || len(res.Rows) != 12 {
		t.Errorf("truncated %v with %d rows", res.Truncated, len(res.Rows))
	}
	res, _ = c.QueryWith(context.Background(), "SELECT x", QueryOptions{})
	if res.Truncated || len(res.Rows) != 100 {
		t.Errorf("no cap: truncated %v with %d rows", res.Truncated, len(res.Rows))
	}
}

func TestQueryIDAndErrors(t *testing.T) {
	var gotID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = r.URL.Query().Get("query_id")
		http.Error(w, "Code: 241. DB::Exception: Query memory limit exceeded. (MEMORY_LIMIT_EXCEEDED) (version 26.8.34.13 (official build))", 500)
	}))
	defer srv.Close()
	c, _ := Open(srv.URL, "")
	_, err := c.QueryWith(context.Background(), "SELECT 1", QueryOptions{QueryID: "abc-123_x"})
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != 241 || ce.Name != "MEMORY_LIMIT_EXCEEDED" || ce.Status != 500 || gotID != "abc-123_x" {
		t.Errorf("err %v (%+v), query id %q", err, ce, gotID)
	}
	if !strings.HasPrefix(err.Error(), "ClickHouse returned HTTP 500: Code: 241.") {
		t.Errorf("message changed: %v", err)
	}
	// Ids that could not be quoted into KILL QUERY are refused.
	for _, bad := range []string{"a'b", "a b", "", strings.Repeat("x", 200)} {
		if _, err := c.KillQuery(context.Background(), bad); err == nil {
			t.Errorf("KillQuery(%q) accepted", bad)
		}
	}
	if _, err := c.QueryWith(context.Background(), "SELECT 1", QueryOptions{QueryID: "x'); DROP"}); err == nil {
		t.Error("a bad query id was sent")
	}
}
