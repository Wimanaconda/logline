// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/retention"
)

func TestDoctorRetention(t *testing.T) {
	ttl := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := string(body)
		switch {
		case strings.Contains(q, "engine_full"):
			full := "MergeTree ORDER BY tuple()"
			if ttl != "" {
				full += " TTL " + ttl
			}
			io.WriteString(w, "[\"engine_full\"]\n[\"String\"]\n[\""+full+"\"]\n")
		case strings.Contains(q, "system.mutations"):
			io.WriteString(w, "[\"count()\"]\n[\"UInt64\"]\n[\"1\"]\n")
		case strings.HasPrefix(q, "ALTER TABLE"):
			_, after, _ := strings.Cut(q, "MODIFY TTL ")
			ttl = strings.ReplaceAll(strings.ReplaceAll(after, " DELETE", ""), "`", "")
		}
	}))
	defer srv.Close()
	client, _ := ch.Open(srv.URL, "logline")
	dir := t.TempDir()
	check := func() health.Check {
		c := &checker{p: Paths{Root: t.TempDir()}, client: client, db: "logline"}
		c.retention(context.Background(), dir, time.Now())
		return c.r[0]
	}
	// Nothing applied yet: the engine has not run.
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "does not carry the policy (default forever) yet") {
		t.Errorf("before any apply: %+v", got)
	}
	store, err := retention.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := retention.New(store, client, "logline", logx.Discard())
	if _, err := rec.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := check(); got.Status != health.OK || !strings.Contains(got.Message, "default forever; _metrics 30 days; applied") || !strings.Contains(got.Message, "1 TTL mutation still removing") {
		t.Errorf("applied: %+v", got)
	}
	// The policy changed and the engine has not caught up.
	if _, err := store.Set("web", 7); err != nil {
		t.Fatal(err)
	}
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "web 7 days) yet") || !strings.Contains(got.Fix, "logline retention apply") {
		t.Errorf("changed: %+v", got)
	}
	// Someone changed the table by hand.
	if _, err := rec.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	ttl = "toDateTime(_time) + toIntervalDay(1)"
	if got := check(); got.Status != health.Warn {
		t.Errorf("hand-changed table: %+v", got)
	}
	// No ClickHouse: the policy is reported, the table is not judged.
	c := &checker{p: Paths{Root: t.TempDir()}}
	c.retention(context.Background(), dir, time.Now())
	if got := c.r[0]; got.Status != health.Skip || !strings.Contains(got.Message, "web 7 days") {
		t.Errorf("without ClickHouse: %+v", got)
	}
}
