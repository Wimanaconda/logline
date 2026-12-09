// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package install

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// The search account, with every grant it holds on a cluster node
// (REMOTE included), is refused every table function that reaches out
// of ClickHouse or onto its disk, remote() to any address, and the
// system tables that hold other accounts' searches and the accounts
// themselves. It runs against LOGLINE_CH_DSN as an account made for it
// with SearchGrants(true), since users.xml's own account cannot be made
// by SQL; the server must close the system tables to an account
// without a grant, as ClickHouse 26.8 does by default and the
// installer's config.xml says (D411-7).
func TestSearchAccountRefusals(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	user, pw := "logline_search_test_"+hex.EncodeToString(b), hex.EncodeToString(b)+"Pw1"
	if err := admin.Exec(ctx, "CREATE USER "+user+" IDENTIFIED WITH sha256_password BY '"+pw+"'"); err != nil {
		var ce *ch.Error
		if errors.As(err, &ce) && ce.Code == 497 {
			// A container started without CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1.
			t.Skipf("the DSN's account may not make accounts: %v", err)
		}
		t.Fatal(err)
	}
	defer func() {
		_ = admin.Exec(context.Background(), "DROP USER IF EXISTS "+user) // best effort: a leftover test account holds nothing but these grants
	}()
	for _, g := range SearchGrants(true) {
		if err := admin.Exec(ctx, g+" TO "+user); err != nil {
			t.Fatalf("%s: %v", g, err)
		}
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, pw)
	search, err := ch.Open(u.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	// What the account may do, so a refusal below is the query's.
	for _, q := range []string{"SELECT 1", "SELECT count() FROM numbers(3)", "SELECT count() FROM system.one"} {
		if _, err := search.Query(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	refused := []string{
		"SELECT * FROM url('http://127.0.0.1:8123/?query=SELECT+1', CSV, 'a String')",
		"SELECT * FROM file('x.csv', CSV, 'a String')",
		"SELECT * FROM s3('https://s3.amazonaws.com/some-bucket/key.csv', CSV, 'a String')",
		"SELECT * FROM executable('x.sh', CSV, 'a String')",
		"SELECT * FROM mysql('127.0.0.1:3306', 'd', 't', 'u', 'p')",
		"SELECT * FROM postgresql('127.0.0.1:5432', 'd', 't', 'u', 'p')",
		"SELECT * FROM jdbc('x', 'y', 'z')",
		"SELECT * FROM hdfs('hdfs://127.0.0.1:9000/x', CSV, 'a String')",
		"SELECT * FROM remote('127.0.0.1:9000', system.one)",
		"SELECT * FROM remote('192.0.2.1:9000', system.one)",
		"SELECT * FROM remoteSecure('192.0.2.1:9440', system.one)",
		"SELECT * FROM system.users",
		"SELECT * FROM system.query_log LIMIT 1",
		"SELECT * FROM system.processes",
		"SELECT * FROM information_schema.tables LIMIT 1",
		"CREATE TEMPORARY TABLE t (x UInt8)",
	}
	for _, q := range refused {
		_, err := search.Query(ctx, q)
		var ce *ch.Error
		if !errors.As(err, &ce) || (ce.Code != 497 && ce.Name != "ACCESS_DENIED") {
			t.Errorf("%s: %v, want ACCESS_DENIED", q, err)
		}
	}
	// input() is refused for a SELECT whatever the grants; the account
	// gets no answer from it either way.
	if _, err := search.Query(ctx, "SELECT * FROM input('a String')"); err == nil {
		t.Error("input(): no error")
	}
	// cluster() reaches only the clusters the server lists.
	if _, err := search.Query(ctx, "SELECT * FROM cluster('no_such_cluster_r17', system.one)"); err == nil || !strings.Contains(err.Error(), "no_such_cluster_r17") {
		t.Errorf("cluster() of an unknown cluster: %v", err)
	}
}
