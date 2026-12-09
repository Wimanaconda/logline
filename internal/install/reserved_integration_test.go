// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package install

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/schema"
)

// TestReservedRefusals counts the events that named a platform index
// and landed elsewhere, per sender, on a real ClickHouse
// (LOGLINE_CH_DSN), and the doctor's line warns about them.
func TestReservedRefusals(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	const db = "logline_reserved_test"
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+db+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+db+"` SYNC") // best effort: the test's own scratch database
	})
	for _, stmt := range schema.Statements(db) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	ins := "INSERT INTO `" + db + "`.`events` (`_time`, `_indextime`, `index`, `host`, `source`, `sourcetype`, `_raw`, `fields`) VALUES " +
		`(now64(3), now64(3), 'main', 'h', 's', 'st', 'a', '{"input_id":"hec","hec_token":"open","index_denied":"_audit"}'),` +
		`(now64(3), now64(3), 'main', 'h', 's', 'st', 'b', '{"input_id":"hec","hec_token":"open","index_denied":"_audit"}'),` +
		`(now64(3), now64(3), 'os', 'h', 's', 'st', 'c', '{"input_id":"logline-agents","agent_id":"ag1","index_denied":"_internal"}'),` +
		`(now64(3), now64(3), 'main', 'h', 's', 'st', 'd', '{"input_id":"hec","hec_token":"team","index_denied":"secrets"}'),` +
		// A list's refusal of an operator's own "_" index is not the platform's (D416-18).
		`(now64(3), now64(3), 'main', 'h', 's', 'st', 'g', '{"input_id":"hec","hec_token":"team","index_denied":"_staging"}'),` +
		`(now64(3), now64(3) - INTERVAL 3 DAY, 'main', 'h', 's', 'st', 'e', '{"input_id":"hec","hec_token":"old","index_denied":"_audit"}'),` +
		`(now64(3), now64(3), 'main', 'h', 's', 'st', 'f', '{"input_id":"hec"}')`
	if err := client.Exec(ctx, ins); err != nil {
		t.Fatal(err)
	}
	rows, err := ReservedRefusals(ctx, client, db, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	if r := rows[0]; r.Input != "hec" || r.Token != "open" || r.Agent != "" || r.Asked != "_audit" || r.Index != "main" || r.Count != 2 || r.Last.IsZero() {
		t.Fatalf("first: %+v", r)
	}
	if r := rows[1]; r.Agent != "ag1" || r.Asked != "_internal" || r.Index != "os" || r.Count != 1 || r.Sender() != "agent ag1" {
		t.Fatalf("second: %+v", r)
	}
	c := &checker{client: client, db: db}
	c.reservedIndexes(ctx)
	if len(c.r) != 1 || c.r[0].Status != health.Warn || !strings.Contains(c.r[0].Message, "input hec, token open asked for _audit, 2 events went to main") {
		t.Fatalf("check: %+v", c.r)
	}
}
