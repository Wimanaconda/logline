// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/schema"
)

const dashDB = "logline_dash_test"

// Every panel of every built-in dashboard runs on a real ClickHouse over
// the platform's own logs, shaped as the engine writes them (audit lines
// from auth.AuditEvent, request and error lines as the engine's log, and
// a ClickHouse and a Vector error), and over rows shaped as the library's
// Web, Authentication and Network Traffic entries write them, and returns
// rows.
func TestBuiltinDashboards(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP TABLE IF EXISTS `"+dashDB+"`.`events`"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(dashDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	at := plan.FixedNow.Add(-time.Hour)
	var rows []map[string]any
	add := func(index, sourcetype, host string, offset time.Duration, fields map[string]any) {
		b, _ := json.Marshal(fields)
		ts := at.Add(offset)
		rows = append(rows, map[string]any{"_time": ts.Format("2006-01-02 15:04:05.000"), "_indextime": ts.Add(3 * time.Second).Format("2006-01-02 15:04:05.000"),
			"index": index, "host": host, "source": "test", "sourcetype": sourcetype, "_raw": string(b), "fields": fields})
	}
	audit := func(offset time.Duration, ev auth.AuditEvent) {
		ev.Time = at.Add(offset)
		b, _ := json.Marshal(ev)
		var f map[string]any
		_ = json.Unmarshal(b, &f)
		// The logline:audit sourcetype adds the Authentication model's
		// fields to a login line at ingest.
		if ev.Event == "login" {
			f["action"] = map[bool]string{true: "success", false: "failure"}[ev.OK]
			f["user"], f["src"], f["app"], f["dest"] = ev.Actor, ev.IP, "logline", "logline"
		}
		add("_audit", "logline:audit", "logline", offset, f)
	}
	for i, ms := range []float64{12, 340, 2900} {
		audit(time.Duration(i)*time.Minute, auth.AuditEvent{Event: "search", Actor: "ann", Via: "session", IP: "10.0.4.17", OK: true,
			Details: map[string]any{"query": "index=web | stats count", "elapsed_ms": ms, "count": 3, "limited": i == 2, "limited_by": "events"}})
	}
	audit(4*time.Minute, auth.AuditEvent{Event: "search", Actor: "bob", Via: "token", OK: false, Error: "parse error", Details: map[string]any{"query": "index=web |", "elapsed_ms": 1.0}})
	audit(5*time.Minute, auth.AuditEvent{Event: "search.rejected", Actor: "bob", OK: false, Details: map[string]any{"scope": "user"}})
	audit(6*time.Minute, auth.AuditEvent{Event: "login", Actor: "ann", Via: "session", IP: "10.0.4.17", OK: true})
	audit(7*time.Minute, auth.AuditEvent{Event: "login", Actor: "admin", Via: "session", IP: "203.0.113.40", OK: false, Error: "invalid username or password"})
	audit(8*time.Minute, auth.AuditEvent{Event: "user.create", Actor: "admin", Via: "session", IP: "10.0.4.2", Target: "carol", OK: true})
	audit(9*time.Minute, auth.AuditEvent{Event: "token.create", Actor: "ann", Via: "session", Target: "a1b2c3", OK: true})
	audit(10*time.Minute, auth.AuditEvent{Event: "service.restart", Actor: "admin", Via: "session", Target: "vector", OK: true})
	for i, st := range []int{200, 200, 500} {
		add("_internal", "logline:engine", "logline", time.Duration(i)*time.Minute, map[string]any{"time": at.Format(time.RFC3339), "level": "INFO", "msg": "request",
			"request_id": "r1", "method": "POST", "path": "/api/search", "status": st, "duration_ms": 12.5 * float64(i+1), "bytes": 512, "ip": "10.0.4.17"})
	}
	add("_internal", "logline:engine", "logline", 3*time.Minute, map[string]any{"level": "ERROR", "msg": "search history removal failed", "user": "carol"})
	add("_internal", "clickhouse:server", "logline", 4*time.Minute, map[string]any{"level": "Error", "component": "TCPHandler", "message": "Code: 241. Memory limit exceeded"})
	add("_internal", "vector", "logline", 5*time.Minute, map[string]any{"level": "WARN", "message": "Retrying after error.", "target": "vector::sinks::util::retries"})
	// Web access: one request per Web-model sourcetype, as the entries
	// shape them; duration only where the server logs one.
	web := func(offset time.Duration, sourcetype, host, src, method, path string, status, bytes int, duration any) {
		f := map[string]any{"src": src, "dest": host, "http_method": method, "uri_path": path, "url": path, "status": status, "bytes": bytes}
		if duration != nil {
			f["duration"] = duration
		}
		add("web", sourcetype, host, offset, f)
	}
	web(0, "nginx:access", "web-01", "198.51.100.23", "GET", "/cart", 200, 5120, nil)
	web(1*time.Minute, "nginx:access", "web-01", "198.51.100.23", "POST", "/api/orders", 502, 48, nil)
	web(2*time.Minute, "apache:access", "web-02", "203.0.113.40", "GET", "/admin/config.php", 404, 0, nil)
	web(3*time.Minute, "haproxy:http", "lb1", "192.0.2.7", "GET", "/", 301, 120, 0.015)
	web(4*time.Minute, "caddy:json", "edge-01", "2001:db8::23", "GET", "/", 200, 10900, 0.000929)
	web(5*time.Minute, "traefik:json", "edge-02", "198.51.100.77", "GET", "/reports/2026-11.pdf", 200, 1048576, 0.2341)
	web(6*time.Minute, "iis:w3c", "iis-01", "10.0.4.17", "GET", "/Default.htm", 500, 1200, 0.12)
	web(7*time.Minute, "zeek:json", "sensor-01", "198.51.100.23", "GET", "/cart", 200, 5120, nil)
	// A Caddy line from another logger and an IIS header line are no
	// requests, so the base search leaves them out.
	add("web", "caddy:json", "edge-01", 8*time.Minute, map[string]any{"logger": "tls.obtain", "msg": "certificate obtained successfully", "severity": "info"})
	add("web", "iis:w3c", "iis-01", 9*time.Minute, map[string]any{"directive": "Fields", "directive_value": "date time s-ip"})
	// Authentication: a sign-in per Authentication-model sourcetype, and
	// six failures from one address within two minutes for the bursts
	// panel (with the audit log's login above, 8 successes and 8 failures).
	authn := func(offset time.Duration, sourcetype, host, app, user, src, action string) {
		f := map[string]any{"action": action, "app": app, "dest": host, "user": user}
		if src != "" {
			f["src"] = src
		}
		add("os", sourcetype, host, offset, f)
	}
	authn(0, "linux_secure", "web-01", "sshd", "alice", "10.0.0.5", "success")
	authn(1*time.Minute, "linux_secure", "web-01", "sshd", "root", "203.0.113.40", "failure")
	for i := 0; i < 5; i++ {
		authn(time.Duration(90+i*10)*time.Second, "linux_secure", "web-01", "sshd", "admin", "203.0.113.40", "failure")
	}
	authn(3*time.Minute, "postgresql", "db-01", "postgresql", "shop", "", "success")
	authn(4*time.Minute, "mysql:error", "db-02", "mysql", "report", "10.0.4.17", "failure")
	authn(5*time.Minute, "windows:event:json", "DC01", "windows", "jdoe", "10.0.4.17", "success")
	authn(6*time.Minute, "cisco:asa", "fw-01", "asa", "ops", "10.0.4.2", "success")
	authn(7*time.Minute, "postfix", "mail-01", "postfix/smtpd", "bob@example.com", "198.51.100.23", "success")
	authn(8*time.Minute, "auditd", "web-01", "sshd", "alice", "10.0.0.5", "success")
	add("cloud", "aws:cloudtrail", "aws", 9*time.Minute, map[string]any{"eventName": "ConsoleLogin", "action": "success", "app": "signin.amazonaws.com", "user": "jdoe", "src": "198.51.100.23", "dest": "111122223333"})
	// Lines of the same sourcetypes that are no sign-ins stay out: an API
	// call, a delivery.
	add("cloud", "aws:cloudtrail", "aws", 10*time.Minute, map[string]any{"eventName": "DeleteBucket", "action": "failure", "app": "s3.amazonaws.com", "user": "jdoe", "src": "198.51.100.23"})
	add("os", "postfix", "mail-01", 11*time.Minute, map[string]any{"action": "delivered", "recipient": "x@example.com", "dest": "mail-01"})
	// Network traffic: connections per Network Traffic-model sourcetype,
	// three of them blocked, by a rule or a signature.
	net := func(offset time.Duration, sourcetype, host, src, dest string, destPort int, transport, action string, bytes int, extra map[string]any) {
		f := map[string]any{"src": src, "dest": dest, "src_port": 51722, "dest_port": destPort, "transport": transport, "action": action, "bytes": bytes, "dvc": host}
		for k, v := range extra {
			f[k] = v
		}
		add("net", sourcetype, host, offset, f)
	}
	net(0, "cisco:asa", "fw-01", "10.0.4.17", "198.51.100.23", 443, "tcp", "allowed", 0, nil)
	net(1*time.Minute, "cisco:asa", "fw-01", "10.0.4.17", "198.51.100.23", 443, "tcp", "teardown", 8831, nil)
	net(2*time.Minute, "cisco:asa", "fw-01", "203.0.113.40", "192.0.2.10", 22, "tcp", "blocked", 0, map[string]any{"rule": "outside_access_in"})
	net(3*time.Minute, "pfsense:filterlog", "fw-02", "203.0.113.40", "192.0.2.10", 3389, "tcp", "blocked", 60, map[string]any{"rule": 4})
	net(4*time.Minute, "pfsense:filterlog", "fw-02", "10.0.4.18", "198.51.100.9", 53, "udp", "allowed", 76, nil)
	net(5*time.Minute, "suricata:eve", "sensor-01", "203.0.113.41", "10.0.4.20", 80, "tcp", "blocked", 820, map[string]any{"signature": "ET WEB_SERVER Possible SQL Injection", "severity": "crit"})
	net(6*time.Minute, "suricata:eve", "sensor-01", "198.51.100.23", "10.0.4.20", 80, "tcp", "allowed", 5700, nil)
	net(7*time.Minute, "zeek:json", "sensor-01", "10.0.4.17", "10.0.4.53", 53, "udp", "allowed", 180, map[string]any{"zeek_log": "conn"})
	// The engine's own figures, three samples of each source Engine
	// health reads from index=_metrics.
	metric := func(offset time.Duration, source string, fields map[string]any) {
		add("_metrics", "logline:metrics", "logline", offset, fields)
		rows[len(rows)-1]["source"] = source
	}
	for i := 0; i < 3; i++ {
		off := time.Duration(i) * time.Minute
		for j, svc := range []string{"engine", "vector", "clickhouse"} {
			metric(off, "service", map[string]any{"service": svc, "cpu_load_percent": 1.5 + float64(i+j), "mem_used": (100 + i*10 + j) << 20})
		}
		metric(off, "disk", map[string]any{"disk": "data", "mount": "/var/lib/logline", "storage_used_pct": 41.0 + float64(i)})
		metric(off, "clickhouse", map[string]any{"selects_ps": 2.0, "inserts_ps": 0.4, "select_avg_ms": 12.5 + float64(i)})
		metric(off, "vector", map[string]any{"events_in_ps": 120.0, "events_out_ps": 118.0})
		metric(off, "engine", map[string]any{"searches_running": i, "jobs_running": 0, "jobs_queued": 0})
	}
	if err := client.Insert(ctx, "`"+dashDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	client.Database = dashDB
	for _, d := range dashboard.Builtins() {
		for _, p := range d.Panels {
			t.Run(d.ID+"/"+p.ID, func(t *testing.T) {
				opts := plan.CorpusOptions()
				opts.Database = dashDB
				opts.DefaultEarliest, opts.DefaultLatest = d.Earliest, d.Latest
				tab := tableIn(t, client, d.PanelQuery(p), opts)
				if len(tab.Rows) == 0 {
					t.Fatalf("no rows for %s", d.PanelQuery(p))
				}
			})
		}
	}
	// A few numbers that must come out exactly.
	one := func(query string) any {
		opts := plan.CorpusOptions()
		opts.Database, opts.DefaultEarliest = dashDB, "-24h"
		tab := tableIn(t, client, query, opts)
		if len(tab.Rows) != 1 {
			t.Fatalf("%s: %d rows", query, len(tab.Rows))
		}
		for _, v := range tab.Rows[0] {
			return v
		}
		return nil
	}
	find := func(id, panel string) string {
		d, _ := dashboardByID(id)
		for _, p := range d.Panels {
			if p.ID == panel {
				return d.PanelQuery(p)
			}
		}
		t.Fatalf("no panel %s/%s", id, panel)
		return ""
	}
	opts := plan.CorpusOptions()
	opts.Database, opts.DefaultEarliest = dashDB, "-24h"
	capped := tableIn(t, client, find("logline-search-activity", "capped"), opts)
	reasons := map[string]bool{}
	for _, r := range capped.Rows {
		reasons[r["event"].(string)+"/"+r["reason"].(string)] = true
	}
	if len(capped.Rows) != 2 || !reasons["search/events"] || !reasons["search.rejected/user"] {
		t.Errorf("capped: %v", capped.Rows)
	}
	results := tableIn(t, client, find("logline-audit", "logins-time")+" | stats sum(failure) as f, sum(success) as s", opts)
	if len(results.Rows) != 1 || results.Rows[0]["f"] != 1.0 || results.Rows[0]["s"] != 1.0 {
		t.Errorf("sign-ins by result: %v", results.Rows)
	}
	// The bursts panel finds the one address with six failures in a
	// five-minute bucket, and no other.
	bursts := tableIn(t, client, find("logline-authentication", "bursts"), opts)
	if len(bursts.Rows) != 1 || bursts.Rows[0]["src"] != "203.0.113.40" || fmt.Sprint(bursts.Rows[0]["failures"]) != "6" || fmt.Sprint(bursts.Rows[0]["users"]) != "2" {
		t.Errorf("bursts: %v", bursts.Rows)
	}
	// What blocks names the rule of a firewall and the signature of the
	// sensor under one column.
	blockers := tableIn(t, client, find("logline-network-traffic", "blocked-by"), opts)
	seen := map[string]bool{}
	for _, r := range blockers.Rows {
		seen[fmt.Sprint(r["sourcetype"])+"/"+fmt.Sprint(r["blocker"])] = true
	}
	if len(blockers.Rows) != 3 || !seen["cisco:asa/outside_access_in"] || !seen["pfsense:filterlog/4"] || !seen["suricata:eve/ET WEB_SERVER Possible SQL Injection"] {
		t.Errorf("blockers: %v", blockers.Rows)
	}
	for _, c := range []struct {
		id, panel string
		want      int64
	}{
		{"logline-search-activity", "count", 4},
		{"logline-search-activity", "failed", 1},
		{"logline-audit", "logins", 1},
		{"logline-audit", "failed", 1},
		{"logline-audit", "changes", 2},
		{"logline-health", "errors", 2},
		{"logline-health", "server-errors", 1},
		{"logline-health", "requests-n", 3},
		{"logline-web-access", "requests", 8},
		{"logline-web-access", "clients", 6},
		{"logline-web-access", "client-errors", 1},
		{"logline-web-access", "server-errors", 2},
		{"logline-authentication", "successes", 8},
		{"logline-authentication", "failures", 8},
		{"logline-network-traffic", "connections", 8},
		{"logline-network-traffic", "blocked", 3},
	} {
		got := one(find(c.id, c.panel))
		if n, ok := got.(int64); !ok || n != c.want {
			t.Errorf("%s/%s = %v (%T), want %d", c.id, c.panel, got, got, c.want)
		}
	}
}

func dashboardByID(id string) (dashboard.Dashboard, bool) {
	for _, d := range dashboard.Builtins() {
		if d.ID == id {
			return d, true
		}
	}
	return dashboard.Dashboard{}, false
}
