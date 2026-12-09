// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package devdata generates a deterministic sample dataset and the events
// table schema. The same events load every time, so the corpus tests can
// assert exact results.
package devdata

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Base is the first instant of the dataset. Events span three days from it.
var Base = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

// Count is the number of generated events.
const Count = 1500

// Event is one generated log event.
type Event struct {
	Time       time.Time
	Index      string
	Host       string
	Source     string
	Sourcetype string
	Raw        string
	Fields     map[string]any
}

// Load creates the schema and inserts the dataset. With drop, the events
// table is recreated first.
func Load(ctx context.Context, c *ch.Client, db string, drop bool) (int, error) {
	return LoadOn(ctx, c, db, drop, "")
}

// LoadOn is Load on a ClickHouse cluster when cluster names one: the
// schema is created ON CLUSTER (a replicated events table on every
// node, the Distributed table over the shards) and the rows go in
// through the Distributed table, so each host's events land on the
// shard its hash picks, as Vector's do on a cluster node. The e2e suite
// runs the corpus against two shards this way.
func LoadOn(ctx context.Context, c *ch.Client, db string, drop bool, cluster string) (int, error) {
	on, table, stmts := "", "events", schema.Statements(db)
	if cluster != "" {
		on, table, stmts = fmt.Sprintf(" ON CLUSTER `%s` SYNC", cluster), schema.DistributedTable, schema.ClusterStatements(db, cluster)
	}
	if drop {
		for _, t := range []string{schema.DistributedTable, "events"} {
			if t == schema.DistributedTable && cluster == "" {
				continue
			}
			if err := c.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s`%s", db, t, on)); err != nil {
				return 0, err
			}
		}
	}
	for _, stmt := range stmts {
		if err := c.Exec(ctx, stmt); err != nil {
			return 0, fmt.Errorf("creating schema: %w", err)
		}
	}
	events := Events()
	rows := make([]map[string]any, 0, len(events))
	for _, e := range events {
		rows = append(rows, map[string]any{
			"_time":      e.Time.Format("2006-01-02 15:04:05.000"),
			"_indextime": e.Time.Add(2 * time.Second).Format("2006-01-02 15:04:05.000"),
			"index":      e.Index,
			"host":       e.Host,
			"source":     e.Source,
			"sourcetype": e.Sourcetype,
			"_raw":       e.Raw,
			"fields":     e.Fields,
		})
	}
	if err := c.InsertWith(ctx, fmt.Sprintf("`%s`.`%s`", db, table), rows, schema.InsertSettings(table)); err != nil {
		return 0, fmt.Errorf("inserting events: %w", err)
	}
	if cluster != "" {
		// A Distributed insert may be queued (distributed_foreground_insert
		// off); the rows are on their shards once every one reads back.
		deadline := time.Now().Add(time.Minute)
		for {
			res, err := c.Query(ctx, fmt.Sprintf("SELECT count() FROM `%s`.`%s`", db, table))
			if err != nil {
				return 0, fmt.Errorf("counting the events on the shards: %w", err)
			}
			if len(res.Rows) == 1 && len(res.Rows[0]) == 1 && fmt.Sprint(res.Rows[0][0]) == fmt.Sprint(len(rows)) {
				break
			}
			if time.Now().After(deadline) {
				return 0, fmt.Errorf("the shards hold %v of %d events after a minute", res.Rows, len(rows))
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
	return len(rows), nil
}

var (
	webHosts  = []string{"web-01", "web-02", "web-03"}
	allHosts  = []string{"web-01", "web-02", "web-03", "db-01"}
	clientIPs = []string{
		"10.0.0.5", "10.0.0.12", "10.0.1.7", "192.168.4.20", "192.168.4.21",
		"203.0.113.9", "203.0.113.44", "198.51.100.3", "198.51.100.77", "172.16.8.9",
	}
	uris = []string{
		"/", "/index.html", "/api/v1/users", "/api/v1/orders", "/api/v1/orders/42",
		"/api/v1/health", "/static/app.js", "/static/style.css", "/login", "/admin",
	}
	agents = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/131.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Safari/605.1.15",
		"curl/8.9.1",
		"Go-http-client/2.0",
	}
	goodUsers = []string{"alice", "bob", "carol"}
	badUsers  = []string{"root", "admin", "test", "ubuntu", "oracle"}
	badIPs    = []string{"203.0.113.9", "203.0.113.44", "198.51.100.77", "45.33.32.156"}
	goodIPs   = []string{"10.0.0.5", "10.0.0.12", "10.0.1.7"}
	services  = []string{"checkout", "catalog", "auth-svc"}
	messages  = map[string][]string{
		"info":  {"request completed", "cache refreshed", "job finished"},
		"warn":  {"slow upstream response", "retrying request", "queue depth high"},
		"error": {"database timeout", "upstream returned 502", "payment declined"},
	}
)

func pick(r *rand.Rand, s []string) string { return s[r.Intn(len(s))] }

func weightedStatus(r *rand.Rand) int {
	n := r.Intn(100)
	switch {
	case n < 75:
		return 200
	case n < 82:
		return 301
	case n < 92:
		return 404
	case n < 96:
		return 500
	case n < 98:
		return 502
	}
	return 503
}

// Events returns the dataset, sorted by time with unique timestamps: Count
// random web, auth and application events over three days from Base,
// then the firewall's syslog lines (netEvents) after them.
func Events() []Event {
	r := rand.New(rand.NewSource(42))
	span := 3 * 24 * time.Hour
	events := make([]Event, 0, Count)
	for i := 0; i < Count; i++ {
		t := Base.Add(time.Duration(r.Int63n(int64(span))))
		t = t.Truncate(time.Millisecond)
		kind := r.Float64()
		switch {
		case kind < 0.6:
			events = append(events, webEvent(r, t))
		case kind < 0.85:
			events = append(events, authEvent(r, t))
		default:
			events = append(events, appEvent(r, t))
		}
	}
	events = append(events, netEvents()...)
	sort.Slice(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	for i := 1; i < len(events); i++ {
		if !events[i].Time.After(events[i-1].Time) {
			events[i].Time = events[i-1].Time.Add(time.Millisecond)
		}
	}
	return events
}

func webEvent(r *rand.Rand, t time.Time) Event {
	host := pick(r, webHosts)
	ip := pick(r, clientIPs)
	method := "GET"
	if r.Intn(100) < 15 {
		method = "POST"
	}
	uri := pick(r, uris)
	status := weightedStatus(r)
	bytes := 200 + r.Intn(50000)
	ua := pick(r, agents)
	raw := fmt.Sprintf(`%s - - [%s] "%s %s HTTP/1.1" %d %d "-" "%s"`,
		ip, t.Format("02/Jan/2006:15:04:05 -0700"), method, uri, status, bytes, ua)
	return Event{
		Time: t, Index: "web", Host: host, Source: "/var/log/nginx/access.log", Sourcetype: "nginx:access", Raw: raw,
		Fields: map[string]any{
			"clientip": ip, "method": method, "uri": uri, "status": status, "bytes": bytes, "useragent": ua,
		},
	}
}

func authEvent(r *rand.Rand, t time.Time) Event {
	host := pick(r, allHosts)
	pid := 1000 + r.Intn(60000)
	port := 1024 + r.Intn(60000)
	stamp := t.Format("Jan _2 15:04:05")
	var raw, user, src, action string
	if r.Intn(100) < 70 {
		action = "failure"
		src = pick(r, badIPs)
		if r.Intn(100) < 60 {
			user = pick(r, badUsers)
			raw = fmt.Sprintf("%s %s sshd[%d]: Failed password for invalid user %s from %s port %d ssh2", stamp, host, pid, user, src, port)
		} else {
			user = pick(r, goodUsers)
			raw = fmt.Sprintf("%s %s sshd[%d]: Failed password for %s from %s port %d ssh2", stamp, host, pid, user, src, port)
		}
	} else {
		action = "success"
		user = pick(r, goodUsers)
		src = pick(r, goodIPs)
		raw = fmt.Sprintf("%s %s sshd[%d]: Accepted password for %s from %s port %d ssh2", stamp, host, pid, user, src, port)
	}
	return Event{
		Time: t, Index: "os", Host: host, Source: "/var/log/auth.log", Sourcetype: "linux_secure", Raw: raw,
		Fields: map[string]any{
			"app": "sshd", "user": user, "src": src, "src_port": port, "action": action, "pid": pid,
		},
	}
}

func appEvent(r *rand.Rand, t time.Time) Event {
	host := pick(r, webHosts)
	service := pick(r, services)
	level := "info"
	switch n := r.Intn(100); {
	case n < 10:
		level = "error"
	case n < 30:
		level = "warn"
	}
	msg := pick(r, messages[level])
	duration := r.Intn(2000)
	trace := fmt.Sprintf("%016x", r.Uint64())
	fields := map[string]any{
		"level": level, "service": service, "msg": msg, "duration_ms": duration, "trace_id": trace,
	}
	rawObj := map[string]any{
		"ts": t.Format(time.RFC3339Nano), "level": level, "service": service, "msg": msg, "duration_ms": duration, "trace_id": trace,
	}
	raw, _ := json.Marshal(rawObj) // cannot fail: strings and numbers
	return Event{
		Time: t, Index: "app", Host: host, Source: "/var/log/app/" + strings.ReplaceAll(service, "-", "_") + ".log", Sourcetype: "json", Raw: string(raw),
		Fields: fields,
	}
}

// netEvents are the firewall's RFC 5424 syslog lines, six of them a minute
// apart after the three random days, with the fields the syslog decoder
// gives them (INGESTION.md, "Sourcetypes"): the header's keys, and the
// structured data as an object per SD-ID under `structured_data`. The
// `meta@32473` element is on every other line, so a wildcard over the
// structured data finds a path that some events lack. The allowed lines
// carry a `policy@32473` element whose rule is named on the first of each
// three and empty on the second; the blocked lines have none, so a field
// is there with a value, there and empty, or missing.
func netEvents() []Event {
	const n = 6
	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		t := Base.Add(72*time.Hour + time.Duration(i)*time.Minute)
		host, ip, verdict, client := "fw-01", "10.0.0.1", "allowed", goodIPs[i%len(goodIPs)]
		if i%2 == 1 {
			host, ip = "fw-02", "10.0.0.2"
		}
		if i%3 == 2 {
			verdict, client = "blocked", badIPs[i%len(badIPs)]
		}
		sd := map[string]any{"origin@32473": map[string]any{"ip": ip, "software": "fw"}}
		sdText := fmt.Sprintf(`[origin@32473 ip="%s" software="fw"]`, ip)
		if i%2 == 0 {
			sd["meta@32473"] = map[string]any{"sequenceId": fmt.Sprint(i + 1)}
			sdText += fmt.Sprintf(`[meta@32473 sequenceId="%d"]`, i+1)
		}
		if i%3 != 2 {
			rule := "allow-https"
			if i%3 == 1 {
				rule = ""
			}
			sd["policy@32473"] = map[string]any{"rule": rule}
			sdText += fmt.Sprintf(`[policy@32473 rule="%s"]`, rule)
		}
		message := fmt.Sprintf("connection %s from %s to 10.0.1.7:443", verdict, client)
		raw := fmt.Sprintf("<134>1 %s %s fw 1 ID47 %s %s", t.Format(time.RFC3339), host, sdText, message)
		out = append(out, Event{
			Time: t, Index: "net", Host: host, Source: "udp:514", Sourcetype: "syslog", Raw: raw,
			Fields: map[string]any{
				"app": "fw", "pid": "1", "severity": "informational", "facility": "local0", "msgid": "ID47", "message": message,
				"structured_data": sd,
			},
		})
	}
	return out
}

// FieldPaths lists the distinct dotted paths of the dataset's search-time
// fields that match an SPL wildcard, sorted: what a probe for the paths
// under a wildcard (chsql.Options.Paths) finds over the whole dataset,
// so the corpus plans without ClickHouse.
func FieldPaths(pattern string) []string {
	seen := map[string]bool{}
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			if sub, ok := v.(map[string]any); ok {
				walk(prefix+k+".", sub)
				continue
			}
			seen[prefix+k] = true
		}
	}
	for _, e := range Events() {
		walk("", e.Fields)
	}
	var out []string
	for p := range seen {
		if spl.WildcardMatch(pattern, p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Web, Auth and App make one fixture event of each kind at t: an nginx
// access line, an sshd line as syslog writes it (without the priority)
// and an application's JSON line. The load generator sends them with t
// as the time they are sent.
func Web(r *rand.Rand, t time.Time) Event  { return webEvent(r, t) }
func Auth(r *rand.Rand, t time.Time) Event { return authEvent(r, t) }
func App(r *rand.Rand, t time.Time) Event  { return appEvent(r, t) }
