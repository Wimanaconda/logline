// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

const destDB = "logline_dest_test"

// TestDestinationsOnClickHouse runs a saved alert over real events with
// a Slack bot, a PagerDuty and a Teams action, each to a local fake:
// the inbox items come first and every message links to them; a second
// run replies in the bot's thread and triggers the same incidents
// again; resolving an item resolves its incident and replies in its
// thread; a bulk close does the same for the rest; the delivery logs
// hold every message and no secret.
func TestDestinationsOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+destDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+destDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(destDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	var rows []map[string]any
	for i, src := range []string{"203.0.113.24", "203.0.113.24", "203.0.113.24", "198.51.100.7", "198.51.100.7", "198.51.100.7", "192.0.2.15"} {
		at := time.Now().UTC().Add(-time.Duration(i+1) * time.Minute).Format("2006-01-02 15:04:05.000")
		rows = append(rows, map[string]any{"_time": at, "_indextime": at, "index": "linux", "host": "bastion", "source": "/var/log/auth.log", "sourcetype": "linux_secure",
			"_raw": "sshd: Failed password for root from " + src, "fields": map[string]any{"app": "sshd", "action": "failure", "user": "root", "src_ip": src}})
	}
	if err := admin.Insert(ctx, "`"+destDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}

	fake := newProductFake(t)
	var in *inbox.Store
	env := newDetectEnv(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		client, err := ch.Open(dsn, destDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, destDB
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		in = inbox.Open(st)
		c.Inbox, c.Destinations = in, destinations.Open(st, nil)
		if err := c.SSO.SetPublicURL("https://logline.example.com"); err != nil {
			t.Fatal(err)
		}
	})
	create := func(body string) string {
		t.Helper()
		code, out := call(t, env.admin, env.srv, "POST", "/api/destinations", body)
		if code != 201 {
			t.Fatalf("create: %d %v", code, out)
		}
		return out["destination"].(map[string]any)["id"].(string)
	}
	bot := create(fmt.Sprintf(`{"name":"Incident room","type":"slack","mode":"bot","token":"xoxb-SECRET-token","channel":"#incidents","api_url":%q}`, fake.srv.URL+"/slackapi"))
	pd := create(fmt.Sprintf(`{"name":"On call","type":"pagerduty","routing_key":"R0utingKeyR0utingKeyR0utingKey12","region":"custom","endpoint":%q}`, fake.srv.URL+"/pd/v2/enqueue"))
	teams := create(fmt.Sprintf(`{"name":"Platform","type":"teams","url":%q}`, fake.srv.URL+"/teams/workflows/SECRETsig"))
	code, body := call(t, env.admin, env.srv, "POST", "/api/saved", fmt.Sprintf(`{"title":"SSH brute force","query":"index=linux app=sshd action=failure | stats count by src_ip | where count >= 3",
		"earliest":"-1h","latest":"now","schedule":{"cron":"*/5 * * * *","enabled":false},"alert":{"condition":"results","severity":"critical","throttle_s":0,"inbox":{"group_by":["src_ip"]},
		"actions":[{"type":"index"},{"type":"slack","destination":%q,"fields":["src_ip"],"rows":5},{"type":"pagerduty","destination":%q},{"type":"teams","destination":%q,"severities":["low"]}]}}`, bot, pd, teams))
	if code != 201 {
		t.Fatalf("alert: %d %v", code, body)
	}
	id := body["search"].(map[string]any)["id"].(string)

	run := func() map[string]any {
		t.Helper()
		code, body := call(t, env.admin, env.srv, "POST", "/api/saved/"+id+"/run", "")
		if code != 200 || body["run"].(map[string]any)["fired"] != true {
			t.Fatalf("run: %d %v", code, body)
		}
		return body["run"].(map[string]any)
	}
	r1 := run()
	acts := r1["actions"].([]any)
	if len(acts) != 4 || acts[3].(map[string]any)["skipped"] == nil {
		t.Errorf("the actions: %v", acts)
	}
	for _, a := range acts[:3] {
		if e := a.(map[string]any)["error"]; e != nil {
			t.Errorf("an action failed: %v", a)
		}
	}
	items, err := in.Items()
	if err != nil || len(items) != 2 {
		t.Fatalf("items: %v %+v", err, items)
	}
	msgs := fake.of("slackapi")
	if len(msgs) != 1 {
		t.Fatalf("slack: %v", msgs)
	}
	m := readable(msgs[0])
	for _, it := range items {
		if !strings.Contains(m, fmt.Sprintf("https://logline.example.com/#inbox/%d", it.ID)) {
			t.Errorf("the message lacks item #%d: %s", it.ID, m)
		}
	}
	pages := fake.of("pd")
	if len(pages) != 2 {
		t.Fatalf("pages: %v", pages)
	}
	if len(fake.of("teams")) != 0 {
		t.Error("teams got a critical it does not route")
	}

	// Again: a reply in the thread, the same incidents triggered again.
	run()
	msgs, pages2 := fake.of("slackapi"), fake.of("pd")
	if len(msgs) != 2 || msgs[1]["thread_ts"] != "1700000000.000001" {
		t.Errorf("the repeat: %v", msgs)
	}
	if len(pages2) != 4 || pages2[2]["dedup_key"] != pages[0]["dedup_key"] && pages2[2]["dedup_key"] != pages[1]["dedup_key"] {
		t.Errorf("the repeat pages: %v", pages2)
	}

	// Resolve one item: its incident resolves, its thread hears it.
	first := items[0]
	if code, body := call(t, env.admin, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", first.ID), `{"status":"resolved","resolution":"Blocked at the firewall."}`); code != 200 {
		t.Fatalf("resolve: %d %v", code, body)
	}
	env.server.waitBackground()
	if len(fake.of("pd")) != 5 || len(fake.of("slackapi")) != 3 {
		t.Fatalf("the resolve: %v %v", fake.of("pd"), fake.of("slackapi"))
	}
	if r := fake.of("pd")[4]; r["event_action"] != "resolve" {
		t.Errorf("the resolve: %v", r)
	}
	if r := readable(fake.of("slackapi")[2]); !strings.Contains(r, "Blocked at the firewall") || !strings.Contains(r, `"thread_ts":"1700000000.000001"`) {
		t.Errorf("the thread reply: %s", r)
	}
	// The rest in bulk.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inbox/bulk", fmt.Sprintf(`{"ids":[%d],"change":{"status":"false_positive"}}`, items[1].ID)); code != 200 {
		t.Fatalf("bulk: %d %v", code, body)
	}
	env.server.waitBackground()
	if got := fake.of("pd"); len(got) != 6 {
		t.Fatalf("the bulk resolve: %v", got)
	}

	// The logs: every message, no secret.
	for _, d := range []string{bot, pd, teams} {
		code, body := call(t, env.admin, env.srv, "GET", "/api/destinations/"+d+"/deliveries", "")
		if code != 200 || strings.Contains(readable(body), "SECRET") {
			t.Errorf("%s deliveries: %d %v", d, code, body)
		}
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/destinations/"+pd, ""); code != 200 || body["following"].(float64) != 0 {
		t.Errorf("following after the closes: %v", body)
	}
}
