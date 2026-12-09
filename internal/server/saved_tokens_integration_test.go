// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/state"
)

const tokensDB = "logline_tokens_test"

// TestActionTokensOnClickHouse runs the alert docs/ALERTS.md describes
// over real events: lockouts counted by user, the address made by eval,
// an email for each row to $result.email$ with a limit of two a run.
// The preview runs the search and says what would go; the run mails
// two people their own row through an SMTP server and holds the third
// back, the run says so, and the inbox has one notice.
func TestActionTokensOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+tokensDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+tokensDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(tokensDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	var rows []map[string]any
	for i, user := range []string{"alice", "alice", "bob", "carol", "alice"} {
		at := time.Now().UTC().Add(-time.Duration(i+1) * time.Minute).Format("2006-01-02 15:04:05.000")
		rows = append(rows, map[string]any{"_time": at, "_indextime": at, "index": "auth", "host": "dc-1", "source": "/var/log/auth.log", "sourcetype": "linux_secure",
			"_raw": "account locked: " + user, "fields": map[string]any{"action": "locked", "user": user}})
	}
	if err := admin.Insert(ctx, "`"+tokensDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}

	var in *inbox.Store
	env := newDetectEnv(t, nil, func(c *Config) {
		client, err := ch.Open(dsn, tokensDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, tokensDB
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		in = inbox.Open(st)
		c.Inbox = in
		m, err := notify.OpenMail(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Mail = m
		if err := c.SSO.SetPublicURL("https://logline.example.com"); err != nil {
			t.Fatal(err)
		}
	})
	smtp := newServerSMTP(t)
	var mu sync.Mutex
	type got struct {
		msg  string
		rcpt []string
	}
	var mails []got
	go func() {
		for msg := range smtp.got {
			r := <-smtp.rcpt
			mu.Lock()
			mails = append(mails, got{msg, r})
			mu.Unlock()
		}
	}()
	host, port, _ := net.SplitHostPort(smtp.ln.Addr().String())
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/mail", `{"host":"`+host+`","port":`+port+`,"security":"none","from":"logline@example.com"}`); code != 200 {
		t.Fatalf("mail: %d %v", code, body)
	}

	code, body := call(t, env.admin, env.srv, "POST", "/api/saved", fmt.Sprintf(`{"title":"Accounts locked","query":%q,"earliest":"-1h","latest":"now",
		"schedule":{"cron":"*/5 * * * *","enabled":false},"alert":{"condition":"results","severity":"high","inbox":{"whole":true},
		"actions":[{"type":"email","to":["$result.email$"],"subject":"Your account $result.user$ was locked $result.count$ times","message":"Hi $result.user$,\nask the help desk to unlock it.","mode":"each_row","limits":{"max_per_run":2}}]}}`,
		`index=auth action=locked | stats count by user | sort user | eval email=user."@example.com"`))
	if code != 201 || len(body["warnings"].([]any)) != 0 {
		t.Fatalf("create: %d %v", code, body)
	}
	id := body["search"].(map[string]any)["id"].(string)

	// The preview runs the search as the caller and sends nothing.
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved/preview", fmt.Sprintf(`{"id":%q}`, id))
	if code != 200 || body["source"] != "run" || body["count"] != float64(3) {
		t.Fatalf("preview: %d %v", code, body)
	}
	pv := body["actions"].([]any)[0].(map[string]any)
	if pv["would_send"] != float64(2) || pv["limited"] != float64(1) || pv["sends"].([]any)[0].(map[string]any)["subject"] != "Your account alice was locked 3 times" {
		t.Errorf("the preview: %v", pv)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	if len(mails) != 0 {
		t.Errorf("the preview mailed: %v", mails)
	}
	mu.Unlock()

	code, body = call(t, env.admin, env.srv, "POST", "/api/saved/"+id+"/run", "")
	if code != 200 {
		t.Fatalf("run: %d %v", code, body)
	}
	run := body["run"].(map[string]any)
	act := run["actions"].([]any)[0].(map[string]any)
	if run["fired"] != true || run["limited"] != float64(1) || act["sent"] != float64(2) || act["limited"] != float64(1) || !strings.Contains(run["message"].(string), "held back by the action limits") {
		t.Fatalf("the run: %v", run)
	}
	waitFor(t, "two messages", func() bool { mu.Lock(); defer mu.Unlock(); return len(mails) == 2 })
	mu.Lock()
	var to []string
	for _, m := range mails {
		to = append(to, m.rcpt...)
	}
	slices.Sort(to)
	if !slices.Equal(to, []string{"alice@example.com", "bob@example.com"}) {
		t.Errorf("mailed %v", to)
	}
	for _, m := range mails {
		user := strings.TrimSuffix(m.rcpt[0], "@example.com")
		if !strings.Contains(m.msg, "Subject: Your account "+user+" was locked") || !strings.Contains(m.msg, "Hi "+user+",") || strings.Contains(m.msg, "carol") {
			t.Errorf("the message to %s:\n%s", user, m.msg)
		}
	}
	mu.Unlock()

	items, err := in.Items()
	if err != nil {
		t.Fatal(err)
	}
	notices := 0
	for _, it := range items {
		if it.Entity["limit"] == "actions" {
			notices++
		}
	}
	if notices != 1 || len(items) != 2 {
		t.Errorf("the inbox: %d notices in %+v", notices, items)
	}
}
