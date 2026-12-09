// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/schema"
)

const extractDB = "logline_extract_test"

// The events below are written for this test.
var extractEvents = map[string][]string{
	"test:sshd": {
		"Nov 17 10:00:01 web-01 sshd[1240]: Accepted password for alice from 10.0.0.5 port 51234 ssh2",
		"Nov 17 10:00:02 web-01 sshd[1251]: Accepted publickey for bob from 10.0.0.17 port 40022 ssh2",
		"Nov 17 10:00:03 web-02 sshd[988]: Failed password for root from 203.0.113.9 port 61000 ssh2",
		"Nov 17 10:00:04 web-02 sudo:    carol : TTY=pts/0 ; PWD=/home/carol ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
	},
	"test:kv": {
		`ts=2026-11-17T10:00:00Z level=info user=alice action=login src_ip=10.0.0.5 duration_ms=42`,
		`ts=2026-11-17T10:00:03Z level=warn user=bob action=login src_ip=10.0.0.9 duration_ms=1300 reason="too slow"`,
		`ts=2026-11-17T10:00:07Z level=error user="svc backup" action=upload src_ip=172.16.4.2`,
	},
	"test:csv": {
		`2026-11-17T10:00:00Z,alice,10.0.0.5,login,ok`,
		`2026-11-17T10:00:03Z,"smith, jane",10.0.0.12,logout,ok`,
		`2026-11-17T10:00:07Z,,10.0.0.13,login,failed`,
	},
	"test:json": {
		`2026-11-17 10:00:01 INFO audit payload={"user":"alice","id":42,"actor":{"role":"admin"},"ok":true}`,
		`{"user":"bob","id":43,"actor":{"role":"viewer"},"ok":false}`,
		`2026-11-17 10:00:05 WARN audit nothing to see`,
	},
	"test:xml": {
		`<Event><System><Provider Name="Security-Auditing"/><EventID>4625</EventID></System><EventData><Data Name="TargetUserName">jdoe</Data><Data Name="IpAddress">10.1.2.3</Data></EventData></Event>`,
		`<Event><System><Provider Name="Security-Auditing"/><EventID>4624</EventID></System><EventData><Data Name="TargetUserName">asmith</Data><Data Name="IpAddress">10.1.2.4</Data></EventData></Event>`,
	},
}

// TestExtractionsOnClickHouse saves one extraction of every method
// through the API and runs searches over real events in ClickHouse: each
// field's value in SQL is the value the preview gives the same event, a
// search filters on an extracted field and on its CIM name, a
// sourcetype's own regex and an extraction's merge, and turning one off
// takes its fields away from the next search.
func TestExtractionsOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+extractDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+extractDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(extractDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().Add(-5 * time.Minute)
	var rows []map[string]any
	n := 0
	for st, lines := range extractEvents {
		for _, l := range lines {
			ts := at.Add(time.Duration(n) * time.Second).Format("2006-01-02 15:04:05.000")
			n++
			rows = append(rows, map[string]any{"_time": ts, "_indextime": ts, "index": "app", "host": "h1", "source": "test", "sourcetype": st, "_raw": l, "fields": map[string]any{}})
		}
	}
	if err := admin.Insert(ctx, "`"+extractDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	env, xs, _ := newExtractEnv(t, lookupCH, func(c *Config) {
		client, err := ch.Open(dsn, extractDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, extractDB
	})

	defs := []extract.Extraction{
		{Name: "sshd", Sourcetype: "test:sshd", Method: extract.MethodHighlight, Regex: `\bfor (?<user>[\w.-]+) from (?<src>\d{1,3}(?:\.\d{1,3}){3}) port (?<src_port>\d+)`, Fields: []extract.Field{{Name: "user", CIM: "src_user"}}},
		{Name: "sudo", Sourcetype: "test:sshd", Method: extract.MethodRegex, Regex: `sudo: +(?<sudo_user>\S+) : .*COMMAND=(?<command>.+)$`, Fields: []extract.Field{{Name: "sudo_user", CIM: "src_user"}}},
		{Name: "kv", Sourcetype: "test:kv", Method: extract.MethodKV, Fields: []extract.Field{{Name: "account", Key: "user", CIM: "src_user"}, {Name: "reason", Key: "reason"}, {Name: "ms", Key: "duration_ms"}}},
		{Name: "csv", Sourcetype: "test:csv", Method: extract.MethodDelimited, Delimited: &extract.Delimited{Delimiter: ",", Quoted: true}, Fields: []extract.Field{{Name: "who", Column: 2}, {Name: "verb", Column: 4}, {Name: "result", Column: 5}}},
		{Name: "json", Sourcetype: "test:json", Method: extract.MethodJSON, Fields: []extract.Field{{Name: "jid", Path: "id"}, {Name: "role", Path: "actor.role", CIM: "user_role"}, {Name: "jok", Path: "ok"}}},
		{Name: "xml", Sourcetype: "test:xml", Method: extract.MethodXML, Fields: []extract.Field{{Name: "event_id", Path: "Event/System/EventID"}, {Name: "provider", Path: "Event/System/Provider/@Name"}, {Name: "target", Path: "Event/EventData/Data[@Name=TargetUserName]"}}},
	}
	byST := map[string][]extract.Extraction{}
	for _, d := range defs {
		code, body := call(t, env.admin, env.srv, "POST", "/api/extractions", jsonBody(t, d))
		if code != 201 {
			t.Fatalf("%s: %d %v", d.Name, code, body)
		}
		x, err := xs.Get(body["extraction"].(map[string]any)["id"].(string))
		if err != nil {
			t.Fatal(err)
		}
		byST[x.Sourcetype] = append(byST[x.Sourcetype], x)
	}
	search := func(q string) []map[string]any {
		t.Helper()
		code, body := call(t, env.admin, env.srv, "POST", "/api/search", jsonBody(t, map[string]any{"query": q, "earliest": "-1h", "limit": 100}))
		if code != 200 {
			t.Fatalf("%s: %d %v", q, code, body)
		}
		return rulesOf(t, body, "rows")
	}
	// Every field of every extraction: SQL's value is the preview's.
	compared := 0
	defer func() {
		if compared < 40 {
			t.Errorf("only %d values compared", compared)
		}
	}()
	for st, xlist := range byST {
		var names []string
		for _, x := range xlist {
			names = append(names, x.FieldNames()...)
		}
		got := search(fmt.Sprintf(`sourcetype=%q | table _raw %s`, st, strings.Join(names, " ")))
		if len(got) != len(extractEvents[st]) {
			t.Fatalf("%s: %d rows", st, len(got))
		}
		for _, row := range got {
			raw := row["_raw"].(string)
			want := map[string]string{}
			for _, x := range xlist {
				c, err := extract.Prepare(x)
				if err != nil {
					t.Fatal(err)
				}
				for f, v := range c.Apply(raw) {
					want[f] = v.Value
				}
				for _, f := range x.Fields {
					if v, ok := want[f.Name]; ok && f.CIM != "" {
						want[f.CIM] = v
					}
				}
			}
			for _, f := range names {
				w, has := want[f]
				g, ok := row[f]
				switch {
				case !has && ok && g != nil && g != "":
					t.Errorf("%s %s: SQL %q, the preview none, in %s", st, f, g, raw)
				case has && fmt.Sprint(g) != w:
					t.Errorf("%s %s: SQL %v, the preview %q, in %s", st, f, g, w, raw)
				case has && w != "":
					compared++
				}
			}
		}
	}
	// Filters on an extracted field and on a CIM name.
	if got := search(`sourcetype="test:sshd" user=alice | stats count`); fmt.Sprint(got[0]["count"]) != "1" {
		t.Errorf("user=alice: %v", got)
	}
	// Two extractions give src_user, on different events: neither empties
	// the other's.
	if got := search(`sourcetype="test:sshd" src_user=alice | stats count`); fmt.Sprint(got[0]["count"]) != "1" {
		t.Errorf("src_user=alice: %v", got)
	}
	if got := search(`sourcetype="test:sshd" src_user=carol | table command`); len(got) != 1 || got[0]["command"] != "/usr/bin/systemctl restart nginx" {
		t.Errorf("src_user=carol: %v", got)
	}
	if got := search(`sourcetype="test:kv" reason="too slow" | table account`); len(got) != 1 || got[0]["account"] != "bob" {
		t.Errorf("reason: %v", got)
	}
	if got := search(`sourcetype="test:csv" who="smith, jane" | stats count`); fmt.Sprint(got[0]["count"]) != "1" {
		t.Errorf("csv who: %v", got)
	}
	// Turned off: the next search has no such field.
	sshd := byST["test:sshd"][0]
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/extractions/"+sshd.ID+"/disable", ""); code != 200 {
		t.Fatal("disable")
	}
	if got := search(`sourcetype="test:sshd" user=alice | stats count`); fmt.Sprint(got[0]["count"]) != "0" {
		t.Errorf("after disable: %v", got)
	}
}
