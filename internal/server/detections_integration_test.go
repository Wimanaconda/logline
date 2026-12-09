// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
)

const detectDB = "logline_detect_test"

// Example rules written for this test.
const (
	ruleFirewall = `title: Remote administration reached from outside
logsource: {category: firewall}
detection:
  selection:
    dst_port: [22, 3389]
  private:
    src_ip|cidr: ['10.0.0.0/8', '192.168.0.0/16']
  condition: selection and not private
level: high
tags: [attack.initial-access, attack.t1133]
`
	ruleRegex = `title: A user added from the command line
logsource: {product: windows, category: process_creation}
detection:
  selection:
    CommandLine|re|i: 'net\s+user\s+\S+\s+/add'
  noise:
    ParentImage|endswith: '\msiexec.exe'
  condition: selection and not noise
level: medium
`
)

// TestDetectionsOnClickHouse imports a rule and enables it with the
// defaults, puts matching and non-matching events in a real ClickHouse,
// tests the rule against recent data, runs its saved search the way the
// scheduler does and finds exactly one alert in index=_alerts carrying
// the rule and its ATT&CK tags. Two more rules exercise the where
// clause on real data: a CIDR range over addresses and host names, and a
// case-insensitive regular expression under a not over a field some
// events lack.
func TestDetectionsOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+detectDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+detectDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(detectDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	// Five minutes ago: inside the default window (-16m@m to -1m@m).
	at := time.Now().UTC().Add(-5 * time.Minute).Format("2006-01-02 15:04:05.000")
	sysmon := func(host string, f map[string]any) map[string]any {
		f["Channel"], f["EventID"] = "Microsoft-Windows-Sysmon/Operational", 1
		b, _ := json.Marshal(f) // cannot fail: plain values
		return map[string]any{"_time": at, "_indextime": at, "index": "win", "host": host, "source": "eventlog", "sourcetype": "windows:event:json", "_raw": string(b), "fields": f}
	}
	fw := func(src string, port int) map[string]any {
		f := map[string]any{"src": src, "dest": "10.0.0.5", "dest_port": port, "action": "allowed"}
		return map[string]any{"_time": at, "_indextime": at, "index": "net", "host": "fw-1", "source": "syslog", "sourcetype": "cisco:asa",
			"_raw": fmt.Sprintf("allowed %s to 10.0.0.5:%d", src, port), "fields": f}
	}
	rows := []map[string]any{
		// The one that matches the whoami rule.
		sysmon("ws-17", map[string]any{"Image": `C:\Windows\System32\whoami.exe`, "ParentImage": `C:\Windows\System32\cmd.exe`, "User": `CORP\jdoe`, "CommandLine": "whoami /all"}),
		// The filter's account: no match.
		sysmon("ws-18", map[string]any{"Image": `C:\Windows\System32\whoami.exe`, "ParentImage": `C:\Windows\System32\cmd.exe`, "User": `CORP\svc-inventory`}),
		// Another program, another parent: no match.
		sysmon("ws-19", map[string]any{"Image": `C:\Windows\notepad.exe`, "ParentImage": `C:\Windows\System32\cmd.exe`, "User": `CORP\jdoe`}),
		sysmon("ws-20", map[string]any{"Image": `C:\Windows\System32\WHOAMI.EXE`, "ParentImage": `C:\Windows\explorer.exe`, "User": `CORP\jdoe`}),
		// The regex rule: one plain match, one under msiexec (no), one
		// without ParentImage at all (a match: not noise holds).
		sysmon("ws-21", map[string]any{"Image": `C:\Windows\System32\net.exe`, "CommandLine": "NET  user eve /ADD", "ParentImage": `C:\Windows\System32\cmd.exe`}),
		sysmon("ws-22", map[string]any{"Image": `C:\Windows\System32\net.exe`, "CommandLine": "net user svc /add", "ParentImage": `C:\Windows\System32\msiexec.exe`}),
		sysmon("ws-23", map[string]any{"Image": `C:\Windows\System32\net.exe`, "CommandLine": "net user bob /add"}),
		// The firewall rule: outside to 22 (match), inside to 22, a host
		// name to 3389 (match: not an address, so not private), outside to 443.
		fw("203.0.113.9", 22), fw("10.1.2.3", 22), fw("scanner.example.net", 3389), fw("198.51.100.4", 443),
	}
	if err := admin.Insert(ctx, "`"+detectDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	env := newDetectEnv(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		client, err := ch.Open(dsn, detectDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, detectDB
	})

	// Import and enable with the defaults, as the review screen does.
	code, body := call(t, env.admin, env.srv, "POST", "/api/detections",
		fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s},{"yaml":%s},{"yaml":%s}]}`, jsonString(ruleWhoami), jsonString(ruleFirewall), jsonString(ruleRegex)))
	if code != 200 {
		t.Fatalf("import: %d %v", code, body)
	}
	for _, r := range rulesOf(t, body, "results") {
		if r["enabled"] != true {
			t.Fatalf("not enabled: %v", r)
		}
	}

	// The test against recent data: how many events each rule matches.
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/test",
		`{"ids":["account-discovery-from-a-shell","remote-administration-reached-from-outside","a-user-added-from-the-command-line"],"hours":1}`)
	if code != 200 {
		t.Fatalf("test: %d %v", code, body)
	}
	counts := map[string]float64{}
	for _, r := range rulesOf(t, body, "results") {
		if r["error"] != nil {
			t.Errorf("%v: %v (%v)", r["id"], r["error"], r["query"])
		}
		counts[r["id"].(string)] = r["count"].(float64)
	}
	if counts["account-discovery-from-a-shell"] != 1 || counts["remote-administration-reached-from-outside"] != 2 || counts["a-user-added-from-the-command-line"] != 2 {
		t.Fatalf("matches: %v %v", counts, body)
	}
	first := rulesOf(t, body, "results")[0]
	if sample := first["sample"].([]any); len(sample) != 1 || sample[0].(map[string]any)["host"] != "ws-17" {
		t.Errorf("the sample: %v", first["sample"])
	}

	// The saved search runs as the scheduler runs it, actions and all.
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved/sigma-account-discovery-from-a-shell/run", "")
	run, _ := body["run"].(map[string]any)
	if code != 200 || run["fired"] != true || run["count"].(float64) != 1 || run["error"] != nil {
		t.Fatalf("run: %d %v", code, body)
	}
	// Exactly one alert, with the rule and its ATT&CK tags.
	code, body = call(t, env.admin, env.srv, "POST", "/api/search",
		`{"query":"index=_alerts | table alert, detection, attack, severity, host, title","earliest":"-1h"}`)
	if code != 200 {
		t.Fatalf("alerts: %d %v", code, body)
	}
	alerts := rulesOf(t, body, "rows")
	if len(alerts) != 1 {
		t.Fatalf("%d alerts: %v", len(alerts), alerts)
	}
	a := alerts[0]
	if a["alert"] != "sigma-account-discovery-from-a-shell" || a["detection"] != "account-discovery-from-a-shell" || a["severity"] != "low" ||
		a["attack"] != "attack.discovery attack.t1033" {
		t.Errorf("the alert: %v", a)
	}
	// The ATT&CK tags are searchable on the alert: one text, which a
	// wildcard term finds a technique in.
	code, body = call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=_alerts attack=\"*attack.t1033*\" | stats count","earliest":"-1h"}`)
	if code != 200 || fmt.Sprint(rulesOf(t, body, "rows")[0]["count"]) != "1" {
		t.Errorf("attack=: %d %v", code, body)
	}
	// The list shows the run and the firing.
	for _, d := range rulesOf(t, mustGet(t, env.testEnv, "/api/detections"), "detections") {
		if d["id"] == "account-discovery-from-a-shell" && (d["last_count"].(float64) != 1 || d["fired"].(float64) != 1 || d["last_run"] == nil) {
			t.Errorf("the list after the run: %v", d)
		}
	}
	// Run again: held by the hour's throttle per host, nothing new.
	_, body = call(t, env.admin, env.srv, "POST", "/api/saved/sigma-account-discovery-from-a-shell/run", "")
	if run := body["run"].(map[string]any); run["fired"] == true || run["held"].(float64) != 1 {
		t.Errorf("the second run: %v", run)
	}
	// A rule not yet imported is tested from its text.
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/test", fmt.Sprintf(`{"yaml":%s,"settings":{"index":"net"},"hours":1}`, jsonString(ruleFirewall)))
	if code != 200 || rulesOf(t, body, "results")[0]["count"].(float64) != 2 || !strings.HasPrefix(rulesOf(t, body, "results")[0]["query"].(string), "index=net ") {
		t.Errorf("a test of a text: %d %v", code, body)
	}
}

const corrDB = "logline_corr_test"

// TestCorrelationOnClickHouse imports a rule and a correlation rule over
// it ("five failed SSH passwords from one address within ten minutes"),
// puts failures from three addresses in a real ClickHouse, runs the
// correlation's saved search as the scheduler does and finds one alert
// for the one address that crossed the threshold, with its count, its
// window and the link to its events; a second run is held by the
// suppression window and counted.
func TestCorrelationOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+corrDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+corrDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(corrDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	fail := func(src string, ago time.Duration) map[string]any {
		at := now.Add(-ago).Format("2006-01-02 15:04:05.000")
		f := map[string]any{"app": "sshd", "action": "failure", "src": src, "user": "root"}
		return map[string]any{"_time": at, "_indextime": at, "index": "os", "host": "bastion", "source": "/var/log/auth.log", "sourcetype": "linux_secure",
			"_raw": "Failed password for root from " + src, "fields": f}
	}
	var rows []map[string]any
	// Six within four minutes: crosses.
	for i := 0; i < 6; i++ {
		rows = append(rows, fail("203.0.113.9", time.Duration(3*60+i*40)*time.Second))
	}
	// Five, but spread over twenty minutes: no window of ten holds five.
	for i := 0; i < 5; i++ {
		rows = append(rows, fail("198.51.100.4", time.Duration(3+i*5)*time.Minute))
	}
	// Two: no.
	rows = append(rows, fail("192.0.2.7", 4*time.Minute), fail("192.0.2.7", 5*time.Minute))
	if err := admin.Insert(ctx, "`"+corrDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	env := newDetectEnv(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		client, err := ch.Open(dsn, corrDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, corrDB
	})
	file := `title: Failed SSH password
name: failed_ssh_login
logsource: {product: linux, service: sshd}
detection:
  selection: {action: failure}
  condition: selection
level: low
`
	corr := `title: SSH password guessing
correlation:
  type: event_count
  rules: [failed_ssh_login]
  group-by: [src]
  timespan: 10m
  condition: {gte: 5}
level: high
`
	code, body := call(t, env.admin, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"enable":true,"rules":[{"yaml":%s},{"yaml":%s}]}`, jsonString(file), jsonString(corr)))
	if code != 200 {
		t.Fatalf("import: %d %v", code, body)
	}
	if res := rulesOf(t, body, "results"); res[1]["enabled"] != true {
		t.Fatalf("import results: %v", res)
	}
	// The test over the last hour: one group crossed.
	code, body = call(t, env.admin, env.srv, "POST", "/api/detections/test", `{"ids":["ssh-password-guessing"],"hours":1}`)
	if code != 200 || rulesOf(t, body, "results")[0]["count"].(float64) != 1 {
		t.Fatalf("test: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved/sigma-ssh-password-guessing/run", "")
	run, _ := body["run"].(map[string]any)
	if code != 200 || run["fired"] != true || run["count"].(float64) != 1 || run["error"] != nil ||
		!strings.HasPrefix(fmt.Sprint(run["message"]), "src=203.0.113.9: 6 matching events within 10m, ") {
		t.Fatalf("run: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/search",
		`{"query":"index=_alerts | table alert, src, event_count, window, window_start, window_end, correlation, group","earliest":"-1h"}`)
	if code != 200 {
		t.Fatalf("alerts: %d %v", code, body)
	}
	alerts := rulesOf(t, body, "rows")
	if len(alerts) != 1 || alerts[0]["src"] != "203.0.113.9" || fmt.Sprint(alerts[0]["event_count"]) != "6" || alerts[0]["window"] != "10m" ||
		alerts[0]["window_start"] == nil || alerts[0]["group"] != "src=203.0.113.9" {
		t.Fatalf("alerts: %v", alerts)
	}
	// The window starts ten minutes before the fifth failure, the first
	// at which five were within ten minutes: about 13m40s ago.
	// (ClickHouse's JSON column reads the RFC 3339 text as a time.)
	start, err := time.Parse("2006-01-02 15:04:05", strings.Replace(strings.TrimSuffix(fmt.Sprint(alerts[0]["window_start"]), "Z"), "T", " ", 1))
	if err != nil || start.After(now.Add(-10*time.Minute)) || start.Before(now.Add(-17*time.Minute)) {
		t.Errorf("window start %v (%v)", alerts[0]["window_start"], err)
	}
	// Again: held per address, and counted.
	_, body = call(t, env.admin, env.srv, "POST", "/api/saved/sigma-ssh-password-guessing/run", "")
	if run := body["run"].(map[string]any); run["fired"] == true || run["held"].(float64) != 1 || run["held_matches"].(float64) != 1 {
		t.Errorf("the second run: %v", run)
	}
}
