// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"strings"
	"testing"
)

// The sample lines below are written for these tests.

var sshdLines = []string{
	"Nov  5 14:22:09 web-01 sshd[1240]: Accepted password for alice from 10.0.0.5 port 51234 ssh2",
	"Nov  5 14:23:11 web-01 sshd[1251]: Accepted publickey for bob from 10.0.0.17 port 40022 ssh2",
	"Nov  5 14:25:40 web-02 sshd[988]: Failed password for invalid user admin from 203.0.113.9 port 61000 ssh2",
	"Nov  5 14:26:02 web-02 sshd[990]: Failed password for root from 198.51.100.23 port 55100 ssh2",
	"Nov  5 14:27:13 web-01 CRON[2001]: pam_unix(cron:session): session opened for user root by (uid=0)",
	"Nov  5 14:28:40 web-03 sshd[1302]: Accepted password for carol.smith from 192.0.2.44 port 50111 ssh2",
}

var accessLines = []string{
	`10.1.2.3 - frank [10/Oct/2026:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326 "http://www.example.com/start.html" "Mozilla/5.0 (X11; Linux x86_64)"`,
	`192.0.2.10 - - [10/Oct/2026:13:55:40 -0700] "POST /api/login HTTP/1.1" 401 112 "-" "curl/8.4.0"`,
	`198.51.100.7 - jane [10/Oct/2026:13:56:01 -0700] "GET /images/logo.png HTTP/2.0" 304 0 "https://www.example.com/" "Mozilla/5.0 (Macintosh)"`,
	`203.0.113.50 - - [10/Oct/2026:13:57:12 -0700] "DELETE /api/items/42 HTTP/1.1" 204 0 "-" "python-requests/2.32"`,
}

var kvLines = []string{
	`ts=2026-11-17T10:00:00Z level=info user=alice action=login src_ip=10.0.0.5 duration_ms=42`,
	`ts=2026-11-17T10:00:03Z level=warn user=bob action=login src_ip=10.0.0.9 duration_ms=1300 reason="too slow"`,
	`ts=2026-11-17T10:00:07Z level=error user=svc-backup action=upload src_ip=172.16.4.2 duration_ms=95`,
	`ts=2026-11-17T10:00:09Z level=info action=logout user=alice src_ip=10.0.0.5`,
}

var jsonTextLines = []string{
	`2026-11-17 10:00:01 INFO audit payload={"user":"alice","id":42,"ok":true}`,
	`2026-11-17 10:00:02 INFO audit payload={"user":"bob","id":43,"ok":false}`,
	`2026-11-17 10:00:05 WARN audit payload={"user":"svc.deploy","id":7,"ok":true}`,
}

var windowsLines = []string{
	"EventCode=4625 LogName=Security ComputerName=WS-0117.corp.example Message=An account failed to log on. Account Name: jdoe Account Domain: CORP Failure Reason: Unknown user name or bad password. Source Network Address: 10.20.30.40",
	"EventCode=4625 LogName=Security ComputerName=WS-0042.corp.example Message=An account failed to log on. Account Name: asmith Account Domain: CORP Failure Reason: Account locked out. Source Network Address: 10.20.30.77",
	"EventCode=4624 LogName=Security ComputerName=WS-0042.corp.example Message=An account was successfully logged on. Account Name: asmith Account Domain: CORP Logon Type: 10 Source Network Address: 10.20.30.77",
}

// span finds value in sample i, as an example.
func span(t *testing.T, samples []string, i int, value string) Example {
	t.Helper()
	k := strings.Index(samples[i], value)
	if k < 0 {
		t.Fatalf("%q is not in sample %d", value, i)
	}
	return Example{Event: i, Start: k, End: k + len(value)}
}

// extractAll runs a regex over every sample and returns field -> values,
// "" where the event did not match.
func extractAll(t *testing.T, re string, samples []string) map[string][]string {
	t.Helper()
	c, err := Compile(re)
	if err != nil {
		t.Fatalf("%s: %v", re, err)
	}
	out := map[string][]string{}
	for _, s := range samples {
		m := c.FindStringSubmatch(s)
		for i, n := range c.SubexpNames() {
			if n == "" {
				continue
			}
			v := ""
			if m != nil {
				v = m[i]
			}
			out[n] = append(out[n], v)
		}
	}
	return out
}

func best(t *testing.T, req GenerateRequest) *GenerateResult {
	t.Helper()
	res, err := Generate(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Alternatives) == 0 || !res.Alternatives[0].Best {
		t.Fatalf("no best alternative: %+v", res)
	}
	for _, a := range res.Alternatives {
		t.Logf("%-70s %+v %s", a.Regex, a.Score, a.How)
	}
	return res
}

func eq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

func TestGenerateSyslogUserAndSource(t *testing.T) {
	res := best(t, GenerateRequest{Samples: sshdLines, Fields: []FieldExamples{
		{Name: "src", Examples: []Example{span(t, sshdLines, 0, "10.0.0.5")}},
		{Name: "user", Examples: []Example{span(t, sshdLines, 0, "alice")}},
	}})
	if strings.Join(res.Order, ",") != "user,src" {
		t.Errorf("order %v: the fields come in the order they appear", res.Order)
	}
	top := res.Alternatives[0]
	if top.Score.Violations != 0 || top.Score.Examples != 2 {
		t.Fatalf("best %+v", top)
	}
	got := extractAll(t, top.Regex, sshdLines)
	// The third line ("for invalid user admin from") is missed rather
	// than guessed at: a space alone is no anchor. An example of it
	// teaches the rest (TestGenerateTwoLayouts).
	eq(t, "user", got["user"], []string{"alice", "bob", "", "root", "", "carol.smith"})
	eq(t, "src", got["src"], []string{"10.0.0.5", "10.0.0.17", "", "198.51.100.23", "", "192.0.2.44"})
}

func TestGenerateTwoLayouts(t *testing.T) {
	res := best(t, GenerateRequest{Samples: sshdLines, Fields: []FieldExamples{
		{Name: "user", Examples: []Example{span(t, sshdLines, 0, "alice"), span(t, sshdLines, 2, "admin")}},
	}})
	top := res.Alternatives[0]
	if top.Score.Violations != 0 {
		t.Fatalf("best %+v", top)
	}
	got := extractAll(t, top.Regex, sshdLines)["user"]
	if got[0] != "alice" || got[2] != "admin" || got[1] != "bob" {
		t.Errorf("%q from %s", got, top.Regex)
	}
	// The two layouts' own words before the value become a choice.
	if !strings.Contains(top.Regex, "(?:for|user)") {
		t.Errorf("no choice of the words before: %s", top.Regex)
	}
}

func TestGenerateLearnsFromCounterExamples(t *testing.T) {
	// One example: the best regex takes "invalid" for the user in the
	// third line. Marking that value wrong, and the cron line as one
	// that must not match, gives a regex that does neither.
	base := []FieldExamples{{Name: "user", Examples: []Example{span(t, sshdLines, 0, "alice")}}}
	res := best(t, GenerateRequest{Samples: sshdLines, Fields: base})
	first := extractAll(t, res.Alternatives[0].Regex, sshdLines)["user"]
	if first[0] != "alice" || first[1] != "bob" {
		t.Fatalf("first try %q", first)
	}
	fields := []FieldExamples{{Name: "user",
		Examples: []Example{span(t, sshdLines, 0, "alice")},
		Wrong:    []Example{span(t, sshdLines, 2, "invalid")}}}
	res = best(t, GenerateRequest{Samples: sshdLines, Fields: fields, Negatives: []int{4}})
	top := res.Alternatives[0]
	if top.Score.Violations != 0 {
		t.Fatalf("violations left: %+v", top)
	}
	got := extractAll(t, top.Regex, sshdLines)["user"]
	if got[2] == "invalid" || got[4] != "" {
		t.Errorf("counter-examples not learned: %q from %s", got, top.Regex)
	}
	if got[0] != "alice" || got[1] != "bob" || got[3] != "root" {
		t.Errorf("lost the good values: %q from %s", got, top.Regex)
	}
}

func TestGenerateTwoExamplesGeneralize(t *testing.T) {
	// Two examples of different shapes: a plain name and a dotted one.
	res := best(t, GenerateRequest{Samples: sshdLines, Fields: []FieldExamples{
		{Name: "user", Examples: []Example{span(t, sshdLines, 0, "alice"), span(t, sshdLines, 5, "carol.smith")}},
	}})
	top := res.Alternatives[0]
	if top.Score.Examples != 2 || top.Score.Violations != 0 {
		t.Fatalf("best %+v", top)
	}
	got := extractAll(t, top.Regex, sshdLines)["user"]
	if got[5] != "carol.smith" || got[1] != "bob" {
		t.Errorf("%q from %s", got, top.Regex)
	}
}

func TestGenerateAccessLog(t *testing.T) {
	res := best(t, GenerateRequest{Samples: accessLines, Fields: []FieldExamples{
		{Name: "method", Examples: []Example{span(t, accessLines, 0, "GET")}},
		{Name: "uri_path", Examples: []Example{span(t, accessLines, 0, "/index.html")}},
		{Name: "status", Examples: []Example{span(t, accessLines, 0, "200")}},
		{Name: "bytes", Examples: []Example{span(t, accessLines, 0, "2326")}},
	}})
	top := res.Alternatives[0]
	if top.Score.Violations != 0 {
		t.Fatalf("best %+v", top)
	}
	got := extractAll(t, top.Regex, accessLines)
	eq(t, "method", got["method"], []string{"GET", "POST", "GET", "DELETE"})
	eq(t, "uri_path", got["uri_path"], []string{"/index.html", "/api/login", "/images/logo.png", "/api/items/42"})
	eq(t, "status", got["status"], []string{"200", "401", "304", "204"})
	eq(t, "bytes", got["bytes"], []string{"2326", "112", "0", "0"})
}

func TestGenerateDoesNotAnchorFarOff(t *testing.T) {
	// One example: the user name "frank" well before the path must not
	// become the anchor.
	res := best(t, GenerateRequest{Samples: accessLines, Fields: []FieldExamples{
		{Name: "uri_path", Examples: []Example{span(t, accessLines, 0, "/index.html")}},
	}})
	got := extractAll(t, res.Alternatives[0].Regex, accessLines)
	eq(t, "uri_path", got["uri_path"], []string{"/index.html", "/api/login", "/images/logo.png", "/api/items/42"})
}

func TestGenerateAccessLogUserAgent(t *testing.T) {
	// A value with spaces, in quotes at the end of the line.
	ua := "Mozilla/5.0 (X11; Linux x86_64)"
	res := best(t, GenerateRequest{Samples: accessLines, Fields: []FieldExamples{
		{Name: "http_user_agent", Examples: []Example{span(t, accessLines, 0, ua)}},
	}})
	got := extractAll(t, res.Alternatives[0].Regex, accessLines)
	eq(t, "agent", got["http_user_agent"], []string{ua, "curl/8.4.0", "Mozilla/5.0 (Macintosh)", "python-requests/2.32"})
}

func TestGenerateKeyValueText(t *testing.T) {
	res := best(t, GenerateRequest{Samples: kvLines, Fields: []FieldExamples{
		{Name: "duration_ms", Examples: []Example{span(t, kvLines, 0, "42")}},
	}})
	got := extractAll(t, res.Alternatives[0].Regex, kvLines)
	eq(t, "duration", got["duration_ms"], []string{"42", "1300", "95", ""})
	// A value in quotes with a space in it.
	res = best(t, GenerateRequest{Samples: kvLines, Fields: []FieldExamples{
		{Name: "why", Examples: []Example{span(t, kvLines, 1, "too slow")}},
	}})
	got = extractAll(t, res.Alternatives[0].Regex, kvLines)
	eq(t, "reason", got["why"], []string{"", "too slow", "", ""})
}

func TestGenerateJSONInText(t *testing.T) {
	res := best(t, GenerateRequest{Samples: jsonTextLines, Fields: []FieldExamples{
		{Name: "account", Examples: []Example{span(t, jsonTextLines, 0, "alice")}},
		{Name: "rid", Examples: []Example{span(t, jsonTextLines, 0, "42")}},
	}})
	got := extractAll(t, res.Alternatives[0].Regex, jsonTextLines)
	eq(t, "account", got["account"], []string{"alice", "bob", "svc.deploy"})
	eq(t, "rid", got["rid"], []string{"42", "43", "7"})
}

func TestGenerateWindowsStyle(t *testing.T) {
	res := best(t, GenerateRequest{Samples: windowsLines, Fields: []FieldExamples{
		{Name: "account", Examples: []Example{span(t, windowsLines, 0, "jdoe")}},
		{Name: "src_ip", Examples: []Example{span(t, windowsLines, 0, "10.20.30.40")}},
	}})
	got := extractAll(t, res.Alternatives[0].Regex, windowsLines)
	eq(t, "account", got["account"], []string{"jdoe", "asmith", "asmith"})
	eq(t, "src_ip", got["src_ip"], []string{"10.20.30.40", "10.20.30.77", "10.20.30.77"})
}

func TestGenerateValueAtStart(t *testing.T) {
	res := best(t, GenerateRequest{Samples: accessLines, Fields: []FieldExamples{
		{Name: "clientip", Examples: []Example{span(t, accessLines, 0, "10.1.2.3")}},
	}})
	top := res.Alternatives[0]
	if !strings.HasPrefix(top.Regex, "^") {
		t.Errorf("a value at the start anchors there: %s", top.Regex)
	}
	got := extractAll(t, top.Regex, accessLines)
	eq(t, "clientip", got["clientip"], []string{"10.1.2.3", "192.0.2.10", "198.51.100.7", "203.0.113.50"})
}

func TestGenerateRanksAlternatives(t *testing.T) {
	res := best(t, GenerateRequest{Samples: sshdLines, Fields: []FieldExamples{
		{Name: "port", Examples: []Example{span(t, sshdLines, 0, "51234")}},
	}})
	if len(res.Alternatives) < 2 {
		t.Fatalf("one alternative: %+v", res.Alternatives)
	}
	for i := 1; i < len(res.Alternatives); i++ {
		if better(res.Alternatives[i], res.Alternatives[i-1]) {
			t.Errorf("not ranked: %d before %d", i-1, i)
		}
	}
	got := extractAll(t, res.Alternatives[0].Regex, sshdLines)["port"]
	eq(t, "port", got, []string{"51234", "40022", "61000", "55100", "", "50111"})
}

func TestGenerateRefuses(t *testing.T) {
	cases := []GenerateRequest{
		{Samples: nil, Fields: []FieldExamples{{Name: "a", Examples: []Example{{0, 0, 1}}}}},
		{Samples: []string{"abc"}},
		{Samples: []string{"abc"}, Fields: []FieldExamples{{Name: "host", Examples: []Example{{0, 0, 1}}}}},
		{Samples: []string{"abc"}, Fields: []FieldExamples{{Name: "a"}}},
		{Samples: []string{"abc"}, Fields: []FieldExamples{{Name: "a", Examples: []Example{{0, 2, 9}}}}},
		{Samples: []string{"abc"}, Fields: []FieldExamples{{Name: "a", Examples: []Example{{0, 0, 2}}}, {Name: "b", Examples: []Example{{0, 1, 3}}}}},
		{Samples: []string{"abc"}, Fields: []FieldExamples{{Name: "a", Examples: []Example{{0, 0, 1}}}, {Name: "a", Examples: []Example{{0, 2, 3}}}}},
		{Samples: []string{"abc"}, Fields: []FieldExamples{{Name: "a", Examples: []Example{{0, 0, 1}}}}, Negatives: []int{3}},
	}
	for i, c := range cases {
		if _, err := Generate(c); err == nil {
			t.Errorf("case %d: no error", i)
		}
	}
}

func TestTokenize(t *testing.T) {
	var got []string
	for _, tk := range tokenize("sshd[1240]: for alice_2 from 10.0.0.5") {
		got = append(got, string(tk.kind)+":"+tk.text)
	}
	want := "a:sshd p:[ d:1240 p:] p:: s:  a:for s:  w:alice_2 s:  a:from s:  d:10 p:. d:0 p:. d:0 p:. d:5"
	if strings.Join(got, " ") != want {
		t.Errorf("tokens\n got %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestClasses(t *testing.T) {
	for _, c := range []struct {
		vals  []string
		typed string
		learn string
	}{
		{[]string{"10.0.0.5", "192.168.1.200"}, `\d{1,3}(?:\.\d{1,3}){3}`, `[\w.]+`},
		{[]string{"42", "1300"}, `\d+`, `\d+`},
		{[]string{"-1.5", "20"}, `-?\d+(?:\.\d+)?`, `[\w\-.]+`},
		{[]string{"7c9e6679-7425-40de-944b-e07fc1f90ae7"}, `[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}`, `[\w\-.]+`},
		{[]string{"alice", "carol.smith"}, ``, `[\w\-.]+`},
		{[]string{"too slow"}, ``, `[\w \-.]+`},
		{[]string{"00:1a:2b:3c:4d:5e"}, `[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}`, `[\w\-.:]+`},
		{[]string{"/var/log/x.log"}, ``, `[\w\-./]+`},
	} {
		if got := typedClass(c.vals); got != c.typed {
			t.Errorf("typed %q = %s, want %s", c.vals, got, c.typed)
		}
		if got := learnedClass(c.vals); got != c.learn {
			t.Errorf("learned %q = %s, want %s", c.vals, got, c.learn)
		}
	}
}
