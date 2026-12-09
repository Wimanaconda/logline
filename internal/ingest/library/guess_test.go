// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package library

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// Each entry's own samples rank that entry first, or within a hair of
// another entry of the same shape (apache and nginx access both read the
// combined format), so a guess made from a format's typical lines lands
// on the format. The generic syslog entry's samples are other programs'
// lines, which their own entries may know better; it only has to be in
// sight.
func TestGuessOwnSamples(t *testing.T) {
	for _, e := range All() {
		if e.SampleEvents || len(e.Samples) == 0 {
			continue
		}
		got := Guess(e.Samples, nil)
		if len(got) == 0 {
			t.Errorf("%s: no candidate for its own samples", e.Name)
			continue
		}
		best := got[0].Score
		found := false
		for i, c := range got {
			if c.Score < best-0.02 && !(e.Name == "syslog" && i < 3) {
				break
			}
			if c.Name == e.Name {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: ranked below %s (%.2f): %+v", e.Name, got[0].Name, got[0].Score, got[0])
		}
	}
}

// A clean syslog line scores on its header's fields, not on the decoder
// alone (#456): the RFC 3164 example ranks linux_secure first by its su
// extraction, plain syslog next, and the syslog sourcetypes whose
// extractions know nothing of su trail both. An RFC 5424 line with every
// header part ranks syslog first. A line that is not syslog gets no
// syslog candidate and nothing that scores high.
func TestGuessSyslog(t *testing.T) {
	rank := func(lines ...string) map[string]Candidate {
		got := map[string]Candidate{}
		for _, c := range Guess(lines, nil) {
			got[c.Name] = c
		}
		return got
	}
	top := func(lines ...string) Candidate {
		got := Guess(lines, nil)
		if len(got) == 0 {
			t.Fatalf("no candidate for %q", lines)
		}
		return got[0]
	}

	su := "<34>Oct 11 22:14:15 mymachine su[12345]: 'su root' failed for lonvick on /dev/pts/8"
	keys, ok := syslogKeys(su)
	if !ok || !slices.Equal(keys, []string{"facility", "severity", "app", "pid", "message"}) {
		t.Errorf("3164 keys: %v %v", keys, ok)
	}
	got := rank(su)
	first := top(su)
	if first.Name != "linux_secure" || first.Matched != 1 || first.Score < 0.6 {
		t.Errorf("su line: first %+v", first)
	}
	sl := got["syslog"]
	if sl.Score < 0.45 || sl.Score >= first.Score || sl.Fields != 5 {
		t.Errorf("su line, syslog: %+v", sl)
	}
	for _, name := range []string{"pfsense:filterlog", "cron", "postfix", "haproxy:http"} {
		if c, ok := got[name]; ok && c.Score >= sl.Score-0.1 {
			t.Errorf("su line: %s (%.2f) too close to syslog (%.2f)", name, c.Score, sl.Score)
		}
	}

	// A program no entry knows: plain syslog first.
	if c := top("<14>Oct 11 22:14:15 web-03 myapp[811]: started worker 3"); c.Name != "syslog" {
		t.Errorf("unknown program: first %+v", c)
	}

	full := `<165>1 2026-11-05T14:22:01.204Z web-03 shop 4211 ID47 [exampleSDID@32473 order="4211" note="a \"quoted\] value"] order 4211 shipped`
	keys, ok = syslogKeys(full)
	sort.Strings(keys)
	if !ok || !slices.Equal(keys, []string{"app", "facility", "message", "msgid", "pid", "severity", "structured_data"}) {
		t.Errorf("5424 keys: %v %v", keys, ok)
	}
	if c := top(full); c.Name != "syslog" || c.Fields != 7 || c.Score < 0.5 {
		t.Errorf("5424 line: first %+v", c)
	}
	// Nil parts give no field; an unreadable rest of the header still
	// decodes with the priority's fields.
	keys, _ = syslogKeys("<13>1 2026-11-05T14:22:01Z host - - - - just text")
	sort.Strings(keys)
	if !slices.Equal(keys, []string{"facility", "message", "severity"}) {
		t.Errorf("5424 with nil parts: %v", keys)
	}
	if keys, ok = syslogKeys("<13>1 2026-11-05T14:22:01Z"); !ok || !slices.Equal(keys, []string{"facility", "severity"}) {
		t.Errorf("5424 header cut short: %v %v", keys, ok)
	}

	for _, line := range []string{
		`{"time":"2026-11-05T14:22:01Z","level":"info","msg":"listening","port":8080}`,
		"2026-11-05 14:22:01,204 INFO [main] org.example.App - started in 2.1s",
		`203.0.113.9 - - [05/Nov/2026:14:22:01 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.5.0"`,
	} {
		for _, c := range Guess([]string{line}, nil) {
			if c.Name == "syslog" || c.Name == "linux_secure" {
				t.Errorf("%q: syslog candidate %+v", line, c)
			}
		}
	}
	for _, c := range Guess([]string{"the quick brown fox jumps over the lazy dog at 14:22:01"}, nil) {
		if c.Score >= 0.3 {
			t.Errorf("prose scores high: %+v", c)
		}
	}
}

// The host's own sourcetypes come first and cover the entries they were
// imported from; the shape decoders say less than the fields inside; a
// decoder that takes no line rules its sourcetype out; blank input has
// no candidates.
func TestGuess(t *testing.T) {
	sshd := []string{
		"<38>Nov  5 14:22:01 bastion sshd[4242]: Failed password for invalid user admin from 203.0.113.9 port 50522 ssh2",
		"<38>Nov  5 14:22:03 bastion sshd[4242]: Accepted publickey for alice from 198.51.100.4 port 51022 ssh2: ED25519 SHA256:abc",
	}
	got := Guess(sshd, nil)
	if len(got) == 0 || got[0].Name != "linux_secure" || !got[0].Library {
		t.Fatalf("sshd lines: %+v", got)
	}
	var syslog *Candidate
	for i := range got {
		if got[i].Name == "syslog" {
			syslog = &got[i]
		}
	}
	if syslog == nil || syslog.Score >= got[0].Score {
		t.Errorf("plain syslog should trail linux_secure: %+v", syslog)
	}
	for _, c := range got {
		if c.Name == "nginx:access" || c.Name == "docker:json" {
			t.Errorf("%s should not be a candidate for syslog lines: %+v", c.Name, c)
		}
	}
	if !strings.Contains(got[0].Why, "syslog decoder takes 2 of 2") || got[0].Fields == 0 {
		t.Errorf("why: %+v", got[0])
	}

	// Imported as a copy under another name: the copy is the candidate,
	// the entry is not listed twice.
	copyOf, _ := Get("linux_secure")
	own := copyOf.Copy()
	own.Name = "secure_copy"
	got = Guess(sshd, []ingest.Sourcetype{own})
	if got[0].Name != "secure_copy" || got[0].Library || got[0].Title != copyOf.Title {
		t.Errorf("own copy: %+v", got[0])
	}
	for _, c := range got {
		if c.Name == "linux_secure" {
			t.Errorf("the imported entry is still listed: %+v", c)
		}
	}

	// JSON lines: docker's fields rank docker over the other JSON entries.
	docker := []string{`{"log":"hello\n","stream":"stdout","time":"2026-11-05T14:22:01.123456789Z"}`}
	got = Guess(docker, nil)
	if len(got) == 0 || got[0].Name != "docker:json" {
		t.Errorf("docker line: %+v", got)
	}
	for _, c := range got {
		if c.Name == "syslog" || c.Name == "linux_secure" {
			t.Errorf("%s accepted a JSON line", c.Name)
		}
	}

	// A format entry whose decoder takes the shape but none of whose
	// fields appear trails the generic sourcetype of that shape: XML
	// attributes are key=value pairs, not a firewall's log, and the
	// document is XML first.
	got = Guess([]string{`<Event xmlns="http://example.com/ns"><System><Provider Name="Example"/><EventID>4625</EventID></System></Event>`}, ingest.Builtins())
	if len(got) < 2 || got[0].Name != "xml" || got[1].Name != "kv" {
		t.Errorf("xml line: %+v", got)
	}
	for _, c := range got {
		if c.Library && c.Fields == 0 && c.Score >= got[1].Score {
			t.Errorf("an entry none of whose fields appear ranks with kv: %+v", c)
		}
	}

	if got := Guess([]string{"", "  ", "\r"}, nil); got != nil {
		t.Errorf("blank input: %+v", got)
	}
	// A regex decoder that matches nothing is out even when the line is
	// otherwise fine, and nothing at all fits a line of prose.
	for _, c := range Guess([]string{"the quick brown fox"}, nil) {
		if c.Score >= 0.2 {
			t.Errorf("prose: %+v", c)
		}
	}
	// An application's own timestamped line is not syslog: no header.
	for _, c := range Guess([]string{"2026-11-05T14:22:01Z WARN login failed for bob"}, nil) {
		if c.Name == "syslog" {
			t.Errorf("a bare timestamp passed for a syslog header: %+v", c)
		}
	}
}

// first returns the name of the best candidate for the lines on a host
// with the built-in sourcetypes, and the candidates by name.
func first(t *testing.T, lines ...string) (string, map[string]Candidate) {
	t.Helper()
	got := Guess(lines, ingest.Builtins())
	if len(got) == 0 {
		t.Fatalf("no candidate for %q", lines)
	}
	byName := map[string]Candidate{}
	for _, c := range got {
		byName[c.Name] = c
	}
	return got[0].Name, byName
}

// The shape decoders (JSON, key=value) take any line of their shape, so a
// format entry of that shape needs a key of its own before it outranks
// the generic sourcetype; keys every format has (time, level, msg) are
// not one (round 1's spot check).
func TestGuessGenericShapes(t *testing.T) {
	for _, line := range []string{
		`time=2026-11-05T14:22:01Z level=info msg="request served" method=GET path=/api/v1/users status=200 duration=12ms`,
		`ts=2026-11-05T14:22:01.123Z caller=main.go:42 level=warn msg="slow query" query_id=88 elapsed=2.3s`,
	} {
		name, all := first(t, line)
		if name != "kv" {
			t.Errorf("logfmt %q: first %s", line, name)
		}
		if _, ok := all["fortinet:fortigate"]; ok {
			t.Errorf("logfmt %q: fortinet is a candidate: %+v", line, all["fortinet:fortigate"])
		}
	}
	// FortiOS's own keys still win it its own lines.
	if name, _ := first(t, `date=2026-11-05 time=14:22:01 devname="FGT60F" devid="FGT60FTK1234" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.0.1.5 srcport=51234 srcintf="internal" dstip=203.0.113.9 dstport=443 dstintf="wan1" action="accept" policyid=1 sentbyte=1200 rcvdbyte=5400`); name != "fortinet:fortigate" {
		t.Errorf("fortigate line: first %s", name)
	}
	for _, line := range []string{
		`{"timestamp":"2026-11-05T14:22:01Z","level":"info","message":"user logged in","user":"bob","duration_ms":42}`,
		`{"time":"2026-11-05T14:22:01Z","level":"INFO","msg":"listening","addr":":8080"}`,
		`{"ts":"2026-11-05T14:22:01Z","service":"billing","event":"invoice.created","amount":12.5}`,
	} {
		name, all := first(t, line)
		if name != "json" {
			t.Errorf("generic JSON %q: first %s", line, name)
		}
		if _, ok := all["node:json"]; ok {
			t.Errorf("generic JSON %q: node:json is a candidate", line)
		}
	}
	// A pino-http line has pino's own keys: node:json.
	if name, _ := first(t, `{"level":30,"time":1762352521000,"pid":4211,"hostname":"web-3","req":{"id":1,"method":"GET","url":"/"},"res":{"statusCode":200},"responseTime":4,"msg":"request completed"}`); name != "node:json" {
		t.Errorf("pino-http line: first %s", name)
	}
}

// CSV, XML, LEEF and Winlogbeat's JSON each have a sourcetype that wins
// their lines.
func TestGuessFormats(t *testing.T) {
	for _, c := range []struct {
		want  string
		lines []string
	}{
		{"csv", []string{"2026-11-05T14:22:01Z,web-03,GET,/index.html,200,512", `2026-11-05T14:22:02Z,web-03,POST,"/login,form",302,0`}},
		{"xml", []string{`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><Computer>DC01</Computer></System><EventData><Data Name="TargetUserName">bob</Data></EventData></Event>`}},
		{"leef", []string{"LEEF:1.0|ExampleCo|MailGuard|4.2|MSG_QUARANTINED|src=192.0.2.10\tdst=198.51.100.25\tsev=5"}},
		{"leef", []string{"<13>Nov  5 14:22:01 fw-edge-1 LEEF:2.0|ExampleCo|EdgeGuard|3.2|DENY|^|src=203.0.113.9^dst=10.0.1.5^dstPort=53"}},
		{"windows:event:winlogbeat", []string{`{"@timestamp":"2026-11-05T14:22:01.000Z","agent":{"type":"winlogbeat","version":"8.11.0"},"event":{"code":"4625","provider":"Microsoft-Windows-Security-Auditing","action":"logon-failed","outcome":"failure"},"winlog":{"channel":"Security","event_id":"4625","provider_name":"Microsoft-Windows-Security-Auditing","computer_name":"DC01","record_id":"123456","event_data":{"TargetUserName":"administrator","IpAddress":"203.0.113.40"}},"host":{"name":"DC01"},"log":{"level":"information"},"message":"An account failed to log on."}`}},
	} {
		if name, all := first(t, c.lines...); name != c.want {
			t.Errorf("%q: first %s (%+v), want %s", c.lines, name, all[name], c.want)
		}
	}
	// Prose with a comma or two is no CSV, JSON is no CSV whatever commas
	// it has, and a syslog priority is no XML.
	for _, line := range []string{"well, that is that", `{"a":1,"b":2,"c":3}`, "<13>Nov  5 14:22:01 host app[1]: <b>bold</b>"} {
		for _, c := range Guess([]string{line}, ingest.Builtins()) {
			if c.Name == "csv" || c.Name == "xml" {
				t.Errorf("%q: %s is a candidate", line, c.Name)
			}
		}
	}
	// An XML fragment, two documents or a broken one are not XML.
	for _, line := range []string{"<a>1</a><b>2</b>", "<a><b>1</a>", "<a>"} {
		if _, ok := xmlFields(line); ok {
			t.Errorf("%q taken for XML", line)
		}
	}
}

// The preview is what the decoder and the extractions read, each field
// once with its first value, the syslog priority in parse_syslog's words.
func TestGuessPreview(t *testing.T) {
	got := Guess([]string{
		"<34>Oct 11 22:14:15 mymachine su[12345]: 'su root' failed for lonvick on /dev/pts/8",
		"<34>Oct 11 22:14:16 mymachine su[12346]: 'su root' failed for lonvick on /dev/pts/9",
	}, ingest.Builtins())
	if len(got) == 0 || got[0].Name != "linux_secure" {
		t.Fatalf("su lines: %+v", got)
	}
	want := map[string]string{"facility": "auth", "severity": "crit", "app": "su", "pid": "12345", "su_target": "root", "su_by": "lonvick", "tty": "/dev/pts/8"}
	have := map[string]string{}
	for _, f := range got[0].Preview {
		if _, dup := have[f.Name]; dup {
			t.Errorf("%s twice in the preview", f.Name)
		}
		have[f.Name] = f.Value
	}
	for k, v := range want {
		if have[k] != v {
			t.Errorf("preview %s = %q, want %q (%+v)", k, have[k], v, got[0].Preview)
		}
	}
	// Long values are cut at a character's edge, and the preview is short.
	long := `{"devid":"` + strings.Repeat("é", 200) + `"}`
	for _, c := range Guess([]string{long}, ingest.Builtins()) {
		for _, f := range c.Preview {
			if len(f.Value) > previewValueMax+3 || !utf8.ValidString(f.Value) {
				t.Errorf("%s: value not cut cleanly: %d bytes", f.Name, len(f.Value))
			}
		}
	}
	var keys []string
	for i := range 40 {
		keys = append(keys, fmt.Sprintf(`"k%d":%d`, i, i))
	}
	for _, c := range Guess([]string{"{" + strings.Join(keys, ",") + "}"}, ingest.Builtins()) {
		if len(c.Preview) > previewMax {
			t.Errorf("%s: %d fields in the preview", c.Name, len(c.Preview))
		}
	}
	// CEF shows its header under parse_cef's names.
	cef, _ := first(t, "CEF:0|Example|Gateway|1.0|100|Login failed|5|src=203.0.113.9 suser=bob")
	if cef != "cef" {
		t.Fatalf("cef line: first %s", cef)
	}
	for _, c := range Guess([]string{"CEF:0|Example|Gateway|1.0|100|Login failed|5|src=203.0.113.9 suser=bob"}, ingest.Builtins()) {
		if c.Name == "cef" && (len(c.Preview) < 8 || c.Preview[0] != (Field{"deviceVendor", "Example"}) || c.Preview[7] != (Field{"suser", "bob"})) {
			t.Errorf("cef preview: %+v", c.Preview)
		}
	}
}
