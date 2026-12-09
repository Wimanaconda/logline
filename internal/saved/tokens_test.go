// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/notify"
)

func envOf(row map[string]any) tokenEnv {
	return tokenEnv{p: Payload{Alert: "locked", Title: "Accounts locked", Severity: "high", Count: 3, Host: "host1", Message: "3 results",
		FiredAt: time.Date(2026, 11, 19, 8, 30, 0, 0, time.UTC), Group: map[string]any{"host": "web-1"}, Items: []ItemRef{{ID: 1042, Link: "https://l.example/#inbox/1042"}}}, row: row}
}

// The token forms: namespaced, short, the alert's own, a fallback, and
// dollar signs that are text.
func TestTemplateRendering(t *testing.T) {
	e := envOf(map[string]any{"email": "alice@example.com", "user": "alice", "count": 7, "empty": "", "tags": []any{"a", "b"}})
	cases := []struct{ in, want string }{
		{"$result.email$", "alice@example.com"},
		{"$email$", "alice@example.com"},
		{"Hi $user$, $result.count$ locks", "Hi alice, 7 locks"},
		{"$alert.title$ ($alert.severity$, $alert.count$) at $alert.time$", "Accounts locked (high, 3) at 2026-11-19T08:30:00Z"},
		{"$alert.group$ $alert.item$ $alert.item_link$", "host=web-1 #1042 https://l.example/#inbox/1042"},
		{"$result.missing|nobody$ / $result.empty|blank$ / [$result.missing$]", "nobody / blank / []"},
		{"$result.tags$", "a, b"},
		{"costs $5 to $10, $$email$$ and $ alone", "costs $5 to $10, $email$ and $ alone"},
		{"$not a token$", "$not a token$"},
		{"$alert.$", ""},
	}
	for _, c := range cases {
		if c.in == "$alert.$" {
			if _, err := checkTemplate(c.in, "x"); err == nil {
				t.Errorf("%q: an empty alert name passed the check", c.in)
			}
			continue
		}
		got, _ := parseTemplate(c.in).render(e, encText, ", ")
		if got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
	_, missing := parseTemplate("$a$ $b|x$ $c$").render(e, encText, ", ")
	if !slices.Equal(missing, []string{"$a$", "$c$"}) {
		t.Errorf("missing: %v", missing)
	}
	if _, err := checkTemplate("$alert.nope$", "the subject"); err == nil || !strings.Contains(err.Error(), "not one of the alert's values") {
		t.Errorf("an unknown alert value: %v", err)
	}
}

// A value never adds a mail header: the subject keeps to one line, an
// address with a line break or a list is refused, and the message on
// the wire has no header the value tried to add.
func TestHeaderInjection(t *testing.T) {
	evil := "x\r\nBcc: thief@evil.example\r\nX-Injected: 1"
	e := envOf(map[string]any{"user": evil, "email": "alice@example.com\r\nBcc: thief@evil.example", "list": "a@example.com, b@example.com"})
	subj, _ := parseTemplate("Locked: $result.user$").render(e, encLine, ", ")
	if strings.ContainsAny(subj, "\r\n") {
		t.Fatalf("the subject kept a line break: %q", subj)
	}
	msg := notify.MessageCc("logline@example.com", []string{"alice@example.com"}, []string{"bob@example.com"}, subj, "body", time.Unix(0, 0))
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(line, "Bcc:") || strings.HasPrefix(line, "X-Injected") {
			t.Errorf("a value made a header: %q in\n%s", line, head)
		}
	}
	if !strings.Contains(head, "\r\nCc: bob@example.com\r\n") {
		t.Errorf("no Cc header: %s", head)
	}
	for _, tmpl := range []string{"$result.email$", "$result.list$", "$result.user$@example.com"} {
		addrs, empty, problem := parseTemplate(tmpl).recipients(e)
		if problem == "" || empty || len(addrs) > 0 {
			t.Errorf("%s: %v %v %q", tmpl, addrs, empty, problem)
		}
	}
	if err := notify.SendCc(t.Context(), notify.MailSettings{Host: "127.0.0.1", Port: 1, From: "a@example.com"}, []string{"a@example.com\r\nRCPT TO:<x@y>"}, nil, "s", "b"); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Errorf("the sender took a recipient with a line break: %v", err)
	}
}

// Recipients: one address per value; a multivalue field is several
// recipients (D390-4); a composed address takes a plain word only; a
// display name is dropped for the bare address.
func TestRecipients(t *testing.T) {
	e := envOf(map[string]any{"email": "alice@example.com", "emails": []any{"a@example.com", "b@example.org"}, "user": "carol",
		"named": `"Dave D" <dave@example.com>`, "evil": "eve@example.com>", "bad": []any{"a@example.com", "nope"}})
	cases := []struct {
		tmpl  string
		want  []string
		empty bool
		bad   bool
	}{
		{"ops@example.com", []string{"ops@example.com"}, false, false},
		{"$result.email$", []string{"alice@example.com"}, false, false},
		{"$emails$", []string{"a@example.com", "b@example.org"}, false, false},
		{"$result.user$@example.com", []string{"carol@example.com"}, false, false},
		{"$result.named$", []string{"dave@example.com"}, false, false},
		{"$result.missing$", nil, true, false},
		{"$result.missing|fallback@example.com$", []string{"fallback@example.com"}, false, false},
		{"$result.evil$", nil, false, true},
		{"$result.emails$@example.com", nil, false, true},
		{"$result.bad$", nil, false, true},
		{"$result.named$x", nil, false, true},
	}
	for _, c := range cases {
		addrs, empty, problem := parseTemplate(c.tmpl).recipients(e)
		if !slices.Equal(addrs, c.want) || empty != c.empty || (problem != "") != c.bad {
			t.Errorf("%s: %v empty=%v problem=%q", c.tmpl, addrs, empty, problem)
		}
	}
	if !domainAllowed("x@mail.example.com", []string{"example.com"}) || !domainAllowed("x@Example.COM", []string{"example.com"}) || domainAllowed("x@evil-example.com", []string{"example.com"}) || domainAllowed("x@example.com.evil.io", []string{"example.com"}) {
		t.Error("the allowed domains")
	}
	// A list in one entry of the editor, or two tokens in one, is refused
	// on save.
	if _, err := checkRecipients([]string{"$result.a$, $result.b$"}, "recipient"); err == nil {
		t.Error("two addresses in one entry passed")
	}
	if _, err := checkRecipients([]string{"$result.email$", "ops@example.com"}, "recipient"); err != nil {
		t.Errorf("tokens and an address: %v", err)
	}
}

// A webhook's tokens are URL-encoded into its query and cannot move it:
// the host and path stay, a token before the ? is refused on save.
func TestURLTokens(t *testing.T) {
	raw := "https://hooks.example.com/t/SECRET?user=$result.user$&src=$result.src$&k=fixed"
	e := envOf(map[string]any{"user": "a&admin=1#@evil.example/x", "src": []any{"10.0.0.1", "10.0.0.2"}})
	got, _, err := renderURL(raw, e)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil || u.Host != "hooks.example.com" || u.Path != "/t/SECRET" || u.Fragment != "" {
		t.Fatalf("moved: %q %v", got, err)
	}
	q := u.Query()
	if q.Get("user") != "a&admin=1#@evil.example/x" || q.Get("admin") != "" || q.Get("src") != "10.0.0.1,10.0.0.2" || q.Get("k") != "fixed" {
		t.Errorf("query: %v", q)
	}
	if shown := shownURL(raw, e); strings.Contains(shown, "SECRET") || strings.Contains(shown, "fixed") || !strings.Contains(shown, "user=a%26admin") {
		t.Errorf("the preview shows %q", shown)
	}
	for _, bad := range []string{"https://$result.host$/x", "https://hooks.example.com/$result.path$", "https://hooks.example.com$result.port$/x?a=1"} {
		if err := checkURLTemplate(bad); err == nil {
			t.Errorf("%s: a token outside the query passed", bad)
		}
	}
	if err := checkURLTemplate("https://hooks.example.com/x?u=$result.user$"); err != nil {
		t.Error(err)
	}
	if got, _, _ := renderURL("https://hooks.example.com/x", e); got != "https://hooks.example.com/x" {
		t.Errorf("a URL without a query changed: %s", got)
	}
}

// Body fields: one token keeps its value's type; text is text, encoded
// by JSON when the body is written; a field never replaces the body's.
func TestBodyFields(t *testing.T) {
	e := envOf(map[string]any{"count": 7, "ips": []any{"10.0.0.1", "10.0.0.2"}, "user": `al"ice\` + "\n"})
	if v := renderField("$result.count$", e); v != 7 {
		t.Errorf("a number: %#v", v)
	}
	if v, ok := renderField("$result.ips$", e).([]any); !ok || len(v) != 2 {
		t.Errorf("a list: %#v", v)
	}
	if v := renderField("$alert.count$", e); v != 3 {
		t.Errorf("the alert's count: %#v", v)
	}
	if v := renderField("$result.none|n/a$", e); v != "n/a" {
		t.Errorf("a fallback: %#v", v)
	}
	body := webhookBody(Payload{Alert: "a", Title: "t"}, map[string]any{"who": renderField("user=$result.user$", e), "title": "taken"})
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("not JSON: %s", b)
	}
	if back["who"] != "user=al\"ice\\\n" || back["title"] != "t" || back["alert"] != "a" {
		t.Errorf("the body: %s", b)
	}
	a := Action{Type: ActionWebhook, URL: "https://h.example.com/x", BodyFields: map[string]string{"results": "$x$"}}
	if err := a.validate(); err == nil {
		t.Error("a body field took the body's own name")
	}
}

// What a search returns, where its commands say, and the warnings on
// save.
func TestOutputFieldsAndWarnings(t *testing.T) {
	cases := []struct {
		q     string
		want  []string
		known bool
	}{
		{"index=auth action=locked", nil, false},
		{`index=auth action=locked | eval email=user."@example.com"`, nil, false},
		{`index=auth | stats count by user | eval email=user."@example.com"`, []string{"count", "email", "user"}, true},
		{"index=auth | stats count as n, dc(src) by user, host | rename host as server | fields - n", []string{"dc(src)", "server", "user"}, true},
		{"index=auth | top limit=5 user", []string{"count", "percent", "user"}, true},
		{"index=auth | table _time, user, src_ip", []string{"_time", "src_ip", "user"}, true},
		{"index=auth | table user* ", nil, false},
		{"index=auth | stats count by user | lookup people user OUTPUT email", nil, false},
	}
	for _, c := range cases {
		got, known := OutputFields(c.q)
		if known != c.known || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v %v", c.q, got, known)
		}
	}
	sv := Search{Title: "Locked", Owner: "jdoe", Query: `index=auth | stats count by user | eval email=user."@example.com"`, Schedule: &Schedule{Cron: "*/5 * * * *"},
		Alert: &Alert{Condition: CondResults, Actions: []Action{
			{Type: ActionEmail, To: []string{"$result.email$"}, Subject: "$result.mail$ $result.nope|x$"},
			{Type: ActionEmail, To: []string{"$result.email$"}, Mode: ModeEachRow},
			{Type: ActionIndex}}}}
	if err := sv.Validate(); err != nil {
		t.Fatal(err)
	}
	w := strings.Join(sv.TokenWarnings(), "\n")
	for _, want := range []string{"$result.mail$ names a field the search does not return (it returns count, email, user); it reads as empty",
		`$result.nope|x$ names a field the search does not return (it returns count, email, user); it reads as its fallback "x"`,
		"action 1 (email) sends once per firing, to the address in the first row"} {
		if !strings.Contains(w, want) {
			t.Errorf("no warning %q in\n%s", want, w)
		}
	}
	if strings.Contains(w, "action 2") {
		t.Errorf("the each-row action warned: %s", w)
	}
	sv.Query = `index=auth action=locked | eval email=user."@example.com"`
	if w := sv.TokenWarnings(); len(w) != 1 {
		t.Errorf("over raw events only the once-mode warning: %v", w)
	}
	sv.Alert.Condition = CondNoResults
	if w := strings.Join(sv.TokenWarnings(), "\n"); !strings.Contains(w, "no rows") {
		t.Errorf("no rows: %s", w)
	}
}

// Validation of the new settings, and an old action that stays as it
// was stored.
func TestActionSettingsValidate(t *testing.T) {
	ok := func(a Action) Action {
		t.Helper()
		if err := a.validate(); err != nil {
			t.Fatalf("%+v: %v", a, err)
		}
		return a
	}
	bad := func(a Action, want string) {
		t.Helper()
		if err := a.validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", a, err, want)
		}
	}
	old := ok(Action{Type: ActionEmail, To: []string{"ops@example.com"}, Subject: "Errors"})
	b, _ := json.Marshal(old)
	if string(b) != `{"type":"email","to":["ops@example.com"],"subject":"Errors"}` {
		t.Errorf("an old action reads %s", b)
	}
	a := ok(Action{Type: ActionEmail, To: []string{"$result.email$"}, Mode: " Each_Row ", Limits: &Limits{MaxPerRun: 50, AllowedDomains: []string{"@Example.com", "example.com", "corp.example.org"}}})
	if a.Mode != ModeEachRow || !slices.Equal(a.Limits.AllowedDomains, []string{"corp.example.org", "example.com"}) || a.RunLimit() != 50 {
		t.Errorf("normalized: %+v %+v", a, a.Limits)
	}
	if a := ok(Action{Type: ActionEmail, To: []string{"x@example.com"}, Mode: ModeOnce, Limits: &Limits{}}); a.Mode != "" || a.Limits != nil || a.RunLimit() != SendCeiling {
		t.Errorf("once and empty limits: %+v", a)
	}
	if a := ok(Action{Type: ActionEmail, To: []string{"$e$"}, Mode: ModeEachRow}); a.RunLimit() != DefaultEachRowMax {
		t.Errorf("the default for each row: %d", a.RunLimit())
	}
	if a := ok(Action{Type: ActionWebhook, URL: "https://h.example.com/x", Limits: &Limits{MaxPerDay: 10, AllowedDomains: []string{"example.com"}}}); a.Limits.AllowedDomains != nil {
		t.Errorf("a webhook kept allowed domains: %+v", a.Limits)
	}
	bad(Action{Type: ActionEmail, To: []string{"x@example.com"}, Limits: &Limits{MaxPerRun: SendCeiling + 1}}, "1 to 1000")
	bad(Action{Type: ActionEmail, To: []string{"x@example.com"}, Limits: &Limits{MaxPerHour: MaxWindowLimit + 1}}, "an hour or a day")
	bad(Action{Type: ActionEmail, To: []string{"x@example.com"}, Limits: &Limits{AllowedDomains: []string{"not a domain"}}}, "allowed domain")
	bad(Action{Type: ActionEmail, To: []string{"x@example.com"}, Mode: "sometimes"}, "mode")
	bad(Action{Type: ActionIndex, Mode: ModeEachRow}, "index action")
	bad(Action{Type: ActionPagerDuty, Destination: "oncall", Mode: ModeEachRow}, "PagerDuty")
	bad(Action{Type: ActionEmail, To: []string{"x@example.com"}, Subject: "$alert.bogus$"}, "the subject")
	bad(Action{Type: ActionWebhook, URL: "https://$result.h$/x"}, "query string")
	bad(Action{Type: ActionEmail, To: []string{"x@example.com"}, Message: strings.Repeat("m", MaxMessage+1)}, "message")
	bad(Action{Type: ActionEmail, To: make([]string, 0), Cc: []string{"x@example.com"}}, "needs a recipient")
	if a := ok(Action{Type: ActionSlack, Destination: "soc", Message: "$result.user$ on $result.host$", Mode: ModeEachRow}); a.Message == "" || !a.EachRow() {
		t.Errorf("a chat action's message and mode: %+v", a)
	}
}
