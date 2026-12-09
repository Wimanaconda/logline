// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

const testKey = "R0utingKeyR0utingKeyR0utingKey12"

// fake is a local endpoint standing in for a product: it records every
// request and answers what the test queues (200 by default). No test
// reaches a real Slack, Teams or PagerDuty.
type fake struct {
	srv     *httptest.Server
	mu      sync.Mutex
	got     []recorded
	answers []answer
}

type recorded struct {
	Path   string
	Header http.Header
	Body   map[string]any
}

type answer struct {
	code   int
	body   string
	header map[string]string
}

func newFake(t *testing.T) *fake {
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(b, &body); err != nil {
			t.Errorf("the fake got something other than JSON: %s", b)
		}
		f.mu.Lock()
		f.got = append(f.got, recorded{Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
		a := answer{code: 200, body: "ok"}
		if len(f.answers) > 0 {
			a, f.answers = f.answers[0], f.answers[1:]
		}
		f.mu.Unlock()
		for k, v := range a.header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(a.code)
		io.WriteString(w, a.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) queue(a ...answer) { f.mu.Lock(); f.answers = append(f.answers, a...); f.mu.Unlock() }
func (f *fake) requests() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.got...)
}

func newTestSender(t *testing.T) (*Sender, *Store) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := Open(st, secrets.Generate())
	s := NewSender(store, nil)
	s.Sleep = func(context.Context, time.Duration) error { return nil }
	return s, store
}

func sampleFiring(items ...saved.ItemRef) (saved.Search, saved.Firing) {
	sv := saved.Search{ID: "failed-logins", Title: "Failed sign-ins from one address", Query: "index=auth action=failure | stats count by user, src_ip, host",
		Alert: &saved.Alert{Condition: saved.CondResults, Severity: "high"}}
	rows := []map[string]any{
		{"user": "alice", "src_ip": "203.0.113.24", "host": "web-1", "count": 12},
		{"user": "bob", "src_ip": "198.51.100.7", "host": "web-2", "count": 7},
		{"user": "alice", "src_ip": "203.0.113.24", "host": "web-1", "count": 3},
	}
	p := saved.Payload{Alert: sv.ID, Title: sv.Title, Severity: "high", Condition: "results", Message: "3 results", Count: 3, FiredAt: time.Date(2026, 11, 17, 9, 30, 0, 0, time.UTC),
		Owner: "alice", Query: sv.Query, Host: "logline-1", Link: "https://logline.example.com/#q=x", Page: "https://logline.example.com/#saved/failed-logins",
		Columns: []string{"user", "src_ip", "host", "count"}, Results: rows, Items: items, Attack: []string{"attack.credential_access", "attack.t1110"}}
	return sv, saved.Firing{Payload: p, Rows: rows, Items: items}
}

var fullAction = saved.Action{Mention: "@here U0123ABCD S0456EFGH oncall@example.com", Fields: []string{"user", "host"}, Rows: 3}

// TestPayloadsMatchTheFormats builds every product's message for every
// kind and checks each against the product's documented format.
func TestPayloadsMatchTheFormats(t *testing.T) {
	items := []saved.ItemRef{{ID: 1042, Label: "user=alice src_ip=203.0.113.24", Link: "https://logline.example.com/#inbox/1042", New: true},
		{ID: 1043, Label: "user=bob src_ip=198.51.100.7", Case: 7, Link: "https://logline.example.com/#inbox/1043", CaseLink: "https://logline.example.com/#inbox/cases/7"}}
	sv, f := sampleFiring(items...)
	for _, kind := range []string{KindFiring, KindRepeat, KindTest, KindResolve, KindAck, KindNotice} {
		for _, a := range []saved.Action{{}, fullAction} {
			m := FromFiring(sv, a, f)
			m.Kind, m.By, m.Note = kind, "alice", "remediated: the address is blocked"
			if err := checkSlack(SlackPayload(m), false); err != nil {
				t.Errorf("Slack %s: %v", kind, err)
			}
			bot := Payload(Destination{Type: TypeSlack, Mode: SlackBot, Channel: "#soc"}, m, "")
			bot["thread_ts"] = "1700000000.000100"
			if err := checkSlack(bot, true); err != nil {
				t.Errorf("Slack bot %s: %v", kind, err)
			}
			if err := checkTeams(TeamsPayload(m)); err != nil {
				t.Errorf("Teams %s: %v", kind, err)
			}
			action := map[string]string{KindResolve: "resolve", KindAck: "acknowledge"}[kind]
			if action == "" {
				action = "trigger"
			}
			if err := checkEventsV2(PagerDutyEvent(Destination{RoutingKey: testKey}, m, action, "logline-ab12cd34-item-1042")); err != nil {
				t.Errorf("PagerDuty %s: %v", kind, err)
			}
			for _, format := range []string{ChatSlack, ChatText} {
				if err := checkChat(ChatPayload(Destination{Format: format}, m), format); err != nil {
					t.Errorf("chat %s %s: %v", format, kind, err)
				}
			}
		}
	}
	// A long result and long values stay inside the limits.
	var rows []map[string]any
	for i := 0; i < 20; i++ {
		rows = append(rows, map[string]any{"user": strings.Repeat("u", 300), "src_ip": "203.0.113.24", "host": strings.Repeat("h", 500), "count": i})
	}
	f.Rows, f.Payload.Title, f.Payload.Message = rows, strings.Repeat("A long title ", 40), strings.Repeat("a long message ", 400)
	m := FromFiring(sv, saved.Action{Fields: []string{"user", "host", "src_ip", "count", "a", "b", "c", "d", "e", "f"}, Rows: 20, Mention: "@channel"}, f)
	if err := checkSlack(SlackPayload(m), false); err != nil {
		t.Errorf("Slack, long: %v", err)
	}
	if err := checkTeams(TeamsPayload(m)); err != nil {
		t.Errorf("Teams, long: %v", err)
	}
	if err := checkEventsV2(PagerDutyEvent(Destination{RoutingKey: testKey}, m, "trigger", "k")); err != nil {
		t.Errorf("PagerDuty, long: %v", err)
	}
	// And the validators do catch a bad payload.
	if checkSlack(map[string]any{"text": "x", "blocks": []any{map[string]any{"type": "header", "text": map[string]any{"type": "mrkdwn", "text": "x"}}}}, false) == nil {
		t.Error("a header with mrkdwn passed the Block Kit check")
	}
	if checkEventsV2(map[string]any{"routing_key": testKey, "event_action": "trigger", "payload": map[string]any{"summary": "x", "source": "y", "severity": "high"}}) == nil {
		t.Error("severity high passed the Events API v2 check")
	}
	if checkTeams(map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil,
		"content": map[string]any{"type": "AdaptiveCard", "version": "1.2", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "body": []any{}}}}}) == nil {
		t.Error("version 1.2 passed the Adaptive Card 1.5 check")
	}
}

// TestMessageContent: the colour, the mention in each product's form,
// the item and case links, the top values and the rows.
func TestMessageContent(t *testing.T) {
	items := []saved.ItemRef{{ID: 1042, Label: "user=alice", Link: "https://l/#inbox/1042", Case: 7, CaseLink: "https://l/#inbox/cases/7"}}
	sv, f := sampleFiring(items...)
	m := FromFiring(sv, fullAction, f)
	slack := js(SlackPayload(m))
	for _, want := range []string{`<!here>`, `<@U0123ABCD>`, `<!subteam^S0456EFGH>`, `#ea580c`, `https://l/#inbox/1042|#1042 user=alice`, `case C-7`, `alice (2), bob (1)`, `203.0.113.24`, `Open the item`} {
		if !strings.Contains(string(slack), want) {
			t.Errorf("the Slack message lacks %s:\n%s", want, slack)
		}
	}
	teams := js(TeamsPayload(m))
	for _, want := range []string{`<at>oncall@example.com</at>`, `"style":"attention"`, `[#1042 user=alice](https://l/#inbox/1042)`, `"type":"Table"`, `"mentioned":{"id":"oncall@example.com"`} {
		if !strings.Contains(string(teams), want) {
			t.Errorf("the Teams card lacks %s:\n%s", want, teams)
		}
	}
	pd := js(PagerDutyEvent(Destination{RoutingKey: testKey}, m, "trigger", "k"))
	for _, want := range []string{`"severity":"error"`, `"href":"https://l/#inbox/1042"`, `"top_user":"alice (2), bob (1)"`, `"class":"alert"`} {
		if !strings.Contains(string(pd), want) {
			t.Errorf("the PagerDuty event lacks %s:\n%s", want, pd)
		}
	}
	if strings.Contains(string(pd), "@here") {
		t.Error("a mention reached PagerDuty")
	}
	text := chatText(m)
	for _, want := range []string{"<https://l/#inbox/1042|#1042 user=alice>", "*Failed sign-ins from one address*", "user: alice (2), bob (1)"} {
		if !strings.Contains(text, want) {
			t.Errorf("the chat text lacks %s:\n%s", want, text)
		}
	}
}

// js is v as JSON without the HTML escapes, as a reader sees it.
func js(v any) []byte {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return []byte(b.String())
}

func TestValidateAndSecrets(t *testing.T) {
	_, store := newTestSender(t)
	bad := []Destination{
		{Name: "x", Type: "irc"},
		{Name: "x", Type: TypeSlack},
		{Name: "x", Type: TypeSlack, Mode: SlackBot, Token: "xoxb-1"},
		{Name: "x", Type: TypePagerDuty, RoutingKey: "short"},
		{Name: "x", Type: TypeTeams, URL: "ftp://x"},
		{Name: "x", Type: TypeChat, URL: "https://x", Format: "xml"},
		{Name: "x", Type: TypeTeams, URL: "https://x", PerMinute: 9999},
	}
	for _, d := range bad {
		if _, err := store.Create(d, "admin"); err == nil {
			t.Errorf("%+v was accepted", d)
		}
	}
	d, err := store.Create(Destination{Name: "SOC Slack", Type: TypeSlack, Mode: SlackBot, Token: "xoxb-secret-token", Channel: "soc-alerts", Severities: []string{"critical", "high"}}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "soc-slack" || d.Channel != "#soc-alerts" {
		t.Errorf("id %q channel %q", d.ID, d.Channel)
	}
	raw, _, err := store.st.Read(Doc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "xoxb-secret-token") || !strings.Contains(string(raw), secrets.Prefix) {
		t.Errorf("the token is not sealed: %s", raw)
	}
	v, _ := json.Marshal(d.View())
	if strings.Contains(string(v), "xoxb") || !strings.Contains(string(v), `"secret_set":true`) {
		t.Errorf("the view: %s", v)
	}
	// An update without the token keeps it; the type stays.
	d.Token, d.Name = "", "SOC"
	u, err := store.Update(d, "admin")
	if err != nil || u.Token != "xoxb-secret-token" {
		t.Fatalf("update: %v %q", err, u.Token)
	}
	d.Type = TypeTeams
	if _, err := store.Update(d, "admin"); err == nil {
		t.Error("the type changed")
	}
}

func TestDeliveryRetriesAndLog(t *testing.T) {
	s, store := newTestSender(t)
	f := newFake(t)
	d, err := store.Create(Destination{Name: "Teams", Type: TypeTeams, URL: f.srv.URL + "/workflows/secret-signature"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sv, firing := sampleFiring()
	// A 500 and a 429 are tried again; the third try gets through.
	f.queue(answer{code: 500, body: "busy"}, answer{code: 429, header: map[string]string{"Retry-After": "2"}}, answer{code: 202})
	target, err := s.Send(context.Background(), sv, saved.Action{Type: TypeTeams, Destination: d.ID}, firing)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(target, "secret-signature") {
		t.Errorf("the target shows the secret: %s", target)
	}
	if n := len(f.requests()); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
	if err := checkTeams(f.requests()[2].Body); err != nil {
		t.Errorf("what the fake got: %v", err)
	}
	// A 400 is final.
	f.queue(answer{code: 400, body: "bad card"})
	if _, err := s.Send(context.Background(), sv, saved.Action{Type: TypeTeams, Destination: d.ID}, firing); err == nil || !strings.Contains(err.Error(), "answered 400: bad card") {
		t.Errorf("a 400: %v", err)
	}
	log, err := store.Log(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 2 || log[0].Status != StatusFailed || log[0].Attempts != 1 || log[0].Code != 400 || log[1].Status != StatusSent || log[1].Attempts != 3 || log[1].Code != 202 {
		t.Errorf("the log: %+v", log)
	}
	raw, _, _ := store.st.Read(logDoc(d.ID))
	if strings.Contains(string(raw), "secret-signature") {
		t.Errorf("the log holds the secret: %s", raw)
	}
	// Severity routing skips, and says why.
	sv.Alert.Severity, firing.Payload.Severity = "low", "low"
	_, err = s.Send(context.Background(), sv, saved.Action{Type: TypeTeams, Destination: d.ID, Severities: []string{"high", "critical"}}, firing)
	var skip *saved.SkipError
	if !asSkip(err, &skip) || !strings.Contains(skip.Reason, "severity low") {
		t.Errorf("routing: %v", err)
	}
}

func asSkip(err error, out **saved.SkipError) bool {
	s, ok := err.(*saved.SkipError)
	if ok {
		*out = s
	}
	return ok
}

func TestRateLimit(t *testing.T) {
	s, store := newTestSender(t)
	f := newFake(t)
	now := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	s.Sleep = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
	d, err := store.Create(Destination{Name: "Chat", Type: TypeChat, URL: f.srv.URL + "/hooks/abc", PerMinute: 2}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sv, firing := sampleFiring()
	a := saved.Action{Type: TypeChat, Destination: d.ID}
	for i := 0; i < 2; i++ {
		if _, err := s.Send(context.Background(), sv, a, firing); err != nil {
			t.Fatal(err)
		}
	}
	// The third waits for room (30 s at two a minute), longer than a
	// message waits: dropped and logged.
	if _, err := s.Send(context.Background(), sv, a, firing); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Errorf("the third: %v", err)
	}
	now = now.Add(31 * time.Second)
	if _, err := s.Send(context.Background(), sv, a, firing); err != nil {
		t.Errorf("after half a minute: %v", err)
	}
	log, _ := store.Log(d.ID)
	if len(log) != 4 || log[1].Status != StatusRateLimited {
		t.Errorf("the log: %+v", log)
	}
}

// TestPagerDutyFollowsTheItem: a trigger per item with the item's dedup
// key, an acknowledge when someone takes the item, a resolve when it
// closes; an alert without items resolves when its condition clears.
func TestPagerDutyFollowsTheItem(t *testing.T) {
	s, store := newTestSender(t)
	f := newFake(t)
	f.queue(answer{code: 202, body: `{"status":"success"}`})
	d, err := store.Create(Destination{Name: "PD", Type: TypePagerDuty, RoutingKey: testKey, Region: RegionCustom, Endpoint: f.srv.URL + "/v2/enqueue"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	items := []saved.ItemRef{{ID: 7, Label: "user=alice"}, {ID: 8, Label: "user=bob"}}
	sv, firing := sampleFiring(items...)
	if _, err := s.Send(context.Background(), sv, saved.Action{Type: TypePagerDuty, Destination: d.ID}, firing); err != nil {
		t.Fatal(err)
	}
	got := f.requests()
	if len(got) != 2 {
		t.Fatalf("%d events, want one per item", len(got))
	}
	site, _ := store.site()
	for i, r := range got {
		if err := checkEventsV2(r.Body); err != nil {
			t.Error(err)
		}
		if r.Body["dedup_key"] != ItemKey(site, items[i].ID) || r.Body["event_action"] != "trigger" {
			t.Errorf("event %d: %v", i, r.Body)
		}
	}
	// Item 7 is taken, then resolved.
	s.ItemChanged(context.Background(), inbox.Item{ID: 7, Status: inbox.StatusInProgress, AckAt: time.Now(), AckBy: "bob"}, []inbox.Activity{{By: "bob", Kind: "assign", To: "bob"}})
	s.ItemChanged(context.Background(), inbox.Item{ID: 7, Status: inbox.StatusResolved, AckAt: time.Now()}, []inbox.Activity{{By: "bob", Kind: "status", To: inbox.StatusResolved, Text: "blocked"}})
	got = f.requests()[2:]
	if len(got) != 2 || got[0].Body["event_action"] != "acknowledge" || got[1].Body["event_action"] != "resolve" || got[1].Body["dedup_key"] != ItemKey(site, 7) {
		t.Fatalf("the follow-ups: %+v", got)
	}
	for _, r := range got {
		if err := checkEventsV2(r.Body); err != nil {
			t.Error(err)
		}
	}
	// Item 8 is removed from the inbox meanwhile: the reconcile resolves it.
	in := inbox.Open(store.st)
	s.Reconcile(context.Background(), in)
	got = f.requests()[4:]
	if len(got) != 1 || got[0].Body["event_action"] != "resolve" || got[0].Body["dedup_key"] != ItemKey(site, 8) {
		t.Fatalf("the reconcile: %+v", got)
	}
	if fl, _ := store.Follows(); len(fl) != 0 {
		t.Errorf("follows left: %+v", fl)
	}
	// Without items, resolve: clear; a quiet run resolves it.
	sv2, f2 := sampleFiring()
	if _, err := s.Send(context.Background(), sv2, saved.Action{Type: TypePagerDuty, Destination: d.ID, Resolve: saved.ResolveClear}, f2); err != nil {
		t.Fatal(err)
	}
	s.Quiet(context.Background(), sv2)
	got = f.requests()[5:]
	if len(got) != 2 || got[1].Body["event_action"] != "resolve" || got[1].Body["dedup_key"] != got[0].Body["dedup_key"] {
		t.Fatalf("clear: %+v", got)
	}
	// resolve: never keeps nothing to follow.
	if _, err := s.Send(context.Background(), sv2, saved.Action{Type: TypePagerDuty, Destination: d.ID, Resolve: saved.ResolveNever}, f2); err != nil {
		t.Fatal(err)
	}
	if fl, _ := store.Follows(); len(fl) != 0 {
		t.Errorf("never: follows %+v", fl)
	}
}

// TestSlackBotThreads: a bot's message keeps its thread; the item's next
// firing and its resolution are replies in it.
func TestSlackBotThreads(t *testing.T) {
	s, store := newTestSender(t)
	f := newFake(t)
	d, err := store.Create(Destination{Name: "Bot", Type: TypeSlack, Mode: SlackBot, Token: "xoxb-test-token", Channel: "#soc", APIURL: f.srv.URL + "/api"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.queue(answer{code: 200, body: `{"ok":true,"ts":"1700000000.000100"}`}, answer{code: 200, body: `{"ok":true,"ts":"1700000001.000100"}`}, answer{code: 200, body: `{"ok":true,"ts":"1700000002.000100"}`},
		answer{code: 200, body: `{"ok":false,"error":"channel_not_found"}`})
	a := saved.Action{Type: TypeSlack, Destination: d.ID}
	sv, first := sampleFiring(saved.ItemRef{ID: 9, Label: "user=alice", New: true})
	if _, err := s.Send(context.Background(), sv, a, first); err != nil {
		t.Fatal(err)
	}
	_, again := sampleFiring(saved.ItemRef{ID: 9, Label: "user=alice"})
	if _, err := s.Send(context.Background(), sv, a, again); err != nil {
		t.Fatal(err)
	}
	s.ItemChanged(context.Background(), inbox.Item{ID: 9, Status: inbox.StatusFalsePositive, AckAt: time.Now()}, []inbox.Activity{{By: "carol", Kind: "status", To: inbox.StatusFalsePositive, Text: "the backup job"}})
	got := f.requests()
	if len(got) != 3 {
		t.Fatalf("%d posts", len(got))
	}
	for i, r := range got {
		if r.Path != "/api/chat.postMessage" || r.Header.Get("Authorization") != "Bearer xoxb-test-token" {
			t.Errorf("post %d: %s %s", i, r.Path, r.Header.Get("Authorization"))
		}
		if err := checkSlack(r.Body, true); err != nil {
			t.Errorf("post %d: %v", i, err)
		}
	}
	if _, ok := got[0].Body["thread_ts"]; ok {
		t.Error("the first message is a reply")
	}
	if got[1].Body["thread_ts"] != "1700000000.000100" || got[2].Body["thread_ts"] != "1700000000.000100" {
		t.Errorf("the replies: %v %v", got[1].Body["thread_ts"], got[2].Body["thread_ts"])
	}
	if b := js(got[2].Body); !strings.Contains(string(b), "false positive: the backup job") || !strings.Contains(string(b), "carol") {
		t.Errorf("the resolution reply: %s", b)
	}
	// Slack's {"ok": false} is a failure with Slack's reason.
	if _, err := s.Send(context.Background(), sv, a, first); err == nil || !strings.Contains(err.Error(), "channel_not_found") {
		t.Errorf("ok false: %v", err)
	}
}

func TestTestAndNotice(t *testing.T) {
	s, store := newTestSender(t)
	f := newFake(t)
	pd, _ := store.Create(Destination{Name: "PD", Type: TypePagerDuty, RoutingKey: testKey, Region: RegionCustom, Endpoint: f.srv.URL + "/v2/enqueue"}, "admin")
	sv, firing := sampleFiring()
	out := s.Test(context.Background(), pd, sv, saved.Action{}, firing, "alice")
	if out.Status != StatusSent {
		t.Fatal(out.Error)
	}
	got := f.requests()
	if len(got) != 2 || got[0].Body["event_action"] != "trigger" || got[1].Body["event_action"] != "resolve" || got[0].Body["dedup_key"] != got[1].Body["dedup_key"] {
		t.Fatalf("a PagerDuty test opens and resolves its own incident: %+v", got)
	}
	if b := js(got[0].Body); !strings.Contains(string(b), "nothing fired") {
		t.Errorf("the test is not marked: %s", b)
	}
	chat, _ := store.Create(Destination{Name: "GChat", Type: TypeChat, Format: ChatText, URL: f.srv.URL + "/v1/spaces/x/messages?key=k"}, "admin")
	out = s.Notice(context.Background(), chat, inbox.Notice{Kind: "assigned", Item: 1042, Title: "#1042 Failed sign-ins (user=alice)", By: "bob", Text: "bob assigned it to carol", Severity: "high", At: time.Now()}, "https://l/#inbox/1042")
	if out.Status != StatusSent {
		t.Fatal(out.Error)
	}
	last := f.requests()[2]
	if err := checkChat(last.Body, ChatText); err != nil {
		t.Error(err)
	}
	if txt, _ := last.Body["text"].(string); !strings.Contains(txt, "bob assigned it to carol") || !strings.Contains(txt, "<https://l/#inbox/1042|#1042>") {
		t.Errorf("the notice: %q", txt)
	}
	// Preview never sends, and hides the key.
	p, _ := s.Preview(pd, sv, saved.Action{}, firing, false)
	if b, _ := json.Marshal(p); strings.Contains(string(b), testKey) {
		t.Errorf("the preview shows the key: %s", b)
	}
	if len(f.requests()) != 3 {
		t.Error("the preview sent something")
	}
}
