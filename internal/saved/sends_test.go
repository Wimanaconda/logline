// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// ccMail records each message with its recipients and copies.
type ccMail struct {
	mu   sync.Mutex
	msgs []mailed
}

type mailed struct {
	to, cc        []string
	subject, body string
	atts          []notify.Attachment
}

func (m *ccMail) Configured() bool { return true }
func (m *ccMail) Send(ctx context.Context, to []string, subject, body string, atts ...notify.Attachment) error {
	return m.SendCc(ctx, to, nil, subject, body, atts...)
}
func (m *ccMail) SendCc(ctx context.Context, to, cc []string, subject, body string, atts ...notify.Attachment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, mailed{to: to, cc: cc, subject: subject, body: body, atts: atts})
	return nil
}

func (m *ccMail) all() []mailed {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.msgs)
}

// limitSink records the firings and the limit notices.
type limitSink struct {
	mu      sync.Mutex
	firings int
	notices [][]LimitHit
}

func (k *limitSink) Firing(ctx context.Context, sv Search, run Run, res Result) []ItemRef {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.firings++
	return nil
}

func (k *limitSink) ActionLimit(ctx context.Context, sv Search, run Run, hits []LimitHit) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.notices = append(k.notices, hits)
}

// userRows are n rows of {user, email, host}: users u0..u(n-1).
func userRows(n int, hosts ...string) *Result {
	res := &Result{Count: n, Columns: []string{"user", "email", "host"}}
	for i := range n {
		host := "web-1"
		if len(hosts) > 0 {
			host = hosts[i%len(hosts)]
		}
		res.Rows = append(res.Rows, map[string]any{"user": fmt.Sprintf("u%d", i), "email": fmt.Sprintf("u%d@example.com", i), "host": host})
	}
	return res
}

func tokenScheduler(t *testing.T, st state.Store, r *fakeRunner, m Mailer, sink Sink, now *time.Time) (*Scheduler, *Store) {
	t.Helper()
	store, err := OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := store.List()
	for _, sv := range all {
		if sv.Builtin {
			store.Delete(sv.ID)
		}
	}
	o := Options{Store: store, Runner: r, Mail: m, Sink: sink, Logger: logx.Discard(), Hostname: "host1", BaseURL: func() string { return "https://logline.example.test" }}
	if now != nil {
		o.Now = func() time.Time { return *now }
	}
	return New(o), store
}

func lockedSearch(actions ...Action) Search {
	return Search{Title: "Accounts locked", Owner: "jdoe", Query: `index=auth action=locked | stats count by user, host | eval email=user."@example.com"`,
		Schedule: &Schedule{Cron: "*/5 * * * *", Enabled: true}, Alert: &Alert{Condition: CondResults, Severity: "high", Actions: actions}}
}

// For each result row: one email per row to that row's address, with
// its own row in the body and the attachment, up to the default 25; the
// rest held back, counted on the run and the action, one notice.
func TestEachRowEmailAndDefaultLimit(t *testing.T) {
	r := &fakeRunner{result: userRows(30)}
	m := &ccMail{}
	sink := &limitSink{}
	s, store := tokenScheduler(t, fileStore(t), r, m, sink, nil)
	sv, err := store.Create(lockedSearch(Action{Type: ActionEmail, To: []string{"$result.email$"}, Cc: []string{"security@example.com"}, Subject: "Your account $user$ was locked",
		Message: "Hi $result.user$,\nyour account on $result.host$ was locked.\n$alert.title$", Mode: ModeEachRow, AttachCSV: true}))
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if err != nil {
		t.Fatal(err)
	}
	msgs := m.all()
	if len(msgs) != DefaultEachRowMax {
		t.Fatalf("sent %d", len(msgs))
	}
	first := msgs[0]
	if !slices.Equal(first.to, []string{"u0@example.com"}) || !slices.Equal(first.cc, []string{"security@example.com"}) || first.subject != "Your account u0 was locked" ||
		!strings.HasPrefix(first.body, "Hi u0,\nyour account on web-1 was locked.\nAccounts locked\n\n-- Logline on host1") {
		t.Errorf("the first: %+v", first)
	}
	if len(first.atts) != 1 || strings.Count(string(first.atts[0].Data), "\n") != 2 || !strings.Contains(string(first.atts[0].Data), "u0@example.com") || strings.Contains(string(first.atts[0].Data), "u1@") ||
		!strings.HasSuffix(first.atts[0].Name, "-row1.csv") {
		t.Errorf("the attachment carries more than its row: %s %q", first.atts[0].Name, first.atts[0].Data)
	}
	ar := run.Actions[0]
	if ar.Sent != 25 || ar.Limited != 5 || ar.Limit != "25 per run, the default for each row" || ar.Mode != ModeEachRow || run.Limited != 5 || len(ar.To) != 26 || ar.Error != "" {
		t.Errorf("the outcome: %+v run.Limited=%d", ar, run.Limited)
	}
	if !strings.Contains(run.Message, "5 sends held back by the action limits: action 1 (email) at 25 per run") || !strings.Contains(ar.Target, "and 6 more") {
		t.Errorf("the run says %q, target %q", run.Message, ar.Target)
	}
	if len(sink.notices) != 1 || len(sink.notices[0]) != 1 || sink.notices[0][0].Skipped != 5 || sink.notices[0][0].Sent != 25 || sink.firings != 1 {
		t.Errorf("the notices: %+v firings %d", sink.notices, sink.firings)
	}
	st := s.States()[sv.ID]
	if c := st.Sent["1:email"]; len(c) != 1 || c[0].N != 25 {
		t.Errorf("the counts: %+v", st.Sent)
	}
}

// Rows that render the same send once; a row with no address is
// skipped and counted, a refused address too; neither uses up the
// limit; an explicit limit holds the rest.
func TestDedupeEmptyAndRefused(t *testing.T) {
	res := &Result{Count: 7, Columns: []string{"email", "user"}, Rows: []map[string]any{
		{"email": "a@example.com", "user": "a"}, {"email": "a@example.com", "user": "a"}, {"user": "nobody"}, {"email": "x@evil.example", "user": "x"},
		{"email": "b@corp.example.com", "user": "b"}, {"email": "c@example.com, d@example.com", "user": "cd"}, {"email": "e@example.com", "user": "e"}}}
	m := &ccMail{}
	sink := &limitSink{}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: res}, m, sink, nil)
	sv, err := store.Create(lockedSearch(Action{Type: ActionEmail, To: []string{"$email$"}, Subject: "Hi $user$", Mode: ModeEachRow, Limits: &Limits{MaxPerRun: 2, AllowedDomains: []string{"example.com"}}}))
	if err != nil {
		t.Fatal(err)
	}
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	ar := run.Actions[0]
	var to []string
	for _, msg := range m.all() {
		to = append(to, msg.to...)
	}
	if !slices.Equal(to, []string{"a@example.com", "b@corp.example.com"}) {
		t.Errorf("sent to %v", to)
	}
	if ar.Sent != 2 || ar.Duplicates != 1 || ar.Empty != 1 || ar.Refused != 2 || ar.Limited != 1 || ar.Limit != "2 per run" {
		t.Errorf("the outcome: %+v", ar)
	}
	notes := strings.Join(ar.Notes, "\n")
	for _, want := range []string{"no recipient: $email$ had no value", "x@evil.example is not in the allowed domains (example.com)", "is a list, not one address"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note %q in %q", want, notes)
		}
	}
	// Nothing but empties: skipped, said why, no notice.
	sink.notices = nil
	sv2, _ := store.Create(lockedSearch(Action{Type: ActionEmail, To: []string{"$result.nothere$"}, Mode: ModeEachRow}))
	run, _ = s.RunNow(context.Background(), sv2, Actor{User: "jdoe"})
	if ar := run.Actions[0]; ar.Sent != 0 || ar.Empty != 7 || !strings.HasPrefix(ar.Skipped, "no recipient") || ar.Error != "" || len(sink.notices) != 0 {
		t.Errorf("all empty: %+v %v", ar, sink.notices)
	}
}

// Once per firing reads the first row, or each combination's first row
// under throttle fields; for each row reads every row of each
// combination, the limit counting the run across them.
func TestModesWithThrottleFields(t *testing.T) {
	res := userRows(6, "web-1", "web-2", "web-3")
	m := &ccMail{}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: res}, m, &limitSink{}, nil)

	once := lockedSearch(Action{Type: ActionEmail, To: []string{"ops@example.com"}, Subject: "$alert.group$: first $result.user$"})
	once.Title = "once"
	once.Alert.ThrottleFields = []string{"host"}
	once, _ = store.Create(once)
	run, _ := s.RunNow(context.Background(), once, Actor{User: "jdoe"})
	var subjects []string
	for _, msg := range m.all() {
		subjects = append(subjects, msg.subject)
	}
	if !slices.Equal(subjects, []string{"host=web-1: first u0", "host=web-2: first u1", "host=web-3: first u2"}) || run.Groups != 3 {
		t.Errorf("once per combination: %v groups %d", subjects, run.Groups)
	}

	// Once, without throttle fields: the first row, one message.
	m.msgs = nil
	plain := lockedSearch(Action{Type: ActionEmail, To: []string{"$result.email$"}, Subject: "first $user$"})
	plain.Title = "plain"
	plain, _ = store.Create(plain)
	s.RunNow(context.Background(), plain, Actor{User: "jdoe"})
	if got := m.all(); len(got) != 1 || got[0].subject != "first u0" || !slices.Equal(got[0].to, []string{"u0@example.com"}) || !strings.Contains(got[0].body, "Results (6)") {
		t.Errorf("once: %+v", got)
	}

	m.msgs = nil
	each := lockedSearch(Action{Type: ActionEmail, To: []string{"$result.email$"}, Subject: "$alert.group$ $result.user$", Mode: ModeEachRow, Limits: &Limits{MaxPerRun: 4}})
	each.Title = "each"
	each.Alert.ThrottleFields = []string{"host"}
	each, _ = store.Create(each)
	run, _ = s.RunNow(context.Background(), each, Actor{User: "jdoe"})
	subjects = nil
	for _, msg := range m.all() {
		subjects = append(subjects, msg.subject)
	}
	if !slices.Equal(subjects, []string{"host=web-1 u0", "host=web-1 u3", "host=web-2 u1", "host=web-2 u4"}) || run.Limited != 2 {
		t.Errorf("each row by combination: %v limited %d", subjects, run.Limited)
	}
	sent, limited := 0, 0
	for _, ar := range run.Actions {
		sent += ar.Sent
		limited += ar.Limited
	}
	if sent != 4 || limited != 2 || len(run.Actions) != 3 || run.Actions[2].Skipped != "held back by its limit of 4 per run" {
		t.Errorf("the outcomes: %+v", run.Actions)
	}
}

// The hourly and daily limits count across runs; the counts are kept in
// the state, are not counted for an action without limits or a mode,
// and drop away after a day.
func TestHourAndDayLimits(t *testing.T) {
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	m := &ccMail{}
	sink := &limitSink{}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: userRows(3)}, m, sink, &now)
	sv, err := store.Create(lockedSearch(
		Action{Type: ActionEmail, To: []string{"$result.email$"}, Mode: ModeEachRow, Limits: &Limits{MaxPerHour: 4, MaxPerDay: 7}},
		Action{Type: ActionEmail, To: []string{"ops@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	sentBy := func() (int, int) {
		run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
		return run.Actions[0].Sent, run.Actions[0].Limited
	}
	if a, b := sentBy(); a != 3 || b != 0 {
		t.Fatalf("run 1: %d %d", a, b)
	}
	now = now.Add(10 * time.Minute)
	if a, b := sentBy(); a != 1 || b != 2 {
		t.Fatalf("run 2 (hour): %d %d", a, b)
	}
	if hits := sink.notices[len(sink.notices)-1]; hits[0].Limit != "4 per hour" {
		t.Errorf("the notice: %+v", hits)
	}
	now = now.Add(time.Hour)
	if a, b := sentBy(); a != 3 || b != 0 {
		t.Fatalf("run 3 (a new hour): %d %d", a, b)
	}
	now = now.Add(2 * time.Hour)
	if a, b := sentBy(); a != 0 || b != 3 {
		t.Fatalf("run 4 (day): %d %d", a, b)
	}
	if hits := sink.notices[len(sink.notices)-1]; hits[0].Limit != "7 per day" {
		t.Errorf("the notice: %+v", hits)
	}
	st := s.States()[sv.ID]
	if _, ok := st.Sent["2:email"]; ok || len(st.Sent["1:email"]) != 3 {
		t.Errorf("the counts: %+v", st.Sent)
	}
	if c := s.SentCounts(sv, now); c[0] != [2]int{0, 7} {
		t.Errorf("SentCounts: %v", c)
	}
	now = now.Add(25 * time.Hour)
	if a, b := sentBy(); a != 3 || b != 0 {
		t.Fatalf("a day later: %d %d", a, b)
	}
	if st := s.States()[sv.ID]; len(st.Sent["1:email"]) != 1 {
		t.Errorf("the old counts stayed: %+v", st.Sent)
	}
}

// A webhook for each row: the query's tokens URL-encoded, the added
// fields typed, every row its own POST (no row tokens: the row is what
// makes two sends differ), the host never moved.
func TestEachRowWebhook(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	var queries []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		got = append(got, body)
		queries = append(queries, r.URL.Query())
		mu.Unlock()
	}))
	defer srv.Close()
	res := &Result{Count: 3, Columns: []string{"user", "count"}, Rows: []map[string]any{{"user": "a&b=c", "count": 1}, {"user": "b", "count": 2}, {"user": "b", "count": 2}}}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: res}, &ccMail{}, nil, nil)
	sv, err := store.Create(lockedSearch(
		Action{Type: ActionWebhook, URL: srv.URL + "/hook?user=$result.user$&sev=$alert.severity$", Mode: ModeEachRow, BodyFields: map[string]string{"n": "$result.count$", "summary": "$user$ ($alert.title$)"}},
		Action{Type: ActionWebhook, URL: srv.URL + "/plain", Mode: ModeEachRow}))
	if err != nil {
		t.Fatal(err)
	}
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run.Actions[0].Sent != 2 || run.Actions[0].Duplicates != 1 || run.Actions[1].Sent != 2 || run.Actions[1].Duplicates != 1 {
		t.Errorf("the outcomes: %+v", run.Actions)
	}
	if run.Actions[0].Target != notify.Redact(srv.URL) {
		t.Errorf("the target is %q", run.Actions[0].Target)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 4 || queries[0].Get("user") != "a&b=c" || queries[0].Get("b") != "" || queries[0].Get("sev") != "high" {
		t.Fatalf("got %v %v", got, queries)
	}
	if got[0]["n"] != float64(1) || got[0]["summary"] != "a&b=c (Accounts locked)" || got[0]["row"] != float64(1) || len(got[0]["results"].([]any)) != 1 {
		t.Errorf("the body: %v", got[0])
	}
}

// Chat and paging actions get their message rendered against the row.
func TestChatMessage(t *testing.T) {
	n := &fakeNotifier{}
	store, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Store: store, Runner: &fakeRunner{result: userRows(2)}, Notifier: n, Logger: logx.Discard()})
	sv, err := store.Create(lockedSearch(Action{Type: ActionSlack, Destination: "soc", Message: "$result.user$ locked on $host$", Mode: ModeEachRow}))
	if err != nil {
		t.Fatal(err)
	}
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run.Actions[0].Sent != 2 || len(n.sent) != 2 || n.sent[0].firing.Payload.Message != "u0 locked on web-1" || len(n.sent[1].firing.Rows) != 1 || n.sent[1].firing.Rows[0]["user"] != "u1" {
		t.Errorf("chat: %+v %+v", run.Actions, n.sent)
	}
	f := WithMessage(Action{Message: "for $result.user$"}, Firing{Payload: Payload{Message: "2 results"}, Rows: userRows(2).Rows})
	if f.Payload.Message != "for u0" {
		t.Errorf("WithMessage: %q", f.Payload.Message)
	}
}

// fileStore is a state store in a fresh directory.
func fileStore(t *testing.T) state.Store {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// An action with copies needs a mailer that sends them.
func TestCcNeedsCcMailer(t *testing.T) {
	m := &fakeMail{on: true}
	s, store := newScheduler(t, &fakeRunner{rows: 1}, m)
	sv := alertSearch()
	sv.Alert.Condition = CondResults
	sv.Alert.Actions = []Action{{Type: ActionEmail, To: []string{"a@example.com"}, Cc: []string{"b@example.com"}}}
	sv, err := store.Create(sv)
	if err != nil {
		t.Fatal(err)
	}
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !strings.Contains(run.Actions[0].Error, "cannot send copies") {
		t.Errorf("%+v", run.Actions[0])
	}
}

// The ceiling holds whatever the action says, once included.
func TestCeiling(t *testing.T) {
	m := &ccMail{}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: userRows(SendCeiling + 5)}, m, &limitSink{}, nil)
	sv, err := store.Create(lockedSearch(Action{Type: ActionEmail, To: []string{"$email$"}, Mode: ModeEachRow, Limits: &Limits{MaxPerRun: SendCeiling}}))
	if err != nil {
		t.Fatal(err)
	}
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if ar := run.Actions[0]; ar.Sent != SendCeiling || ar.Limited != 5 || len(ar.To) != MaxResultTo || len(m.all()) != SendCeiling {
		t.Errorf("the ceiling: sent %d limited %d to %d", ar.Sent, ar.Limited, len(ar.To))
	}
}

// The preview renders what a run would send, with the same counts, and
// sends and counts nothing.
func TestPreview(t *testing.T) {
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	m := &ccMail{}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: userRows(4)}, m, &limitSink{}, &now)
	sv, err := store.Create(lockedSearch(
		Action{Type: ActionEmail, To: []string{"$result.email$"}, Subject: "Hi $user$", Mode: ModeEachRow, Limits: &Limits{MaxPerRun: 3, MaxPerHour: 5}},
		Action{Type: ActionWebhook, URL: "https://hooks.example.com/SECRET?u=$result.user$&k=key", BodyFields: map[string]string{"n": "$alert.count$"}},
		Action{Type: ActionIndex}))
	if err != nil {
		t.Fatal(err)
	}
	s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	before := len(m.all())
	pv := s.Preview(sv, *userRows(30), nil)
	if len(m.all()) != before {
		t.Fatal("the preview sent mail")
	}
	e := pv[0]
	if e.Mode != ModeEachRow || e.RunLimit != 3 || e.SentHour != 3 || e.WouldSend != 2 || e.Limited != 28 || e.Limit != "5 per hour" || len(e.Sends) != 2 ||
		e.Sends[0].Subject != "Hi u0" || !slices.Equal(e.Sends[0].To, []string{"u0@example.com"}) || e.Sends[0].Row != 1 || !strings.Contains(e.Sends[0].Body, "Row 1 of 30") {
		t.Errorf("the email's preview: %+v", e)
	}
	w := pv[1]
	if w.Mode != ModeOnce || w.WouldSend != 1 || len(w.Sends) != 1 || w.Sends[0].URL != "https://hooks.example.com/…?u=u0" || w.Sends[0].Fields["n"] != 30 {
		t.Errorf("the webhook's preview: %+v", w)
	}
	if pv[2].WouldSend != 1 || !strings.HasPrefix(pv[2].Sends[0].Text, "An event in index=_alerts") {
		t.Errorf("the index's preview: %+v", pv[2])
	}
	if st := s.States()[sv.ID]; sentSince(st.Sent["1:email"], now.Add(-time.Hour)) != 3 {
		t.Errorf("the preview counted: %+v", st.Sent)
	}
}

// The counts live in the state store: a second engine (a new leader on
// a cluster, a restart) reads them and keeps to the same hourly limit.
func TestLimitsOnClickHouseBackend(t *testing.T) {
	st := statetest.Store(t)
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	m := &ccMail{}
	one, store := tokenScheduler(t, st, &fakeRunner{result: userRows(3)}, m, &limitSink{}, &now)
	sv, err := store.Create(lockedSearch(Action{Type: ActionEmail, To: []string{"$email$"}, Mode: ModeEachRow, Limits: &Limits{MaxPerHour: 4}}))
	if err != nil {
		t.Fatal(err)
	}
	if run, _ := one.RunNow(context.Background(), sv, Actor{User: "jdoe"}); run.Actions[0].Sent != 3 {
		t.Fatalf("the first engine: %+v", run.Actions)
	}
	now = now.Add(5 * time.Minute)
	sink := &limitSink{}
	two, _ := tokenScheduler(t, st, &fakeRunner{result: userRows(3)}, m, sink, &now)
	run, _ := two.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run.Actions[0].Sent != 1 || run.Actions[0].Limited != 2 || len(sink.notices) != 1 {
		t.Errorf("the second engine: %+v", run.Actions)
	}
	states, err := ReadStates(st)
	if err != nil || sentSince(states[sv.ID].Sent["1:email"], now.Add(-time.Hour)) != 4 {
		t.Errorf("stored: %v %+v", err, states[sv.ID].Sent)
	}
}

// An alert stored before tokens existed runs as it did: one message to
// its addresses with the alert's body, nothing counted.
func TestOldActionsUnchanged(t *testing.T) {
	m := &ccMail{}
	s, store := tokenScheduler(t, fileStore(t), &fakeRunner{result: userRows(3)}, m, nil, nil)
	sv, err := store.Create(lockedSearch(Action{Type: ActionEmail, To: []string{"ops@example.com", "Oncall <oncall@example.com>"}, Subject: "Costs $5"}))
	if err != nil {
		t.Fatal(err)
	}
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	got := m.all()
	if len(got) != 1 || !slices.Equal(got[0].to, []string{"ops@example.com", "Oncall <oncall@example.com>"}) || got[0].subject != "Costs $5" || !strings.HasPrefix(got[0].body, "Accounts locked\n\nSeverity: high") {
		t.Errorf("sent: %+v", got)
	}
	if ar := run.Actions[0]; ar.Target != "ops@example.com, Oncall <oncall@example.com>" || ar.Sent != 1 || run.Limited != 0 {
		t.Errorf("the outcome: %+v", ar)
	}
	if st := s.States()[sv.ID]; st.Sent != nil {
		t.Errorf("counted: %+v", st.Sent)
	}
}
