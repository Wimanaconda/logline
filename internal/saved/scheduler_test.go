// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/notify"
)

// fakeRunner answers every search with rows rows, records the inserts
// and the audit events, and serves a health report.
type fakeRunner struct {
	mu       sync.Mutex
	rows     int
	fail     bool
	ran      []string
	inserted []map[string]any
	audited  []string
	report   health.Report
	healthN  int
	ranges   []string
	// hosts, when set, makes the rows {host, count}: one per entry.
	hosts []string
	// result, when set, is the answer.
	result *Result
}

func (f *fakeRunner) RunSearch(ctx context.Context, s Search, a Actor) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = append(f.ran, s.ID+"/"+a.Via)
	f.ranges = append(f.ranges, s.Earliest+".."+s.Latest)
	if f.fail {
		return Result{}, errors.New("ClickHouse is down")
	}
	if f.result != nil {
		return *f.result, nil
	}
	if f.hosts != nil {
		res := Result{Count: len(f.hosts), Columns: []string{"host", "count"}}
		for i, h := range f.hosts {
			row := map[string]any{"count": i + 1}
			if h != "" {
				row["host"] = h
			}
			res.Rows = append(res.Rows, row)
		}
		return res, nil
	}
	res := Result{Count: f.rows, Columns: []string{"count"}}
	for i := 0; i < f.rows; i++ {
		res.Rows = append(res.Rows, map[string]any{"count": i + 1})
	}
	return res, nil
}

func (f *fakeRunner) Health(ctx context.Context) health.Report {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.healthN++
	return f.report
}

func (f *fakeRunner) Insert(ctx context.Context, rows []map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inserted = append(f.inserted, rows...)
	return nil
}

func (f *fakeRunner) Audit(a Actor, event, target string, err error, details map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audited = append(f.audited, event+":"+target+":"+a.Via)
}

type fakeMail struct {
	mu   sync.Mutex
	sent []string
	atts [][]notify.Attachment
	on   bool
}

func (m *fakeMail) Configured() bool { return m.on }
func (m *fakeMail) Send(ctx context.Context, to []string, subject, body string, atts ...notify.Attachment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, strings.Join(to, ",")+"|"+subject+"|"+body)
	m.atts = append(m.atts, atts)
	return nil
}

func newScheduler(t *testing.T, r *fakeRunner, m *fakeMail) (*Scheduler, *Store) {
	t.Helper()
	store, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The built-ins would run too; the tests want only their own.
	all, _ := store.List()
	for _, sv := range all {
		store.Delete(sv.ID)
	}
	s := New(Options{Store: store, Runner: r, Mail: m, Logger: logx.Discard(), Hostname: "host1", BaseURL: func() string { return "https://logline.example.test/" }})
	return s, store
}

func TestRunNowAndActions(t *testing.T) {
	var hook map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewDecoder(r.Body).Decode(&hook) }))
	defer srv.Close()
	r := &fakeRunner{rows: 12}
	m := &fakeMail{on: true}
	s, store := newScheduler(t, r, m)
	sv := alertSearch()
	sv.Alert.Actions[1].URL = srv.URL + "/hook"
	sv, err := store.Create(sv)
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if err != nil {
		t.Fatal(err)
	}
	if !run.Fired || run.Count != 12 || run.Via != "manual" || run.By != "jdoe" || run.Message != "12 results, > 10" || len(run.Actions) != 3 {
		t.Fatalf("run: %+v", run)
	}
	for _, a := range run.Actions {
		if a.Error != "" {
			t.Errorf("action %s failed: %s", a.Type, a.Error)
		}
	}
	if run.Actions[1].Target != "http://"+strings.TrimPrefix(srv.URL, "http://") || strings.Contains(run.Actions[1].Target, "/hook") {
		t.Errorf("webhook target = %q", run.Actions[1].Target)
	}
	// The index action wrote one event with the alert's fields.
	if len(r.inserted) != 1 {
		t.Fatalf("inserted %d", len(r.inserted))
	}
	ev := r.inserted[0]
	fields := ev["fields"].(map[string]any)
	if ev["index"] != Index || ev["sourcetype"] != Sourcetype || ev["host"] != "host1" || fields["alert"] != sv.ID || fields["severity"] != "high" || fields["count"] != 12 {
		t.Errorf("event = %v", ev)
	}
	if !strings.Contains(ev["_raw"].(string), `alert=errors-in-app severity=high count=12 title="Errors in app"`) {
		t.Errorf("_raw = %v", ev["_raw"])
	}
	if link := fields["link"].(string); !strings.HasPrefix(link, "https://logline.example.test/#") || !strings.Contains(link, "q=index%3Dapp") {
		t.Errorf("link = %v", fields["link"])
	}
	// The webhook got the payload with the rows.
	if hook["alert"] != sv.ID || hook["count"].(float64) != 12 || len(hook["results"].([]any)) != 12 {
		t.Errorf("webhook payload = %v", hook)
	}
	// The email went to the recipient with the default subject.
	if len(m.sent) != 1 || !strings.HasPrefix(m.sent[0], "ops@example.test|[Logline] high: Errors in app|Errors in app") || !strings.Contains(m.sent[0], "  count=1\n") {
		t.Errorf("mail = %v", m.sent)
	}
	if len(r.audited) != 1 || r.audited[0] != "alert.fired:"+sv.ID+":manual" {
		t.Errorf("audited = %v", r.audited)
	}
	// The state file has the run; a second run inside the throttle is
	// suppressed; after it, it fires again.
	st := s.States()[sv.ID]
	if st.LastFired.IsZero() || len(st.Runs) != 1 || st.LastCount != 12 {
		t.Errorf("state = %+v", st)
	}
	run2, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run2.Fired || !run2.Suppressed || len(r.inserted) != 1 {
		t.Errorf("inside the throttle: %+v", run2)
	}
	s.o.Now = func() time.Time { return time.Now().Add(time.Hour) }
	run3, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !run3.Fired || len(r.inserted) != 2 {
		t.Errorf("after the throttle: %+v", run3)
	}
	// Fewer results than the condition asks: nothing fires.
	r.rows = 3
	run4, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run4.Fired || run4.Suppressed || run4.Count != 3 {
		t.Errorf("below the count: %+v", run4)
	}
	// A failing search is recorded and counted.
	r.fail = true
	run5, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run5.Error == "" || s.States()[sv.ID].Failures != 1 || s.States()[sv.ID].LastError == "" {
		t.Errorf("failed run: %+v %+v", run5, s.States()[sv.ID])
	}
	sum := Summarize([]Search{sv}, s.States())
	if sum.Scheduled != 1 || len(sum.Failing) != 1 || sum.Failing[0] != sv.ID {
		t.Errorf("summary = %+v", sum)
	}
	// Email not set up: the action fails, the run still fires.
	r.fail, r.rows, m.on = false, 20, false
	s.o.Now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	run6, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !run6.Fired || run6.Actions[2].Error == "" || !strings.Contains(run6.Actions[2].Error, "not set up") {
		t.Errorf("without mail: %+v", run6)
	}
	if sum := Summarize([]Search{sv}, s.States()); len(sum.ActionsFailing) != 1 {
		t.Errorf("summary with a failed action = %+v", sum)
	}
}

func TestHealthAlertAndTick(t *testing.T) {
	r := &fakeRunner{rows: 0, report: health.Report{{Name: "disk", Status: health.Warn, Message: "12% free", Fix: "add a disk"}, {Name: "clickhouse", Status: health.OK, Message: "answers"}}}
	s, store := newScheduler(t, r, nil)
	disk := Builtins()[0] // disk-space, every 5 minutes, warn
	disk.Alert.ThrottleS = 0
	ch := Builtins()[2] // clickhouse-down, every 5 minutes
	off := Builtins()[1]
	off.Schedule.Enabled = false
	hourly := Search{Title: "Hourly", Owner: "jdoe", Query: "index=app", Schedule: &Schedule{Cron: "0 * * * *", Enabled: true}}
	for _, sv := range []Search{disk, ch, off, hourly} {
		if _, err := store.Create(sv); err != nil {
			t.Fatal(err)
		}
	}
	// 20:55 names the five-minute ones, not the hourly; the disabled one
	// never runs; the health report is read once for the tick.
	at := time.Date(2026, 11, 8, 20, 55, 0, 0, time.UTC)
	s.Tick(context.Background(), at)
	states := s.States()
	if st := states["disk-space"]; len(st.Runs) != 1 || !st.Runs[0].Fired || st.Runs[0].Via != "schedule" || !strings.HasPrefix(st.Runs[0].Message, "WARN disk: 12% free") {
		t.Errorf("disk: %+v", st)
	}
	if st := states["clickhouse-down"]; len(st.Runs) != 1 || st.Runs[0].Fired || st.Runs[0].Count != 0 {
		t.Errorf("clickhouse: %+v", st)
	}
	if _, ok := states["input-silent"]; ok {
		t.Error("the disabled alert ran")
	}
	if _, ok := states["hourly"]; ok {
		t.Error("the hourly search ran at :55")
	}
	if r.healthN != 1 {
		t.Errorf("the health report was read %d times", r.healthN)
	}
	if len(r.inserted) != 1 || r.inserted[0]["fields"].(map[string]any)["health"] != "disk" {
		t.Errorf("inserted = %v", r.inserted)
	}
	// The hour: the hourly search runs as its owner.
	s.Tick(context.Background(), time.Date(2026, 11, 8, 21, 0, 0, 0, time.UTC))
	if st := s.States()["hourly"]; len(st.Runs) != 1 || st.Runs[0].Fired || st.Runs[0].Error != "" {
		t.Errorf("hourly: %+v", st)
	}
	found := false
	for _, x := range r.ran {
		if x == "hourly/schedule" {
			found = true
		}
	}
	if !found {
		t.Errorf("ran = %v", r.ran)
	}
	// A check that does not exist is a failed run, and fail-only alerts
	// stay quiet on warn.
	ghost := Search{Title: "Ghost", Owner: "logline", Health: "ghost", Schedule: &Schedule{Cron: "* * * * *", Enabled: true}, Alert: &Alert{}}
	failOnly := Search{Title: "Disk fail only", Owner: "logline", Health: "disk", Schedule: &Schedule{Cron: "* * * * *", Enabled: true}, Alert: &Alert{Status: "fail"}}
	g, _ := store.Create(ghost)
	f, _ := store.Create(failOnly)
	run, _ := s.RunNow(context.Background(), g, Actor{User: "admin"})
	if !strings.Contains(run.Error, `no health check named "ghost"`) {
		t.Errorf("ghost: %+v", run)
	}
	run, _ = s.RunNow(context.Background(), f, Actor{User: "admin"})
	if run.Fired || run.Error != "" {
		t.Errorf("fail-only on warn: %+v", run)
	}
	// A built-in alert on a check this host does not report (the backup
	// target's access, with no target set) has nothing to tell; it is not
	// a failed run every hour (#456).
	res, msg, err := s.healthResult(context.Background(), Search{Builtin: true, Health: "backup target access", Alert: &Alert{}}, &healthCache{})
	if err != nil || res.Count != 0 || msg != "" {
		t.Errorf("built-in on an absent check: %+v %q %v", res, msg, err)
	}
	// A deleted search's state goes at the next tick.
	store.Delete(g.ID)
	s.Tick(context.Background(), time.Date(2026, 11, 8, 21, 3, 0, 0, time.UTC))
	if _, ok := s.States()[g.ID]; ok {
		t.Error("the deleted search kept its state")
	}
	if st := s.States()[f.ID]; len(st.Runs) != 2 {
		t.Errorf("the every-minute alert did not run at the tick: %+v", st)
	}
}

func TestText(t *testing.T) {
	p := Payload{Title: "T", Severity: "low", Message: "3 results", Count: 3, Query: "index=a", Earliest: "-1h", Latest: "now", Host: "h", Columns: []string{"a", "b"}, Results: []map[string]any{{"a": 1, "b": "x"}}}
	got := Text(p)
	for _, want := range []string{"T\n", "Severity: low", "Search: index=a", "Results (3, the first 1):", "  a=1  b=x\n", "-- Logline on h"} {
		if !strings.Contains(got, want) {
			t.Errorf("text lacks %q:\n%s", want, got)
		}
	}
}

func TestCatchup(t *testing.T) {
	r := &fakeRunner{}
	s, store := newScheduler(t, r, &fakeMail{})
	sv, err := store.Create(Search{Title: "Nightly", Owner: "jdoe", Query: "index=app | stats count", Earliest: "-1d@d", Latest: "@d",
		Schedule: &Schedule{Cron: "0 0 * * *", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	// Three days later at 10:17: the newest missed midnight runs once,
	// over the day before it.
	now := sv.UpdatedAt.Add(72 * time.Hour).Truncate(24 * time.Hour).Add(10*time.Hour + 17*time.Minute)
	s.o.Now = func() time.Time { return now }
	leader := true
	s.o.Leader = func() bool { return leader }
	s.Tick(context.Background(), now)
	midnight := now.Truncate(24 * time.Hour)
	want := fmt.Sprintf("%d..%d", midnight.Add(-24*time.Hour).Unix(), midnight.Unix())
	if len(r.ran) != 1 || r.ran[0] != sv.ID+"/catchup" || r.ranges[0] != want {
		t.Fatalf("ran %v %v, want one catch-up over %s", r.ran, r.ranges, want)
	}
	run := s.States()[sv.ID].Runs[0]
	if run.Via != "catchup" || !run.Due.Equal(midnight) || run.By != "" {
		t.Errorf("run = %+v", run)
	}
	// Only the first tick looks back.
	now = now.Add(time.Minute)
	s.Tick(context.Background(), now)
	if len(r.ran) != 1 {
		t.Errorf("second tick ran %v", r.ran)
	}
	// Losing and regaining the lead looks again: nothing was missed since
	// the catch-up ran, until a midnight passes while another node leads.
	leader = false
	s.Tick(context.Background(), now)
	leader = true
	s.Tick(context.Background(), now.Add(time.Minute))
	if len(r.ran) != 1 {
		t.Errorf("after regaining the lead with nothing missed: %v", r.ran)
	}
	leader = false
	s.Tick(context.Background(), now)
	now = now.Add(24 * time.Hour)
	s.o.Now = func() time.Time { return now }
	leader = true
	s.Tick(context.Background(), now)
	if len(r.ran) != 2 || r.ran[1] != sv.ID+"/catchup" {
		t.Errorf("after a midnight under another leader: %v", r.ran)
	}
	// A search whose minute is the tick's runs as scheduled, not twice.
	r.ran = nil
	s2, _ := newScheduler(t, r, &fakeMail{})
	s2.o.Store = store
	s2.o.Now = func() time.Time { return now }
	s2.Tick(context.Background(), now.Add(24*time.Hour).Truncate(24*time.Hour))
	if len(r.ran) != 1 || r.ran[0] != sv.ID+"/schedule" {
		t.Errorf("due this minute: %v", r.ran)
	}
}

func TestMissedFloor(t *testing.T) {
	c, _ := ParseCron("0 * * * *")
	now := time.Date(2026, 11, 10, 12, 30, 0, 0, time.UTC)
	sv := Search{Schedule: &Schedule{Cron: "0 * * * *", Enabled: true}, UpdatedAt: now.Add(-10 * time.Minute)}
	if got := Missed(sv, c, now, time.Time{}); !got.IsZero() {
		t.Errorf("changed after the last due time: %v", got)
	}
	sv.UpdatedAt = now.Add(-90 * 24 * time.Hour)
	if got := Missed(sv, c, now, now.Add(-20*time.Minute)); !got.IsZero() {
		t.Errorf("ran after the last due time: %v", got)
	}
	if got := Missed(sv, c, now, now.Add(-40*time.Minute)); !got.Equal(now.Truncate(time.Hour)) {
		t.Errorf("missed 12:00: %v", got)
	}
	monthly, _ := ParseCron("0 0 1 1 *")
	if got := Missed(sv, monthly, now, time.Time{}); !got.IsZero() {
		t.Errorf("beyond the window: %v", got)
	}
}

// TestCatchupAfterAnotherLeader: an engine that takes the lead back reads
// the runs the other leader recorded, so it does not run again a minute
// that was run.
func TestCatchupAfterAnotherLeader(t *testing.T) {
	r1, r2 := &fakeRunner{}, &fakeRunner{}
	s1, store := newScheduler(t, r1, &fakeMail{})
	s2 := New(Options{Store: store, Runner: r2, Logger: logx.Discard()})
	sv, err := store.Create(Search{Title: "Every two", Owner: "jdoe", Query: "index=app", Schedule: &Schedule{Cron: "*/2 * * * *", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	at := sv.UpdatedAt.Add(time.Hour).Truncate(time.Hour) // a minute the cron names
	lead1, lead2 := true, false
	s1.o.Leader, s2.o.Leader = func() bool { return lead1 }, func() bool { return lead2 }
	s1.o.Now = func() time.Time { return at }
	s1.Tick(context.Background(), at) // s1 runs hh:00 (and loads the states)
	lead1, lead2 = false, true
	s1.Tick(context.Background(), at.Add(2*time.Minute))
	s2.o.Now = func() time.Time { return at.Add(2 * time.Minute) }
	s2.Tick(context.Background(), at.Add(2*time.Minute)) // s2 runs hh:02
	lead1, lead2 = true, false
	s1.o.Now = func() time.Time { return at.Add(3 * time.Minute) }
	s1.Tick(context.Background(), at.Add(3*time.Minute)) // nothing was missed
	if len(r1.ran) != 1 || r1.ran[0] != sv.ID+"/schedule" || len(r2.ran) != 1 || r2.ran[0] != sv.ID+"/schedule" {
		t.Errorf("s1 ran %v, s2 ran %v", r1.ran, r2.ran)
	}
}

// TestCatchupEarlyTimer: a run whose timer fired a moment before its
// minute covers that minute; a restart right after it catches up nothing.
func TestCatchupEarlyTimer(t *testing.T) {
	r := &fakeRunner{}
	s, store := newScheduler(t, r, &fakeMail{})
	sv, err := store.Create(Search{Title: "Every five", Owner: "jdoe", Query: "index=app", Schedule: &Schedule{Cron: "*/5 * * * *", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	minute := sv.UpdatedAt.Add(time.Hour).Truncate(time.Hour)
	s.o.Now = func() time.Time { return minute.Add(-3 * time.Millisecond) }
	s.Tick(context.Background(), minute)
	st := s.States()[sv.ID]
	if !st.LastDue.Equal(minute) || !st.LastRun.Before(minute) || !st.Runs[0].Due.Equal(minute) {
		t.Fatalf("state = %+v", st)
	}
	restarted := New(Options{Store: store, Runner: r, Logger: logx.Discard(), Now: func() time.Time { return minute.Add(time.Minute) }})
	restarted.Tick(context.Background(), minute.Add(time.Minute))
	if len(r.ran) != 1 {
		t.Errorf("ran %v; the minute had run", r.ran)
	}
}

func TestThrottleFields(t *testing.T) {
	r := &fakeRunner{hosts: []string{"web-1", "web-2", "web-1"}}
	m := &fakeMail{on: true}
	s, store := newScheduler(t, r, m)
	sv, err := store.Create(Search{Title: "Errors by host", Owner: "jdoe", Query: "index=web status>=500 | stats count by host",
		Schedule: &Schedule{Cron: "*/5 * * * *", Enabled: true},
		Alert: &Alert{Condition: CondResults, Severity: "high", ThrottleS: 3600, ThrottleFields: []string{" host ", "host"},
			Actions: []Action{{Type: ActionIndex}, {Type: ActionEmail, To: []string{"ops@example.test"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := sv.Alert.ThrottleFields; len(got) != 1 || got[0] != "host" {
		t.Fatalf("fields = %v", got)
	}
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	s.o.Now = func() time.Time { return now }
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	// Two hosts: two firings, each with its own rows.
	if !run.Fired || run.Groups != 2 || run.Held != 0 || len(run.Actions) != 4 || run.Actions[0].Group != "host=web-1" || run.Actions[2].Group != "host=web-2" {
		t.Fatalf("run = %+v", run)
	}
	if len(r.inserted) != 2 {
		t.Fatalf("inserted %d", len(r.inserted))
	}
	f0 := r.inserted[0]["fields"].(map[string]any)
	if f0["host"] != "web-1" || f0["group"] != "host=web-1" || f0["count"] != 2 || !strings.Contains(f0["message"].(string), "host=web-1: 2 results") {
		t.Errorf("first event = %v", f0)
	}
	if len(m.sent) != 2 || !strings.Contains(m.sent[1], "|[Logline] high: Errors by host (host=web-2)|") || !strings.Contains(m.sent[1], "For: host=web-2") {
		t.Errorf("mail = %v", m.sent)
	}
	// Half an hour later web-1 is still throttled, web-3 is new.
	now = now.Add(30 * time.Minute)
	r.hosts = []string{"web-1", "web-3"}
	run, _ = s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !run.Fired || run.Groups != 1 || run.Held != 1 || run.HeldMatches != 1 || run.Actions[0].Group != "host=web-3" ||
		!strings.HasSuffix(run.Message, "; 1 acted, 1 held by the throttle (1 match counted for the next alert)") {
		t.Errorf("second run = %+v", run)
	}
	// Only held combinations: the run is held.
	r.hosts = []string{"web-1"}
	run, _ = s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run.Fired || !run.Suppressed || run.Held != 1 {
		t.Errorf("held run = %+v", run)
	}
	if h := s.States()[sv.ID].Held; len(h) != 1 || h[`["web-1"]`].Matches != 2 || h[`["web-1"]`].Runs != 2 {
		t.Errorf("held = %+v", h)
	}
	// After the hour web-1 acts again, with what was held meanwhile,
	// and the state forgot the old times.
	now = now.Add(31 * time.Minute)
	before := len(r.inserted)
	run, _ = s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !run.Fired || run.Groups != 1 {
		t.Errorf("after the throttle = %+v", run)
	}
	if len(r.inserted) != before+1 {
		t.Fatalf("inserted %d", len(r.inserted)-before)
	}
	if f := r.inserted[before]["fields"].(map[string]any); f["suppressed"] != 2 || f["suppressed_runs"] != 2 || f["suppressed_since"] != "2026-11-10T12:30:00Z" ||
		!strings.Contains(f["message"].(string), "; 2 matches in 2 runs held by the suppression window since 2026-11-10 12:30:00 UTC") {
		t.Errorf("the event after the hold = %v", f)
	}
	if h := s.States()[sv.ID].Held; len(h) != 0 {
		t.Errorf("held after the firing = %+v", h)
	}
	if g := s.States()[sv.ID].Groups; len(g) != 2 {
		t.Errorf("groups kept = %v", g) // web-1 now, web-3 30 minutes ago; web-2 pruned
	}
	// More combinations than a run acts on: the rest wait.
	r.hosts = nil
	for i := 0; i < MaxGroupsPerRun+5; i++ {
		r.hosts = append(r.hosts, fmt.Sprintf("db-%d", i))
	}
	r.hosts = append(r.hosts, "")
	run, _ = s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run.Groups != MaxGroupsPerRun || run.Deferred != 6 {
		t.Errorf("capped run = %+v", run)
	}
	run, _ = s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if run.Groups != 6 || run.Held != MaxGroupsPerRun {
		t.Errorf("the rest = groups %d held %d deferred %d", run.Groups, run.Held, run.Deferred)
	}
}

func TestThrottleFieldsValidation(t *testing.T) {
	sv := Search{Title: "x", Owner: "a", Health: "disk", Schedule: &Schedule{Cron: "* * * * *", Enabled: true},
		Alert: &Alert{Condition: CondHealth, ThrottleFields: []string{"host"}}}
	if err := sv.Validate(); err == nil || !strings.Contains(err.Error(), "no rows") {
		t.Errorf("health with fields: %v", err)
	}
	sv = Search{Title: "x", Owner: "a", Query: "index=x", Schedule: &Schedule{Cron: "* * * * *", Enabled: true},
		Alert: &Alert{ThrottleFields: []string{"a", "b", "c", "d", "e", "f"}}}
	if err := sv.Validate(); err == nil {
		t.Error("six fields accepted")
	}
	sv.Alert.ThrottleFields = []string{"bad field"}
	if err := sv.Validate(); err == nil {
		t.Error("a field with a space accepted")
	}
}

func TestGroupRows(t *testing.T) {
	rows := []map[string]any{{"host": "a", "src": 1}, {"host": "b"}, {"host": "a", "src": 1}, {"src": 2}}
	g := GroupRows(rows, []string{"host", "src"})
	if len(g) != 3 || g[0].Label != "host=a src=1" || len(g[0].Rows) != 2 || g[1].Label != "host=b src=" || g[2].Label != "host= src=2" {
		t.Errorf("groups = %+v", g)
	}
}

func TestReport(t *testing.T) {
	r := &fakeRunner{rows: 0}
	m := &fakeMail{on: true}
	s, store := newScheduler(t, r, m)
	sv, err := store.Create(Search{Title: "Daily errors", Owner: "jdoe", Query: "index=web status>=500 | stats count by host",
		Schedule: &Schedule{Cron: "0 7 * * *", Enabled: true},
		Alert: &Alert{Condition: CondAlways, ThrottleS: 3600, ThrottleFields: []string{"host"},
			Actions: []Action{{Type: ActionEmail, To: []string{"ops@example.test"}, AttachCSV: true}, {Type: ActionIndex, AttachCSV: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	if sv.Kind() != "report" || sv.Alert.ThrottleS != 0 || sv.Alert.ThrottleFields != nil || sv.Alert.Actions[1].AttachCSV {
		t.Fatalf("report = %+v %+v", sv.Alert, sv.Alert.Actions)
	}
	// No rows: a report acts anyway, and twice in a row (no throttle).
	for i := 0; i < 2; i++ {
		run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
		if !run.Fired || run.Message != "no results" {
			t.Fatalf("run %d = %+v", i, run)
		}
	}
	if len(m.sent) != 2 || len(m.atts[0]) != 1 || string(m.atts[0][0].Data) != "count\r\n" && string(m.atts[0][0].Data) != "count\n" {
		t.Fatalf("sent %d, attachments %+v", len(m.sent), m.atts)
	}
	if a := m.atts[0][0]; !strings.HasPrefix(a.Name, "daily-errors-") || !strings.HasSuffix(a.Name, ".csv") || a.ContentType != "text/csv; charset=utf-8" {
		t.Errorf("attachment = %+v", a)
	}
	// Past the row cap the file is cut and the body says so.
	r.rows = MaxCSVRows + 3
	s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	last := m.sent[len(m.sent)-1]
	if !strings.Contains(last, fmt.Sprintf("The attachment has the first %d of the %d rows", MaxCSVRows, MaxCSVRows+3)) {
		t.Errorf("body = %s", last[len(last)-300:])
	}
	if lines := strings.Count(string(m.atts[len(m.atts)-1][0].Data), "\n"); lines != MaxCSVRows+1 {
		t.Errorf("csv lines = %d", lines)
	}
}

func TestCSV(t *testing.T) {
	data, kept := CSV([]string{"host", "msg"}, []map[string]any{{"host": "a", "msg": "x, \"y\""}, {"host": "b"}})
	if kept != 2 || string(data) != "host,msg\na,\"x, \"\"y\"\"\"\nb,\n" {
		t.Errorf("csv %q kept %d", data, kept)
	}
	big := strings.Repeat("x", 1<<20)
	rows := make([]map[string]any, 8)
	for i := range rows {
		rows[i] = map[string]any{"v": big}
	}
	data, kept = CSV([]string{"v"}, rows)
	if kept != 4 || len(data) > MaxCSVBytes {
		t.Errorf("byte cap: kept %d, %d bytes", kept, len(data))
	}
}
