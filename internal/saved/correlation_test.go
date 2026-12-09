// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

func correlationSearch() Search {
	return Search{ID: "sigma-ssh-guessing", Title: "SSH password guessing", Owner: "jdoe", Query: "index=os action=failure | stats count by src",
		Earliest: "-122m@m", Latest: "-1m@m", Detection: "ssh-guessing",
		Correlation: &Correlation{Type: "event_count", GroupBy: []string{"src"}, Metric: "event_count", Timespan: "1h", Events: `index=os action=failure`},
		Schedule:    &Schedule{Cron: "0 * * * *", Enabled: true},
		Alert:       &Alert{Condition: CondResults, Severity: "high", ThrottleS: 3600, ThrottleFields: []string{"src"}, Actions: []Action{{Type: ActionIndex}}}}
}

// TestCorrelationFiring checks a correlation rule's firing says the
// group, the count and the window, and links to the group's events
// over the window.
func TestCorrelationFiring(t *testing.T) {
	r := &fakeRunner{result: &Result{Count: 2, Columns: []string{"src", "event_count", "window_start", "window_end"}, Rows: []map[string]any{
		{"src": "198.51.100.77", "event_count": float64(3), "window_start": 1793637999.314, "window_end": 1793641599.314},
		{"src": "203.0.113.9", "event_count": float64(4), "window_start": 1793634000.0, "window_end": 1793637000.5},
	}}}
	s, store := newScheduler(t, r, &fakeMail{})
	sv, err := store.Create(correlationSearch())
	if err != nil {
		t.Fatal(err)
	}
	s.o.Now = func() time.Time { return time.Date(2026, 11, 2, 18, 0, 0, 0, time.UTC) }
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !run.Fired || run.Groups != 2 || len(r.inserted) != 2 {
		t.Fatalf("run = %+v, inserted %d", run, len(r.inserted))
	}
	if !strings.HasPrefix(run.Message, "2 groups crossed the threshold; src=198.51.100.77: 3 matching events within 1h, 2026-11-02 16:46:39 to 17:46:39 UTC") {
		t.Errorf("message = %q", run.Message)
	}
	f := r.inserted[0]["fields"].(map[string]any)
	if f["src"] != "198.51.100.77" || f["event_count"] != float64(3) || f["window"] != "1h" || f["window_start"] != "2026-11-02T16:46:39Z" ||
		f["window_end"] != "2026-11-02T17:46:39Z" || f["message"] != "src=198.51.100.77: 3 matching events within 1h, 2026-11-02 16:46:39 to 17:46:39 UTC" {
		t.Errorf("event = %v", f)
	}
	link, _ := f["events_link"].(string)
	u, err := url.Parse(link)
	if err != nil || !strings.HasPrefix(link, "https://logline.example.test/#") {
		t.Fatalf("link = %q", link)
	}
	q, _ := url.ParseQuery(u.Fragment)
	if q.Get("q") != `index=os action=failure | search src="198.51.100.77"` || q.Get("earliest") != "2026-11-02T16:46:39Z" || q.Get("latest") != "2026-11-02T17:46:40Z" {
		t.Errorf("link = %v", q)
	}
	// The second group's window ends half a second into its last second.
	f = r.inserted[1]["fields"].(map[string]any)
	if f["window_end"] != "2026-11-02T16:30:00Z" || !strings.Contains(f["events_link"].(string), "latest=2026-11-02T16%3A30%3A01Z") {
		t.Errorf("second event = %v", f)
	}
}

// TestHeldWhole checks an alert held as a whole counts what it held,
// and its next firing reports it.
func TestHeldWhole(t *testing.T) {
	r := &fakeRunner{rows: 2}
	s, store := newScheduler(t, r, &fakeMail{})
	sv, err := store.Create(Search{Title: "Errors", Owner: "jdoe", Query: "index=web status>=500", Schedule: &Schedule{Cron: "*/5 * * * *", Enabled: true},
		Alert: &Alert{Condition: CondResults, Severity: "medium", ThrottleS: 3600, Actions: []Action{{Type: ActionIndex}}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	s.o.Now = func() time.Time { return now }
	if run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"}); !run.Fired {
		t.Fatalf("first run = %+v", run)
	}
	for _, rows := range []int{2, 3} {
		now = now.Add(10 * time.Minute)
		r.rows = rows
		run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
		if run.Fired || !run.Suppressed || run.HeldMatches != rows {
			t.Fatalf("held run = %+v", run)
		}
	}
	now = now.Add(time.Hour)
	r.rows = 1
	run, _ := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !run.Fired || !strings.HasSuffix(run.Message, "1 result; 5 matches in 2 runs held by the suppression window since 2026-11-10 12:10:00 UTC") {
		t.Fatalf("run after the hold = %+v", run)
	}
	f := r.inserted[len(r.inserted)-1]["fields"].(map[string]any)
	if f["suppressed"] != 5 || f["suppressed_runs"] != 2 {
		t.Errorf("event = %v", f)
	}
	if h := s.States()[sv.ID].Held; h != nil {
		t.Errorf("held kept = %v", h)
	}
	if !strings.Contains(Text(Payload{Title: "x", Suppressed: &Held{Matches: 5, Runs: 2, Since: now}}), "Before this alert: 5 matches in 2 runs held by the suppression window since") {
		t.Error("the email does not say what was held")
	}
}

func TestCorrelationValidation(t *testing.T) {
	sv := correlationSearch()
	sv.Detection = ""
	if err := sv.Validate(); err == nil {
		t.Error("a correlation without a detection was accepted")
	}
	sv = correlationSearch()
	sv.Correlation.Events = "index=os | where ("
	if err := sv.Validate(); err == nil {
		t.Error("an events search that does not parse was accepted")
	}
	sv = correlationSearch()
	if err := sv.Validate(); err != nil {
		t.Error(err)
	}
}
