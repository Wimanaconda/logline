// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"context"
	"strings"
	"sync"
	"testing"
)

// fakeSink files a firing as one item per host and answers them.
type fakeSink struct {
	mu    sync.Mutex
	calls int
}

func (k *fakeSink) Firing(ctx context.Context, sv Search, run Run, res Result) []ItemRef {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	var out []ItemRef
	for i, r := range res.Rows {
		h, _ := r["host"].(string)
		out = append(out, ItemRef{ID: int64(100 + i), Entity: map[string]string{"host": h}, Label: "host=" + h, Case: int64(i)})
	}
	return out
}

type sent struct {
	action Action
	firing Firing
}

// fakeNotifier records what it was asked to send.
type fakeNotifier struct {
	mu    sync.Mutex
	sent  []sent
	quiet []string
}

func (n *fakeNotifier) Send(ctx context.Context, sv Search, a Action, f Firing) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !a.Routes(f.Payload.Severity) {
		return "", &SkipError{Reason: "not routed"}
	}
	n.sent = append(n.sent, sent{a, f})
	return a.Destination + " (Slack)", nil
}

func (n *fakeNotifier) Quiet(ctx context.Context, sv Search) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.quiet = append(n.quiet, sv.ID)
}

func TestDestinationActionsValidate(t *testing.T) {
	ok := Action{Type: " Slack ", Destination: "soc", Mention: "@here", Fields: []string{"host", " host", "user"}, Rows: 5, Severities: []string{"Critical", "high"}, Resolve: "inbox", URL: "https://x", To: []string{"a@b"}}
	got, err := ValidateActions([]Action{ok})
	if err != nil {
		t.Fatal(err)
	}
	a := got[0]
	if a.Type != ActionSlack || len(a.Fields) != 2 || a.URL != "" || a.To != nil || strings.Join(a.Severities, ",") != "high,critical" || a.Resolve != "" {
		t.Errorf("normalized: %+v", a)
	}
	if all, _ := ValidateActions([]Action{{Type: "teams", Destination: "t", Severities: Severities}}); all[0].Severities != nil {
		t.Error("every severity is no routing")
	}
	if pd, _ := ValidateActions([]Action{{Type: "pagerduty", Destination: "p", Mention: "@here", Resolve: "clear"}}); pd[0].Mention != "" || pd[0].Resolve != ResolveClear {
		t.Errorf("pagerduty: %+v", pd[0])
	}
	for _, bad := range []Action{{Type: "slack"}, {Type: "slack", Destination: "Bad Id"}, {Type: "chat", Destination: "c", Rows: 21}, {Type: "teams", Destination: "t", Severities: []string{"urgent"}},
		{Type: "pagerduty", Destination: "p", Resolve: "later"}, {Type: "slack", Destination: "s", Fields: []string{"a b"}}} {
		if _, err := ValidateActions([]Action{bad}); err == nil {
			t.Errorf("%+v passed", bad)
		}
	}
	// An index action sheds the chat options.
	if idx, _ := ValidateActions([]Action{{Type: "index", Destination: "x", Rows: 3}}); idx[0].Destination != "" || idx[0].Rows != 0 {
		t.Errorf("index: %+v", idx[0])
	}
}

// TestNotifierGetsTheItems: the inbox hears a firing before the actions
// run, and each chat action gets the items with their links; per field
// value, each combination gets its own; a routing that leaves the
// severity out is skipped, not failed; a quiet run tells the notifier.
func TestNotifierGetsTheItems(t *testing.T) {
	r := &fakeRunner{hosts: []string{"web-1", "web-2"}}
	s, store := newScheduler(t, r, nil)
	k, n := &fakeSink{}, &fakeNotifier{}
	s.o.Sink, s.o.Notifier = k, n
	sv := alertSearch()
	sv.Alert.Condition, sv.Alert.Op, sv.Alert.Value, sv.Alert.ThrottleS = CondResults, "", 0, 0
	sv.Alert.Actions = []Action{{Type: ActionSlack, Destination: "soc"}, {Type: ActionPagerDuty, Destination: "pd", Severities: []string{"critical"}, Resolve: ResolveClear}}
	sv, err := store.Create(sv)
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if err != nil || !run.Fired {
		t.Fatalf("run: %v %+v", err, run)
	}
	if k.calls != 1 || len(n.sent) != 1 {
		t.Fatalf("sink %d, sent %d", k.calls, len(n.sent))
	}
	f := n.sent[0].firing
	if len(f.Items) != 2 || f.Items[0].Link != "https://logline.example.test/#inbox/100" || f.Items[1].CaseLink != "https://logline.example.test/#inbox/cases/1" ||
		f.Payload.Page != "https://logline.example.test/#saved/"+sv.ID || len(f.Rows) != 2 || len(f.Payload.Items) != 2 {
		t.Errorf("the firing: %+v", f)
	}
	if run.Actions[0].Target != "soc (Slack)" || run.Actions[1].Skipped != "not routed" || run.Actions[1].Error != "" {
		t.Errorf("the actions: %+v", run.Actions)
	}
	// Per host: each combination with its own item.
	sv.Alert.ThrottleFields = []string{"host"}
	if sv, err = store.Update(sv, sv.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	n.sent = nil
	if _, err := s.RunNow(context.Background(), sv, Actor{User: "jdoe"}); err != nil {
		t.Fatal(err)
	}
	if len(n.sent) != 2 || len(n.sent[0].firing.Items) != 1 || n.sent[0].firing.Items[0].Label != "host=web-1" || n.sent[1].firing.Items[0].Label != "host=web-2" {
		t.Errorf("per host: %+v", n.sent)
	}
	// Quiet: nothing holds, the PagerDuty action resolves when clear.
	r.hosts = []string{}
	if _, err := s.RunNow(context.Background(), sv, Actor{User: "jdoe"}); err != nil {
		t.Fatal(err)
	}
	if len(n.quiet) != 1 || n.quiet[0] != sv.ID {
		t.Errorf("quiet: %v", n.quiet)
	}
	// Without a notifier the action fails with the reason.
	s.o.Notifier = nil
	r.hosts = []string{"web-9"}
	sv.Alert.ThrottleFields = nil
	if sv, err = store.Update(sv, sv.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	run, _ = s.RunNow(context.Background(), sv, Actor{User: "jdoe"})
	if !strings.Contains(run.Actions[0].Error, "not set up") {
		t.Errorf("no notifier: %+v", run.Actions)
	}
}
