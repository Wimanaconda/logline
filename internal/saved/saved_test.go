// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

func alertSearch() Search {
	return Search{Title: "Errors in app", Owner: "jdoe", Query: "index=app level=error | stats count", Earliest: "-15m",
		Schedule: &Schedule{Cron: "*/5 * * * *", Enabled: true},
		Alert: &Alert{Condition: CondCount, Op: ">", Value: 10, Severity: "high", ThrottleS: 600,
			Actions: []Action{{Type: ActionIndex}, {Type: ActionWebhook, URL: "https://hooks.example.test/a/secret"}, {Type: ActionEmail, To: []string{"ops@example.test"}}}}}
}

func TestValidate(t *testing.T) {
	ok := alertSearch()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.Latest != "now" || ok.Kind() != "alert" || !ok.Scheduled() {
		t.Errorf("normalized: %+v", ok)
	}
	bad := []struct {
		name string
		mod  func(s *Search)
		want string
	}{
		{"no title", func(s *Search) { s.Title = " " }, "title"},
		{"no owner", func(s *Search) { s.Owner = "" }, "owner"},
		{"no query", func(s *Search) { s.Query = "" }, "query or a health"},
		{"both", func(s *Search) { s.Health = "disk" }, "cannot both"},
		{"bad query", func(s *Search) { s.Query = "index=app | stats count by" }, "query:"},
		{"bad earliest", func(s *Search) { s.Earliest = "yesterday-ish" }, "earliest"},
		{"bad cron", func(s *Search) { s.Schedule.Cron = "* * *" }, "schedule"},
		{"bad tz", func(s *Search) { s.Schedule.TZ = "Mars/Olympus" }, "time zone"},
		{"alert without schedule", func(s *Search) { s.Schedule = nil }, "needs a schedule"},
		{"bad condition", func(s *Search) { s.Alert.Condition = "sometimes" }, "condition"},
		{"bad op", func(s *Search) { s.Alert.Op = "~" }, "comparison"},
		{"bad severity", func(s *Search) { s.Alert.Severity = "loud" }, "severity"},
		{"throttle", func(s *Search) { s.Alert.ThrottleS = -1 }, "throttle"},
		{"bad url", func(s *Search) { s.Alert.Actions[1].URL = "ftp://x" }, "action 2"},
		{"no recipient", func(s *Search) { s.Alert.Actions[2].To = nil }, "recipient"},
		{"bad recipient", func(s *Search) { s.Alert.Actions[2].To = []string{"not an address"} }, "recipient"},
		{"bad action", func(s *Search) { s.Alert.Actions[0].Type = "pager" }, "type"},
		{"health condition on a query", func(s *Search) { s.Alert.Condition = CondHealth }, "goes with a health check"},
		{"bad tag", func(s *Search) { s.Tags = []string{"Has Space"} }, "tag"},
		{"bad id", func(s *Search) { s.ID = "Bad_ID" }, "id"},
	}
	for _, c := range bad {
		s := alertSearch()
		c.mod(&s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.want)
		}
	}
	// A health alert.
	h := Search{Title: "Disk", Owner: "logline", Health: "disk", Schedule: &Schedule{Cron: "0 * * * *", Enabled: true}, Alert: &Alert{Severity: "high"}}
	if err := h.Validate(); err != nil || h.Alert.Condition != CondHealth || h.Alert.Status != "warn" {
		t.Errorf("health alert: %v %+v", err, h.Alert)
	}
	h.Alert = nil
	if err := h.Validate(); err == nil {
		t.Error("a health check without an alert passed")
	}
	// A plain saved search, and a scheduled one without an alert.
	p := Search{Title: "Mine", Owner: "jdoe", Query: "index=app"}
	if err := p.Validate(); err != nil || p.Kind() != "saved" || p.Earliest != "-24h" {
		t.Errorf("plain: %v %+v", err, p)
	}
	p.Schedule = &Schedule{Cron: "0 6 * * *"}
	if err := p.Validate(); err != nil || p.Kind() != "scheduled" || p.Scheduled() {
		t.Errorf("scheduled, disabled: %v %+v", err, p)
	}
	if got := p.Schedule.Describe(); got != "every day at 06:00" {
		t.Errorf("describe = %q", got)
	}
	for _, b := range Builtins() {
		if err := b.Validate(); err != nil {
			t.Errorf("built-in %s: %v", b.ID, err)
		}
	}
	if Slug("  Errors in App!! ") != "errors-in-app" || Slug("") != "search" {
		t.Error("Slug")
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	key := secrets.Generate()
	s, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	// The built-ins are seeded once.
	all, err := s.List()
	if err != nil || len(all) != len(Builtins()) {
		t.Fatalf("seeded: %d %v", len(all), err)
	}
	if err := s.Delete("disk-space"); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if all, _ := again.List(); len(all) != len(Builtins())-1 {
		t.Errorf("a deleted built-in came back on open: %d", len(all))
	}
	added, err := s.Seed(true)
	if err != nil || len(added) != 1 || added[0] != "disk-space" {
		t.Errorf("forced seed: %v %v", added, err)
	}
	d, _ := s.Get("disk-space")
	if !d.Builtin || d.Owner != SystemOwner {
		t.Errorf("seeded again: %+v", d)
	}

	created, err := s.Create(alertSearch())
	if err != nil {
		t.Fatal(err)
	}
	if created.ID != "errors-in-app" || created.UpdatedBy != "jdoe" || created.CreatedAt.IsZero() {
		t.Errorf("created: %+v", created)
	}
	second, err := s.Create(alertSearch())
	if err != nil || second.ID != "errors-in-app-2" {
		t.Errorf("second: %+v %v", second, err)
	}
	if _, err := s.Create(Search{ID: "errors-in-app", Title: "x", Owner: "a", Query: "index=a"}); err != ErrExists {
		t.Errorf("duplicate id: %v", err)
	}
	// The webhook URL is sealed in the file and read back in the clear.
	raw, _ := os.ReadFile(filepath.Join(dir, FileName))
	if strings.Contains(string(raw), "hooks.example.test") || !strings.Contains(string(raw), secrets.Prefix) {
		t.Errorf("the url is not sealed: %s", raw)
	}
	got, _ := s.Get(created.ID)
	if got.Alert.Actions[1].URL != "https://hooks.example.test/a/secret" {
		t.Errorf("url read back = %q", got.Alert.Actions[1].URL)
	}
	if _, err := Open(dir, nil); err == nil {
		t.Error("a sealed url opened without the key")
	}
	// Update keeps the owner and fills an empty webhook URL from the
	// stored action; the version must match.
	upd := got
	upd.Owner, upd.Title = "someone-else", "Errors in app, renamed"
	upd.Alert.Actions[1].URL = ""
	if _, err := s.Update(upd, got.UpdatedAt.Add(time.Second)); err != ErrConflict {
		t.Errorf("stale update: %v", err)
	}
	after, err := s.Update(upd, got.UpdatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if after.Owner != "jdoe" || after.Title != "Errors in app, renamed" || after.Alert.Actions[1].URL != "https://hooks.example.test/a/secret" || !after.UpdatedAt.After(got.UpdatedAt) {
		t.Errorf("updated: %+v", after)
	}
	// A restore: the history carries no URLs, so the stored one is kept
	// and an action without one is dropped and named.
	restored := []Search{after, {ID: "new-hook", Title: "New hook", Owner: "jdoe", Query: "index=x", Schedule: &Schedule{Cron: "0 * * * *", Enabled: true},
		Alert: &Alert{Condition: CondResults, Actions: []Action{{Type: ActionWebhook}, {Type: ActionIndex}}}}}
	restored[0].Alert.Actions[1].URL = ""
	restored[0].Builtin = true // the history cannot make one a built-in
	without, err := s.Replace(restored, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(without) != 1 || without[0] != "new-hook" {
		t.Errorf("without url = %v", without)
	}
	all, _ = s.List()
	if len(all) != 2 {
		t.Fatalf("after replace: %d searches", len(all))
	}
	for _, sv := range all {
		switch sv.ID {
		case "errors-in-app":
			if sv.Builtin || sv.Alert.Actions[1].URL != "https://hooks.example.test/a/secret" || sv.UpdatedBy != "admin" {
				t.Errorf("restored existing: %+v", sv)
			}
		case "new-hook":
			if len(sv.Alert.Actions) != 1 || sv.Alert.Actions[0].Type != ActionIndex {
				t.Errorf("restored new: %+v", sv.Alert.Actions)
			}
		default:
			t.Errorf("unexpected %s", sv.ID)
		}
	}
	if err := s.Delete("nothing"); err != ErrNotFound {
		t.Errorf("delete missing: %v", err)
	}
}

// An upgraded data directory gets the built-ins newer than its seed and
// not the older ones it deleted.
func TestSeedUpgrade(t *testing.T) {
	dir := t.TempDir()
	key := secrets.Generate()
	s, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"disk-space", "disk-forecast", "search-latency"} {
		if err := s.Delete(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.Put(s.st, SeededFile, map[string]int{"version": 1}); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Get("disk-space"); err != ErrNotFound {
		t.Errorf("the deleted version-1 built-in came back: %v", err)
	}
	for _, id := range []string{"disk-forecast", "search-latency"} {
		if sv, err := again.Get(id); err != nil || !sv.Builtin {
			t.Errorf("%s not seeded on upgrade: %v", id, err)
		}
	}
	// Seeded once: deleting a new one now keeps it deleted.
	again.Delete("search-latency")
	third, _ := Open(dir, key)
	if _, err := third.Get("search-latency"); err != ErrNotFound {
		t.Errorf("seeded twice: %v", err)
	}
}

func TestLatencyQueryParses(t *testing.T) {
	if _, err := spl.Parse(LatencyQuery); err != nil {
		t.Fatal(err)
	}
}
