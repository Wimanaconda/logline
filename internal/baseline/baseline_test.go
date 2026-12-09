// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

func band() Rule {
	return Rule{Title: "Sign-in failures per user", Query: "index=auth action=failure", By: []string{"user"}, Severity: "high", ThrottleS: 3600, Enabled: true}
}

func TestValidateDefaults(t *testing.T) {
	r := band()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.Mode != spl.BaselineBand || r.Metric != "count" || r.Span != "1h" || r.Season != "auto" || r.Weeks != 4 || r.Sensitivity != "medium" {
		t.Errorf("defaults: %+v", r)
	}
	if got, want := r.SummaryQuery(), "index=auth action=failure | baseline count by user span=1h season=auto weeks=4 max_entities=2000 summary=true"; got != want {
		t.Errorf("summary\n got %s\nwant %s", got, want)
	}
	r.ID = "fails"
	if got, want := r.AlertQuery(), "index=auth action=failure | baseline model=fails only=true"; got != want {
		t.Errorf("alert: %s", got)
	}
	if got := r.PreviewQuery("alice", 7*24*time.Hour, []string{"warmup=0"}); got != `index=auth action=failure | where user=="alice" | baseline count by user span=1h season=auto weeks=4 sensitivity=medium recent=7d warmup=0` {
		t.Errorf("preview: %s", got)
	}
	n := Rule{Title: "New country", Query: "index=vpn | iplocation src_ip", Mode: "new", Field: "Country", By: []string{"user"}, Sensitivity: "high", Warmup: "2d"}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	n.ID = "geo"
	if n.LookbackDays != 30 || n.AlertQuery() != "index=vpn | iplocation src_ip | baseline model=geo only=true recent=1h" {
		t.Errorf("new: %+v %s", n, n.AlertQuery())
	}
	if !strings.Contains(n.SummaryQuery(), "baseline new Country by user max_entities=5000 summary=true") {
		t.Errorf("new summary: %s", n.SummaryQuery())
	}
}

func TestValidateRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mod  func(*Rule)
		want string
	}{
		"title":    {func(r *Rule) { r.Title = " " }, "title is required"},
		"query":    {func(r *Rule) { r.Query = "" }, "what to watch"},
		"by":       {func(r *Rule) { r.By = nil }, "name the field"},
		"by4":      {func(r *Rule) { r.By = []string{"a", "b", "c", "d"} }, "one to 3 fields"},
		"twice":    {func(r *Rule) { r.By = []string{"a", "a"} }, "named twice"},
		"metric":   {func(r *Rule) { r.Metric = "max" }, "count, dc, sum or avg"},
		"field":    {func(r *Rule) { r.Metric = "sum" }, "needs the field"},
		"span":     {func(r *Rule) { r.Span = "7m" }, "divide an hour"},
		"weeks":    {func(r *Rule) { r.Weeks = 13 }, "1 to 12 weeks"},
		"severity": {func(r *Rule) { r.Severity = "dire" }, "severity"},
		"sens":     {func(r *Rule) { r.Sensitivity = "wild" }, "low, medium or high"},
		"thresh":   {func(r *Rule) { r.Threshold = 100 }, "0.5 to 50"},
		"mode":     {func(r *Rule) { r.Mode = "odd" }, "band, new or rare"},
		"newfield": {func(r *Rule) { r.Mode = "new" }, "whose values to watch"},
		"same":     {func(r *Rule) { r.Mode, r.Field = "rare", "user" }, "the entity and the value"},
		"lookback": {func(r *Rule) { r.Mode, r.Field, r.LookbackDays = "new", "x", 91 }, "1 to 90 days"},
		"badquery": {func(r *Rule) { r.Query = "index=x | eval (" }, ""},
		"badid":    {func(r *Rule) { r.ID = "Bad Id" }, "lower-case"},
	} {
		r := band()
		tc.mod(&r)
		err := r.Validate()
		var ve *ValidationError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestSchedule(t *testing.T) {
	for span, want := range map[string][3]string{
		"15m": {"5 * * * *", "-1h@h", "@h"},
		"1h":  {"5 * * * *", "-1h@h", "@h"},
		"4h":  {"5 */4 * * *", "-4h@h", "@h"},
		"1d":  {"10 0 * * *", "-1d@d", "@d"},
	} {
		r := band()
		r.Span = span
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		c, e, l := r.Schedule()
		if [3]string{c, e, l} != want {
			t.Errorf("%s: %s %s %s", span, c, e, l)
		}
		if _, err := saved.ParseCron(c); err != nil {
			t.Errorf("%s: %v", span, err)
		}
	}
	r := band()
	r.Mode, r.Field = "rare", "process"
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if c, e, _ := r.Schedule(); c != "5 * * * *" || e != "-8h@h" || r.BuildEvery() != 6*time.Hour {
		t.Errorf("rare: %s %s", c, e)
	}
}

func TestSearchAndDef(t *testing.T) {
	r := band()
	r.ID, r.Owner = "fails", "alice"
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	sv := r.Search(nil)
	if sv.ID != "baseline-fails" || sv.Baseline != "fails" || sv.Alert.Condition != saved.CondResults || sv.Schedule.Enabled {
		t.Errorf("search before a build: %+v", sv)
	}
	if strings.Join(sv.Alert.ThrottleFields, ",") != "user" || strings.Join(sv.Alert.Inbox.GroupBy, ",") != "user" {
		t.Errorf("grouping: %+v", sv.Alert)
	}
	if err := sv.Validate(); err != nil {
		t.Errorf("the saved search does not validate: %v", err)
	}
	r.Status.Build = 3
	stored := sv
	stored.Alert.Actions = append(stored.Alert.Actions, saved.Action{Type: saved.ActionEmail, To: []string{"soc@example.com"}})
	sv = r.Search(&stored)
	if !sv.Schedule.Enabled || len(sv.Alert.Actions) != 2 {
		t.Errorf("after a build the alert runs and keeps its actions: %+v", sv.Alert.Actions)
	}
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	r.Status.BuildEnd = now.Add(-2 * time.Hour)
	r.Suppressed = []Suppression{{Entity: "bob", At: now}, {Entity: "eve", At: now.Add(-48 * time.Hour), Until: now.Add(-time.Hour)}}
	r.Resets = []Reset{{Entity: "carol", At: now.Add(-time.Hour)}, {Entity: "dan", At: now.Add(-3 * time.Hour)}}
	def := r.Def(now)
	if def.Build != 3 || strings.Join(def.Suppressed, ",") != "bob" || strings.Join(def.Reset, ",") != "carol" || def.Agg.Func != "count" {
		t.Errorf("def: %+v", def)
	}
	// A reset leaves the entity's earlier events out of the next build.
	if !strings.Contains(r.SummaryQuery(), `| where NOT ((user=="carol" AND _time<`) {
		t.Errorf("reset clause: %s", r.SummaryQuery())
	}
}

func TestDue(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	r := band()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if !Due(r, now) {
		t.Error("never built: due")
	}
	r.Status = Status{Build: 1, Shape: r.ShapeHash(), BuiltAt: now.Add(-time.Hour)}
	if Due(r, now) {
		t.Error("built an hour ago: not due")
	}
	r.Weeks = 6
	if !Due(r, now) {
		t.Error("shape changed: due")
	}
	r.Weeks = 4
	r.Status.BuiltAt = now.Add(-25 * time.Hour)
	if !Due(r, now) {
		t.Error("a day old: due")
	}
	r.Status.ErrorAt = now.Add(-time.Minute)
	if Due(r, now) {
		t.Error("just failed: waits")
	}
	r.Enabled = false
	r.Status.ErrorAt = time.Time{}
	if Due(r, now) {
		t.Error("off: never due")
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := saved.OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{State: st, Saved: sv, DB: "logline"}
	r, err := m.Create(band(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "sign-in-failures-per-user" || r.Owner != "alice" {
		t.Errorf("created: %+v", r)
	}
	s, err := sv.Get(SearchID(r.ID))
	if err != nil || s.Owner != "alice" || s.Baseline != r.ID {
		t.Fatalf("saved search: %+v %v", s, err)
	}
	// A second with the same title takes another id.
	r2, err := m.Create(band(), "bob")
	if err != nil || r2.ID != "sign-in-failures-per-user-2" {
		t.Errorf("second: %v %v", r2.ID, err)
	}
	// An update on a stale version is refused.
	c := r
	c.Weeks = 6
	if _, _, err := m.Update(r.ID, c, "alice", r.UpdatedAt.Add(-time.Second)); !errors.Is(err, ErrConflict) {
		t.Errorf("stale update: %v", err)
	}
	u, rebuild, err := m.Update(r.ID, c, "alice", r.UpdatedAt)
	if err != nil || !rebuild || u.Weeks != 6 || u.Owner != "alice" {
		t.Errorf("update: %+v %v %v", u, rebuild, err)
	}
	if _, n, err := m.Suppress(r.ID, []EntityRef{{Key: "mallory"}}, "pen test", time.Time{}, "alice"); err != nil || n != 1 {
		t.Errorf("suppress: %d %v", n, err)
	}
	if _, n, err := m.ResetEntities(r.ID, []EntityRef{{Key: "bob"}}, "alice"); err != nil || n != 1 {
		t.Errorf("reset: %d %v", n, err)
	}
	got, _ := m.Get(r.ID)
	if len(got.Suppressed) != 1 || got.Suppressed[0].Note != "pen test" || len(got.Resets) != 1 {
		t.Errorf("entities: %+v %+v", got.Suppressed, got.Resets)
	}
	if _, n, err := m.Unsuppress(r.ID, []string{"mallory"}, "alice"); err != nil || n != 1 {
		t.Errorf("unsuppress: %d %v", n, err)
	}
	all, err := m.List()
	if err != nil || len(all) != 2 {
		t.Errorf("list: %d %v", len(all), err)
	}
	if err := m.remove(t.Context(), got, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if _, err := sv.Get(SearchID(r.ID)); !errors.Is(err, saved.ErrNotFound) {
		t.Errorf("saved search after delete: %v", err)
	}
}

func TestLabelAndID(t *testing.T) {
	if got := Label([]string{"user", "host"}, Key([]string{"alice", "web-1"})); got != "user=alice host=web-1" {
		t.Errorf("label: %s", got)
	}
	if got := Label([]string{"user"}, "alice"); got != "alice" {
		t.Errorf("label: %s", got)
	}
	taken := map[string]bool{"logins": true}
	if got := NewID("Logins!", func(s string) bool { return taken[s] }); got != "logins-2" {
		t.Errorf("id: %s", got)
	}
}
