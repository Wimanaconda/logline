// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package inbox

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/state/statetest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func open(t *testing.T) (*Store, *clock, *[]Notice) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return openOn(st)
}

func openOn(st state.Store) (*Store, *clock, *[]Notice) {
	s := Open(st)
	c := &clock{t: time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)}
	s.Now = c.now
	var mu sync.Mutex
	notes := &[]Notice{}
	s.Notify = func(n Notice) { mu.Lock(); *notes = append(*notes, n); mu.Unlock() }
	return s, c, notes
}

func sudo(user, host string) map[string]any {
	return map[string]any{"_time": "2026-11-17T09:00:00Z", "host": host, "user": user, "process": "sudo", "index": "linux", "sourcetype": "linux_secure"}
}

func fire(t *testing.T, s *Store, c *clock, rows ...map[string]any) Recorded {
	t.Helper()
	rec, err := s.Record(Firing{Source: SourceDetection, Rule: "sigma-sudo", RuleTitle: "Sudo use", Detection: "sudo", Attack: []string{"attack.t1548"},
		Severity: "medium", Message: fmt.Sprintf("%d results", len(rows)), At: c.now(), Via: "schedule", Query: "index=linux process=sudo",
		Earliest: "-16m@m", Latest: "-1m@m", Indexes: []string{"*"}, Columns: []string{"_time", "host", "user", "process"}, Rows: rows})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestDefaultGroupBy(t *testing.T) {
	for _, tc := range []struct {
		cols []string
		rows []map[string]any
		want []string
	}{
		{[]string{"host", "user"}, nil, []string{"user", "host"}},
		{[]string{"src", "count"}, nil, []string{"src"}},
		{nil, []map[string]any{{"dest_ip": "10.0.0.1", "src_ip": "1.2.3.4"}}, []string{"src_ip"}},
		{[]string{"check", "status"}, nil, nil},
		{[]string{"src_user", "dest"}, nil, []string{"src_user", "dest"}},
	} {
		if got := DefaultGroupBy(tc.cols, tc.rows); !slices.Equal(got, tc.want) {
			t.Errorf("DefaultGroupBy(%v) = %v, want %v", tc.cols, got, tc.want)
		}
	}
}

func TestRecordGroupsRepeats(t *testing.T) {
	s, c, _ := open(t)
	rec := fire(t, s, c, sudo("alice", "web-1"), sudo("alice", "web-1"), sudo("bob", "db-1"))
	if len(rec.Created) != 2 || len(rec.Updated) != 0 {
		t.Fatalf("first firing: %+v", rec)
	}
	c.add(15 * time.Minute)
	rec = fire(t, s, c, sudo("alice", "web-1"))
	if len(rec.Created) != 0 || len(rec.Updated) != 1 {
		t.Fatalf("repeat: %+v", rec)
	}
	it, err := s.Item(rec.Updated[0])
	if err != nil {
		t.Fatal(err)
	}
	if it.Count != 2 || it.Events != 3 || it.EntityLabel != "user=alice host=web-1" || it.Status != StatusNew {
		t.Errorf("item: count %d events %d label %q status %q", it.Count, it.Events, it.EntityLabel, it.Status)
	}
	if !it.LastSeen.Equal(c.now()) || it.FirstSeen.Equal(it.LastSeen) || len(it.Hits) != 2 || len(it.Rows) != 3 {
		t.Errorf("times or rows: first %v last %v hits %d rows %d", it.FirstSeen, it.LastSeen, len(it.Hits), len(it.Rows))
	}
	if it.Rows[0].At != c.now() {
		t.Errorf("the newest rows come first: %v", it.Rows[0].At)
	}
	if sum := EntitySummary(it.Rows); len(sum) == 0 || sum[0].Field != "user" || sum[0].Top[0].Value != "alice" {
		t.Errorf("entity summary: %+v", sum)
	}
	// Closed, the next firing opens a new item that names the old one.
	st := StatusFalsePositive
	if _, _, err := s.Change(it.ID, Change{Status: &st}, "carol"); err != nil {
		t.Fatal(err)
	}
	rec = fire(t, s, c, sudo("alice", "web-1"))
	if len(rec.Created) != 1 {
		t.Fatalf("after closing: %+v", rec)
	}
	again, _ := s.Item(rec.Created[0])
	if again.Previous != it.ID || again.Count != 1 {
		t.Errorf("recurrence: previous %d count %d", again.Previous, again.Count)
	}
	all, _ := s.Items()
	if len(all) != 3 || all[0].ID != again.ID {
		t.Errorf("items: %d, newest first", len(all))
	}
}

func TestRecordWholeAndOverflow(t *testing.T) {
	s, c, _ := open(t)
	rec, err := s.Record(Firing{Rule: "disk-space", RuleTitle: "Disk space", Severity: "high", Health: "disk", GroupBy: []string{}, Count: 1,
		Columns: []string{"check", "status"}, Rows: []map[string]any{{"check": "disk", "status": "warn"}}})
	if err != nil || len(rec.Created) != 1 {
		t.Fatalf("health: %+v %v", rec, err)
	}
	it, _ := s.Item(rec.Created[0])
	if it.Entity != nil || it.Key != "disk-space" || it.Source != SourceAlert || it.Indexes != nil {
		t.Errorf("whole item: %+v", it)
	}
	var rows []map[string]any
	for i := range MaxGroupsPerRun + 7 {
		rows = append(rows, map[string]any{"src": fmt.Sprintf("10.0.0.%d", i), "count": 12})
	}
	rec, err = s.Record(Firing{Rule: "brute", RuleTitle: "Brute force", Severity: "high", At: c.now(), Columns: []string{"src", "count"}, Rows: rows})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Created) != MaxGroupsPerRun+1 {
		t.Fatalf("overflow: %d created", len(rec.Created))
	}
	over, _ := s.Item(rec.Created[len(rec.Created)-1])
	if !over.Overflow || over.Events != 7 || over.EntityLabel != "other entities" {
		t.Errorf("overflow item: %+v", over)
	}
	// The open items' ceiling sends new entities to the overflow item too.
	rec, err = s.Record(Firing{Rule: "brute", RuleTitle: "Brute force", Severity: "high", Columns: []string{"src"}, MaxOpen: 3,
		Rows: []map[string]any{{"src": "192.168.1.1"}, {"src": "10.0.0.0"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Created) != 0 || len(rec.Updated) != 2 {
		t.Errorf("past the ceiling: %+v", rec)
	}
}

func TestChangeAndNotices(t *testing.T) {
	s, c, notes := open(t)
	id := fire(t, s, c, sudo("alice", "web-1")).Created[0]
	c.add(10 * time.Minute)
	who := "dave"
	it, acts, err := s.Change(id, Change{Assignee: &who}, "carol")
	if err != nil || len(acts) != 1 || it.Assignee != "dave" {
		t.Fatalf("assign: %+v %v", acts, err)
	}
	if !it.AckAt.Equal(c.now()) || it.AckBy != "carol" {
		t.Errorf("acknowledged: %v by %q", it.AckAt, it.AckBy)
	}
	if len(*notes) != 1 || (*notes)[0].To != "dave" || (*notes)[0].Kind != "assigned" {
		t.Fatalf("notices: %+v", *notes)
	}
	// Nothing changes: no entry, no notice.
	if _, acts, _ := s.Change(id, Change{Assignee: &who}, "carol"); len(acts) != 0 {
		t.Errorf("the same assignee changed something: %+v", acts)
	}
	c.add(time.Hour)
	st, note := StatusResolved, "  Expected maintenance  "
	until := c.now().Add(2 * time.Hour)
	it, acts, err = s.Change(id, Change{Status: &st, Resolution: &note, AddTags: []string{"Maint", "maint"}, Comment: "checked with @erin and @dave.", SnoozeUntil: &until}, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if it.Status != StatusResolved || it.Resolution != "Expected maintenance" || !it.ResolvedAt.Equal(c.now()) || it.ResolvedBy != "carol" {
		t.Errorf("resolved: %+v", it)
	}
	if !slices.Equal(it.Tags, []string{"maint"}) || !it.Snoozed.Equal(until) {
		t.Errorf("tags %v snooze %v", it.Tags, it.Snoozed)
	}
	kinds := []string{}
	for _, a := range acts {
		kinds = append(kinds, a.Kind)
	}
	if !slices.Equal(kinds, []string{"status", "tags", "snooze", "comment"}) {
		t.Errorf("entries: %v", kinds)
	}
	// erin is mentioned; dave, the assignee, is mentioned once and not
	// told again of the comment or the status.
	got := map[string]string{}
	for _, n := range (*notes)[1:] {
		got[n.To] += n.Kind + " "
	}
	if got["erin"] != "mention " || got["dave"] != "mention " || len(got) != 2 {
		t.Errorf("notices: %v", got)
	}
	// Reopened, the resolution time goes.
	st = StatusInProgress
	it, _, _ = s.Change(id, Change{Status: &st}, "carol")
	if !it.ResolvedAt.IsZero() || it.ResolvedBy != "" {
		t.Errorf("reopened: %v %q", it.ResolvedAt, it.ResolvedBy)
	}
	bad := "maybe"
	if _, _, err := s.Change(id, Change{Status: &bad}, "carol"); err == nil {
		t.Error("an unknown status was taken")
	}
	if _, _, err := s.Change(id, Change{AddTags: []string{"Has Space"}}, "carol"); err == nil {
		t.Error("a bad tag was taken")
	}
	if !WouldChange(it, Change{Assignee: &bad}, "x") || WouldChange(it, Change{Assignee: &who}, "x") {
		t.Error("WouldChange")
	}
}

func TestMentions(t *testing.T) {
	got := Mentions("@alice and bob@example.com, also (@carol.) @alice")
	if !slices.Equal(got, []string{"alice", "carol"}) {
		t.Errorf("mentions: %v", got)
	}
}

// Changes at once keep every one: one engine's run one at a time, and
// a write built on a stale read (another engine's) is refused, so it is
// made again on the fresh item.
func TestConcurrentChangesKeepBoth(t *testing.T) {
	for _, backend := range []string{"files", "clickhouse"} {
		t.Run(backend, func(t *testing.T) {
			var st state.Store
			if backend == "files" {
				f, err := state.OpenFiles(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				st = f
			} else {
				st = statetest.Store(t)
			}
			s, c, _ := openOn(st)
			other, _, _ := openOn(st)
			id := fire(t, s, c, sudo("alice", "web-1")).Created[0]
			var wg sync.WaitGroup
			for i := range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, _, err := s.Change(id, Change{AddTags: []string{fmt.Sprintf("t%d", i)}}, "carol"); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			it, _ := s.Item(id)
			if len(it.Tags) != 6 {
				t.Errorf("tags kept: %v", it.Tags)
			}
			// The other engine read the item before this one's change;
			// its write at that version is refused, and its change made
			// again keeps both.
			stale, ver, err := other.readItem(id)
			if err != nil {
				t.Fatal(err)
			}
			c.add(time.Second)
			who := "dave"
			if _, _, err := s.Change(id, Change{Assignee: &who}, "carol"); err != nil {
				t.Fatal(err)
			}
			stale.Severity = "critical"
			if err := other.writeItem(stale, ver); !errors.Is(err, state.ErrConflict) {
				t.Fatalf("a stale write: %v", err)
			}
			crit := "critical"
			if _, _, err := other.Change(id, Change{Severity: &crit}, "erin"); err != nil {
				t.Fatal(err)
			}
			it, _ = s.Item(id)
			if it.Assignee != "dave" || it.Severity != "critical" {
				t.Errorf("both changes: %q %q", it.Assignee, it.Severity)
			}
		})
	}
}

func TestCases(t *testing.T) {
	s, c, notes := open(t)
	rec := fire(t, s, c, sudo("alice", "web-1"), sudo("bob", "db-1"))
	a, b := rec.Created[0], rec.Created[1]
	high := "high"
	if _, _, err := s.Change(b, Change{Severity: &high}, "carol"); err != nil {
		t.Fatal(err)
	}
	cs, err := s.CreateCase(NewCase{Title: "  Sudo on the web tier ", Owner: "dave", Items: []int64{a, b}}, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if cs.ID != 1 || cs.Title != "Sudo on the web tier" || cs.Severity != "high" || len(cs.Items) != 2 || cs.Status != CaseOpen {
		t.Fatalf("case: %+v", cs)
	}
	if it, _ := s.Item(a); it.Case != 1 || it.AckAt.IsZero() {
		t.Errorf("item a in the case: %+v", it.Case)
	}
	if n := (*notes)[len(*notes)-1]; n.To != "dave" || n.Case != 1 || n.Kind != "case" {
		t.Errorf("owner told: %+v", n)
	}
	// An item moves between cases.
	other, err := s.CreateCase(NewCase{Title: "Other", Items: []int64{b}}, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if first, _ := s.Case(cs.ID); !slices.Equal(first.Items, []int64{a}) {
		t.Errorf("the first case still holds b: %v", first.Items)
	}
	if it, _ := s.Item(b); it.Case != other.ID {
		t.Errorf("b's case: %d", it.Case)
	}
	cs, e, err := s.AddEntry(cs.ID, Entry{Kind: "search", Title: "Every sudo", Query: "index=linux sudo", Earliest: "-7d"}, "carol")
	if err != nil || e.ID == 0 || e.Kind != "search" {
		t.Fatalf("entry: %+v %v", e, err)
	}
	if _, _, err := s.AddEntry(cs.ID, Entry{Kind: "event", Event: map[string]any{"user": "alice"}, Item: a}, "carol"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddEntry(cs.ID, Entry{Kind: "note", Title: "Ticket", Text: "CHG-1042 approved, see @erin"}, "carol"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddEntry(cs.ID, Entry{Kind: "bogus"}, "carol"); err == nil {
		t.Error("a bogus entry was taken")
	}
	if _, err := s.RemoveEntry(cs.ID, e.ID, "mallory", false); err == nil {
		t.Error("someone else removed carol's entry")
	}
	if _, err := s.RemoveEntry(cs.ID, 1, "carol", true); err == nil {
		t.Error("the created entry was removed")
	}
	if _, err := s.RemoveEntry(cs.ID, e.ID, "carol", false); err != nil {
		t.Error(err)
	}
	closed, res := CaseClosed, "Approved change."
	cs, err = s.ChangeCase(cs.ID, CaseChange{Status: &closed, Resolution: &res, CloseItems: true}, "dave")
	if err != nil || !cs.Closed() || cs.ClosedBy != "dave" {
		t.Fatalf("close: %+v %v", cs, err)
	}
	if it, _ := s.Item(a); it.Status != StatusResolved || it.Resolution != "Approved change." {
		t.Errorf("the case's item was not resolved: %s %q", it.Status, it.Resolution)
	}
	md := string(Markdown(Export{Case: cs, Items: []Item{mustItem(t, s, a)}, Host: "lab", By: "dave", At: c.now()}))
	for _, want := range []string{"# C-1: Sudo on the web tier", "| Status | closed |", "Approved change.", "Ticket", "user=alice host=web-1", "dave set the status to closed"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	pdf := PDF(Export{Case: cs, Items: []Item{mustItem(t, s, a)}, Host: "lab", By: "dave", At: c.now()})
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || !bytes.Contains(pdf, []byte("%%EOF")) {
		t.Errorf("not a PDF: %q", pdf[:20])
	}
	if err := s.DeleteCase(other.ID, "carol"); err != nil {
		t.Fatal(err)
	}
	if it, _ := s.Item(b); it.Case != 0 {
		t.Errorf("b still names the deleted case")
	}
	if _, err := s.Case(other.ID); err != ErrNoCase {
		t.Errorf("deleted case: %v", err)
	}
}

func mustItem(t *testing.T, s *Store, id int64) Item {
	t.Helper()
	it, err := s.Item(id)
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func TestQueryAndFacets(t *testing.T) {
	s, c, _ := open(t)
	rec := fire(t, s, c, sudo("alice", "web-1"), sudo("bob", "db-1"), sudo("carol", "app-1"))
	high, dave, st := "high", "dave", StatusResolved
	s.Change(rec.Created[0], Change{Severity: &high, Assignee: &dave}, "x")
	s.Change(rec.Created[2], Change{Status: &st}, "x")
	later := c.now().Add(time.Hour)
	s.Change(rec.Created[1], Change{SnoozeUntil: &later, AddTags: []string{"noisy"}}, "x")
	all, _ := s.Items()
	p := Query(all, Filter{Status: []string{"open"}}, "priority", 0, 0, c.now())
	if p.Total != 1 || p.Items[0].ID != rec.Created[0] || p.Open != 2 || p.Snoozed != 1 {
		t.Fatalf("open, snoozed hidden: total %d open %d snoozed %d", p.Total, p.Open, p.Snoozed)
	}
	if p.Items[0].Rows != nil || p.Items[0].Activity != nil {
		t.Error("the list carries rows")
	}
	facet := func(name, v string) int {
		for _, f := range p.Facets[name] {
			if f.Value == v {
				return f.Count
			}
		}
		return -1
	}
	if facet("status", "resolved") != 1 || facet("status", "open") != 1 || facet("severity", "high") != 1 || facet("snoozed", "only") != 1 {
		t.Errorf("facets: %+v", p.Facets)
	}
	if p := Query(all, Filter{Status: []string{"all"}, Snoozed: "show", Q: "bob"}, "", 0, 0, c.now()); p.Total != 1 {
		t.Errorf("q=bob: %d", p.Total)
	}
	if p := Query(all, Filter{Status: []string{"all"}, Assignee: []string{""}, Snoozed: "show"}, "", 0, 0, c.now()); p.Total != 2 {
		t.Errorf("unassigned: %d", p.Total)
	}
	if p := Query(all, Filter{Status: []string{"all"}, Entity: "host=db-1", Snoozed: "show"}, "", 0, 0, c.now()); p.Total != 1 {
		t.Errorf("entity: %d", p.Total)
	}
	if p := Query(all, Filter{Status: []string{"all"}, Q: fmt.Sprintf("#%d", rec.Created[2])}, "", 0, 0, c.now()); p.Total != 1 {
		t.Errorf("by number: %d", p.Total)
	}
	if p := Query(all, Filter{Status: []string{"all"}, Snoozed: "show"}, "first_seen", 1, 1, c.now()); len(p.Items) != 1 || p.Total != 3 {
		t.Errorf("paging: %d of %d", len(p.Items), p.Total)
	}
}

func TestMetricsAndSweep(t *testing.T) {
	s, c, _ := open(t)
	rec := fire(t, s, c, sudo("alice", "web-1"), sudo("bob", "db-1"))
	c.add(10 * time.Minute)
	who := "dave"
	s.Change(rec.Created[0], Change{Assignee: &who}, "carol")
	c.add(50 * time.Minute)
	fp := StatusFalsePositive
	s.Change(rec.Created[0], Change{Status: &fp}, "dave")
	for range 3 {
		c.add(15 * time.Minute)
		fire(t, s, c, sudo("bob", "db-1"))
	}
	items, _ := s.Items()
	m := Compute(items, nil, 7, c.now())
	if m.Open != 1 || m.Closed != 1 || m.FalsePositives != 1 || m.Created != 2 || m.Firings != 5 {
		t.Errorf("counts: %+v", m)
	}
	if m.Acknowledge.N != 1 || m.Acknowledge.Median != 600 || m.Resolve.Median != 3600 {
		t.Errorf("times: ack %+v resolve %+v", m.Acknowledge, m.Resolve)
	}
	if len(m.TopRules) != 1 || m.TopRules[0].NoiseRate != 1 || m.TopRules[0].Firings != 5 {
		t.Errorf("rules: %+v", m.TopRules)
	}
	if len(m.NoisyRules) != 1 || len(m.Series) != 7 || m.Series[6].Created != 2 || m.Series[6].Closed != 1 {
		t.Errorf("noisy %d series %+v", len(m.NoisyRules), m.Series[6])
	}
	if len(m.OldestOpen) != 1 || len(m.Assignees) != 1 || m.Assignees[0].Name != "dave" || m.Assignees[0].Closed != 1 {
		t.Errorf("oldest %d assignees %+v", len(m.OldestOpen), m.Assignees)
	}
	// The sweep: the closed item goes after its retention, unless an
	// open case holds it.
	cs, _ := s.CreateCase(NewCase{Title: "Keep", Items: []int64{rec.Created[0]}}, "carol")
	c.add(91 * 24 * time.Hour)
	gone, err := s.Sweep(c.now())
	if err != nil || len(gone.Items) != 0 {
		t.Fatalf("swept an item in an open case: %+v %v", gone, err)
	}
	closed := CaseClosed
	s.ChangeCase(cs.ID, CaseChange{Status: &closed}, "carol")
	gone, _ = s.Sweep(c.now())
	if !slices.Equal(gone.Items, []int64{rec.Created[0]}) {
		t.Errorf("sweep: %+v", gone)
	}
	c.add(366 * 24 * time.Hour)
	gone, _ = s.Sweep(c.now())
	if !slices.Equal(gone.Cases, []int64{cs.ID}) {
		t.Errorf("case sweep: %+v", gone)
	}
	if _, err := s.SetSettings(Settings{RetentionDays: 0, CaseRetentionDays: 10, MaxOpen: 500}, "x"); err == nil {
		t.Error("0 days was taken")
	}
	set, err := s.SetSettings(Settings{RetentionDays: 30, CaseRetentionDays: 400, MaxOpen: 500, Email: false}, "x")
	if err != nil || set.UpdatedBy != "x" {
		t.Fatal(err)
	}
	if got, _ := s.Settings(); got.RetentionDays != 30 || got.Email {
		t.Errorf("settings: %+v", got)
	}
}

func TestViewsAndNotifications(t *testing.T) {
	s, _, _ := open(t)
	mine, err := s.SaveView(View{Name: "My highs", Filter: "severity=high,critical&assignee=me"}, "carol", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveView(View{Name: "Team", Filter: "status=new", Shared: true}, "dave", false); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Views("carol"); len(v) != 2 {
		t.Errorf("carol sees %d views", len(v))
	}
	if v, _ := s.Views("erin"); len(v) != 1 || v[0].Name != "Team" {
		t.Errorf("erin sees %+v", v)
	}
	if _, err := s.SaveView(View{ID: mine.ID, Name: "Hijack"}, "erin", false); err != ErrNoView {
		t.Errorf("erin changed carol's view: %v", err)
	}
	if _, err := s.DeleteView(mine.ID, "carol", false); err != nil {
		t.Fatal(err)
	}
	for i := range MaxNotices + 5 {
		if err := s.AddNotification("carol", Notice{To: "carol", At: s.now(), Kind: "assigned", Item: int64(i), Title: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	items, unread, err := s.Notifications("carol")
	if err != nil || len(items) != MaxNotices || unread != MaxNotices || items[0].Item != MaxNotices+4 {
		t.Fatalf("notifications: %d unread %d %v", len(items), unread, err)
	}
	if err := s.MarkRead("carol", []int64{items[0].ID}, false); err != nil {
		t.Fatal(err)
	}
	if _, unread, _ := s.Notifications("carol"); unread != MaxNotices-1 {
		t.Errorf("unread after one: %d", unread)
	}
	s.MarkRead("carol", nil, true)
	if _, unread, _ := s.Notifications("carol"); unread != 0 {
		t.Errorf("unread after all: %d", unread)
	}
}

// TestRowMessage checks the item of a correlation rule's group says the
// group's own count and window, not the run's.
func TestRowMessage(t *testing.T) {
	s, c, _ := open(t)
	rows := []map[string]any{
		{"src": "198.51.100.77", "event_count": 3, "correlation": "3 matching events within 1h, 2026-11-02 16:46:39 to 17:46:39 UTC"},
		{"src": "203.0.113.9", "event_count": 4, "correlation": "4 matching events within 1h, 2026-11-02 15:30:00 to 16:30:00 UTC"},
	}
	rec, err := s.Record(Firing{Source: SourceDetection, Rule: "sigma-ssh", RuleTitle: "SSH guessing", Detection: "ssh", Severity: "high",
		Message: "2 groups crossed the threshold", At: c.now(), Via: "schedule", Query: "index=os action=failure", Earliest: "-122m@m", Latest: "-1m@m",
		Columns: []string{"src", "event_count", "correlation"}, Rows: rows, GroupBy: []string{"src"}, MessageField: "correlation"})
	if err != nil || len(rec.Created) != 2 {
		t.Fatalf("recorded %+v, %v", rec, err)
	}
	it, err := s.Item(rec.Created[1])
	if err != nil {
		t.Fatal(err)
	}
	if it.Message != "src=203.0.113.9: 4 matching events within 1h, 2026-11-02 15:30:00 to 16:30:00 UTC" || it.Query != "index=os action=failure" {
		t.Errorf("item = %q %q", it.Message, it.Query)
	}
}
