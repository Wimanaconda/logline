// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/logx"
	"os"
	"path/filepath"
)

func TestClause(t *testing.T) {
	cases := []struct {
		p    Policy
		want string
	}{
		{Policy{}, ""},
		{Policy{Indexes: map[string]int{"debug": 0}}, ""},
		{Policy{DefaultDays: 90}, "toDateTime(`_time`) + toIntervalDay(90) DELETE"},
		{Policy{DefaultDays: 90, Indexes: map[string]int{"_metrics": 30, "web": 7, "app": 7, "audit": 0}},
			"toDateTime(`_time`) + toIntervalDay(7) DELETE WHERE `index` IN ('app', 'web'), " +
				"toDateTime(`_time`) + toIntervalDay(30) DELETE WHERE `index` = '_metrics', " +
				"toDateTime(`_time`) + toIntervalDay(90) DELETE WHERE `index` NOT IN ('_metrics', 'app', 'audit', 'web')"},
		{Policy{Indexes: map[string]int{"_metrics": 30}}, "toDateTime(`_time`) + toIntervalDay(30) DELETE WHERE `index` = '_metrics'"},
	}
	for _, c := range cases {
		if got := c.p.Clause(""); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.p, got, c.want)
		}
	}
	// Rules (D133-1): in order, each leaving out what earlier rules of
	// its index matched, a forever rule writing no clause, and the
	// index's and the default's clauses leaving out every rule's events.
	rules := Policy{DefaultDays: 90, Indexes: map[string]int{"web": 30}, Rules: []Rule{
		{Index: "web", Sourcetype: "nginx:access", Host: "keep-1", Days: 0},
		{Index: "web", Sourcetype: "nginx:access", Days: 7},
		{Index: "os", Host: "build-01", Days: 3},
	}}
	wantRules := "toDateTime(`_time`) + toIntervalDay(7) DELETE WHERE (`index` = 'web' AND `sourcetype` = 'nginx:access') AND NOT ((`index` = 'web' AND `sourcetype` = 'nginx:access' AND `host` = 'keep-1')), " +
		"toDateTime(`_time`) + toIntervalDay(3) DELETE WHERE (`index` = 'os' AND `host` = 'build-01'), " +
		"toDateTime(`_time`) + toIntervalDay(30) DELETE WHERE `index` = 'web' AND NOT ((`index` = 'web' AND `sourcetype` = 'nginx:access' AND `host` = 'keep-1') OR (`index` = 'web' AND `sourcetype` = 'nginx:access')), " +
		"toDateTime(`_time`) + toIntervalDay(90) DELETE WHERE `index` NOT IN ('web') AND NOT ((`index` = 'os' AND `host` = 'build-01'))"
	if got := rules.Clause(""); got != wantRules {
		t.Errorf("rules:\n got %s\nwant %s", got, wantRules)
	}
	if got := rules.Describe(); got != "default 90 days; web 30 days; rules: web sourcetype nginx:access host keep-1 forever, web sourcetype nginx:access 7 days, os host build-01 3 days" {
		t.Errorf("describe: %s", got)
	}
	// A policy without rules hashes as it did before rules existed, so
	// an upgrade does not re-apply it.
	if (Policy{DefaultDays: 90}).Hash() != (Policy{DefaultDays: 90, Rules: []Rule{}}).Hash() {
		t.Errorf("an empty rule list changes the hash")
	}
	for _, bad := range []Policy{
		{Rules: []Rule{{Index: "web", Days: 3}}},
		{Rules: []Rule{{Index: "Web", Host: "a", Days: 3}}},
		{Rules: []Rule{{Index: "web", Host: " a", Days: 3}}},
		{Rules: []Rule{{Index: "web", Host: "a", Days: -1}}},
		{Rules: []Rule{{Index: "web", Host: "a", Days: 3}, {Index: "web", Host: "a", Days: 4}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v passed validation", bad.Rules)
		}
	}
	// The hot window moves events to the cold volume, by index where
	// indexes have windows of their own; an index that never moves gets
	// a time far off; no volume or no window means no move clause.
	const never = "toDateTime('2105-01-01 00:00:00', 'UTC')"
	moves := []struct {
		p         Policy
		vol, want string
	}{
		{Policy{DefaultDays: 90, HotDays: 7}, "", "toDateTime(`_time`) + toIntervalDay(90) DELETE"},
		{Policy{DefaultDays: 90, HotDays: 7}, "cold", "toDateTime(`_time`) + toIntervalDay(90) DELETE, toDateTime(`_time`) + toIntervalDay(7) TO VOLUME 'cold'"},
		{Policy{HotDays: 7}, "cold", "toDateTime(`_time`) + toIntervalDay(7) TO VOLUME 'cold'"},
		{Policy{Hot: map[string]int{"web": 3, "app": 3, "audit": 0}}, "cold",
			"multiIf(`index` = 'audit', " + never + ", `index` IN ('app', 'web'), toDateTime(`_time`) + toIntervalDay(3), " + never + ") TO VOLUME 'cold'"},
		{Policy{Hot: map[string]int{"audit": 0}}, "cold", ""},
		{Policy{DefaultDays: 30, HotDays: 7, Hot: map[string]int{"audit": 0}}, "cold",
			"toDateTime(`_time`) + toIntervalDay(30) DELETE, multiIf(`index` = 'audit', " + never + ", toDateTime(`_time`) + toIntervalDay(7)) TO VOLUME 'cold'"},
	}
	for _, c := range moves {
		if got := c.p.Clause(c.vol); got != c.want {
			t.Errorf("%+v to %q:\n got %s\nwant %s", c.p, c.vol, got, c.want)
		}
	}
	if (Policy{HotDays: 7}).hashFor("cold") == (Policy{HotDays: 7}).Hash() {
		t.Error("the hash ignores the cold volume of a policy that moves events")
	}
	if (Policy{DefaultDays: 1}).hashFor("cold") != (Policy{DefaultDays: 1}).Hash() {
		t.Error("the hash of a policy that moves nothing depends on the cold volume")
	}
	if got := (Policy{DefaultDays: 90, HotDays: 7, Hot: map[string]int{"audit": 0}}).DescribeHot(); got != "hot window 7 days (audit never moves)" {
		t.Errorf("describe hot = %q", got)
	}
	if got := (Policy{DefaultDays: 90}).DescribeHot(); got != "" {
		t.Errorf("describe hot without a window = %q", got)
	}
	if p := (Policy{HotDays: 7, Hot: map[string]int{"audit": 0}}); p.HotFor("audit") != 0 || p.HotFor("web") != 7 {
		t.Errorf("hot for: %d %d", p.HotFor("audit"), p.HotFor("web"))
	}
	// The window the host's disks are sized by: the longest, or none when
	// something never moves and so pins every day it has events in.
	for _, c := range []struct {
		p    Policy
		want int
	}{
		{Policy{}, 0},
		{Policy{HotDays: 7}, 7},
		{Policy{HotDays: 7, Hot: map[string]int{"audit": 30}}, 30},
		{Policy{HotDays: 7, Hot: map[string]int{"web": 3}}, 7},
		{Policy{HotDays: 7, Hot: map[string]int{"audit": 0}}, 0},
		{Policy{Hot: map[string]int{"web": 3}}, 0},
	} {
		if got := c.p.EffectiveHot(); got != c.want {
			t.Errorf("%+v: effective hot %d, want %d", c.p, got, c.want)
		}
	}
	if err := (Policy{Hot: map[string]int{"Web": 1}}).Validate(); err == nil {
		t.Error("a bad index name in hot passed")
	}
	if err := (Policy{HotDays: MaxDays + 1}).Validate(); err == nil {
		t.Error("hot_days over MaxDays passed")
	}
	if (Policy{DefaultDays: 1, Indexes: map[string]int{"a": 2}}).Hash() == (Policy{DefaultDays: 1, Indexes: map[string]int{"a": 3}}).Hash() {
		t.Error("hash ignores the days")
	}
	if (Policy{}).Hash() != (Policy{Indexes: map[string]int{}}).Hash() {
		t.Error("nil and empty maps hash apart")
	}
	if got := (Policy{DefaultDays: 90, Indexes: map[string]int{"_metrics": 30, "debug": 0}}).Describe(); got != "default 90 days; _metrics 30 days, debug forever" {
		t.Errorf("describe = %q", got)
	}
}

// TestMaxDaysStaysInsideDateTime guards the bound: the TTL's DateTime
// ends on 2106-02-07 and wraps past it, so the longest retention added
// to an event time decades from now must still land before that.
func TestMaxDaysStaysInsideDateTime(t *testing.T) {
	end := time.Date(2106, 2, 7, 6, 28, 15, 0, time.UTC)
	latest := time.Date(2056, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, MaxDays)
	if !latest.Before(end) {
		t.Errorf("an event in 2056 kept MaxDays (%d) expires at %s, past the DateTime end %s", MaxDays, latest.Format(time.DateOnly), end.Format(time.DateOnly))
	}
	if _, err := ParseDays("18251"); err == nil {
		t.Error("ParseDays took a number over MaxDays")
	}
}

func TestParseDays(t *testing.T) {
	for in, want := range map[string]int{"30": 30, "30d": 30, " 7 ": 7, "forever": 0, "0": 0, "never": 0} {
		if got, err := ParseDays(in); err != nil || got != want {
			t.Errorf("ParseDays(%q) = %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "-1", "x", "1.5", "99999"} {
		if _, err := ParseDays(bad); err == nil {
			t.Errorf("ParseDays(%q) passed", bad)
		}
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Policy()
	if err != nil || p.DefaultDays != 0 || p.Indexes["_metrics"] != MetricsDefaultDays {
		t.Fatalf("seeded policy = %+v %v", p, err)
	}
	if _, err := s.Set("web", 7); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(Default, 90); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set("Bad Name", 7); err == nil {
		t.Error("a bad index name passed")
	}
	if _, err := s.Set("web", -1); err == nil {
		t.Error("negative days passed")
	}
	if _, err := s.Unset("nothing"); err == nil {
		t.Error("unset of an index without a setting passed")
	}
	p, _ = s.Policy()
	if p.Days("web") != 7 || p.Days("other") != 90 || p.Days("_metrics") != 30 {
		t.Errorf("days: %+v", p)
	}
	// The hot window: a default and overrides, unset back to the default.
	if _, err := s.SetHot(Default, 14); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetHot("audit", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnsetHot("web"); err == nil {
		t.Error("unset of a hot window that is not set passed")
	}
	p, _ = s.Policy()
	if p.HotFor("audit") != 0 || p.HotFor("web") != 14 || !p.Moves() {
		t.Errorf("hot: %+v", p)
	}
	if _, err := s.UnsetHot("audit"); err != nil {
		t.Fatal(err)
	}
	if p, _ = s.Policy(); p.HotFor("audit") != 14 || len(p.Hot) != 0 {
		t.Errorf("hot after unset: %+v", p)
	}
	// A second open does not reseed over a policy that exists.
	if err := s.Replace(Policy{}); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := again.Policy(); len(p.Indexes) != 0 || p.DefaultDays != 0 {
		t.Errorf("reseeded: %+v", p)
	}
}

// fakeCH answers the two queries Apply makes and records the ALTERs.
type fakeCH struct {
	mu     sync.Mutex
	ttl    string
	drop   bool
	alters []string
	fail   bool
}

func (f *fakeCH) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	q := string(body)
	if q == "" {
		q = r.URL.Query().Get("query")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		http.Error(w, "Code: 999. DB::Exception: down", http.StatusInternalServerError)
		return
	}
	switch {
	case strings.Contains(q, "engine_full"):
		full := "MergeTree PARTITION BY toDate(_time) ORDER BY (index, sourcetype, _time)"
		if f.ttl != "" {
			full += " TTL " + f.ttl
		}
		full += " SETTINGS index_granularity = 8192"
		if f.drop {
			full += ", ttl_only_drop_parts = 1"
		}
		b, _ := jsonString(full)
		io.WriteString(w, "[\"engine_full\"]\n[\"String\"]\n["+b+"]\n")
	case strings.Contains(q, "system.mutations"):
		io.WriteString(w, "[\"count()\"]\n[\"UInt64\"]\n[\"0\"]\n")
	case strings.HasPrefix(q, "ALTER TABLE"):
		f.alters = append(f.alters, q)
		switch {
		case strings.Contains(q, "MODIFY SETTING ttl_only_drop_parts = 1"):
			f.drop = true
		case strings.Contains(q, "RESET SETTING ttl_only_drop_parts"):
			f.drop = false
		case strings.Contains(q, "REMOVE TTL"):
			f.ttl = ""
		default:
			// ClickHouse prints the clause its own way: no DELETE, no backticks.
			_, after, _ := strings.Cut(q, "MODIFY TTL ")
			f.ttl = strings.ReplaceAll(strings.ReplaceAll(after, " DELETE", ""), "`", "")
		}
	default:
		http.Error(w, "unexpected query: "+q, http.StatusBadRequest)
	}
}

func jsonString(s string) (string, error) {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`, nil
}

func TestApply(t *testing.T) {
	f := &fakeCH{}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := New(store, client, "logline", logx.Discard())
	ctx := context.Background()

	// The seeded policy goes on as one ALTER; a second apply is a no-op.
	st, err := r.Apply(ctx)
	if err != nil || st.Error != "" || !strings.Contains(st.TTL, "toIntervalDay(30) WHERE index = '_metrics'") {
		t.Fatalf("first apply: %+v %v", st, err)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 1 {
		t.Fatalf("second apply: %v, alters %v", err, f.alters)
	}
	if !strings.HasPrefix(f.alters[0], "ALTER TABLE `logline`.`events` MODIFY TTL toDateTime(`_time`) + toIntervalDay(30) DELETE WHERE `index` = '_metrics'") {
		t.Errorf("alter = %s", f.alters[0])
	}
	s := r.Status(ctx)
	if !s.InSync || s.Error != "" || s.Mutations != 0 || s.Policy.Indexes["_metrics"] != 30 {
		t.Errorf("status: %+v", s)
	}

	// A change of policy is applied; a hand change of the table is undone.
	if _, err := store.Set(Default, 90); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 2 || !strings.Contains(f.alters[1], "toIntervalDay(90) DELETE WHERE `index` NOT IN ('_metrics')") {
		t.Fatalf("after set: %v %v", err, f.alters)
	}
	// A cold tier appearing re-applies a policy with a hot window, with
	// the move clause; the tier going away takes the clause off again.
	if _, err := store.SetHot(Default, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 3 || strings.Contains(f.alters[2], "TO VOLUME") {
		t.Fatalf("hot window without a tier: %v %v", err, f.alters)
	}
	vol := "cold"
	r.ColdVolume = func() string { return vol }
	if s := r.Status(ctx); s.InSync || s.ColdVolume != "cold" {
		t.Errorf("in sync before the move clause is on: %+v", s)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 4 || !strings.HasSuffix(f.alters[3], "toDateTime(`_time`) + toIntervalDay(7) TO VOLUME 'cold'") {
		t.Fatalf("with a tier: %v %v", err, f.alters)
	}
	if s := r.Status(ctx); !s.InSync {
		t.Errorf("not in sync after the move clause: %+v", s)
	}
	vol = ""
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 5 || strings.Contains(f.alters[4], "TO VOLUME") {
		t.Fatalf("tier gone: %v %v", err, f.alters)
	}
	if _, err := store.SetHot(Default, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 6 {
		t.Fatalf("hot window off: %v %v", err, f.alters)
	}
	f.mu.Lock()
	f.ttl = "toDateTime(_time) + toIntervalDay(1)"
	f.mu.Unlock()
	if s := r.Status(ctx); s.InSync {
		t.Error("in sync with a hand-changed table")
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 7 {
		t.Fatalf("after hand change: %v %v", err, f.alters)
	}

	// Everything forever removes the TTL, once.
	if err := store.Replace(Policy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 8 || !strings.HasSuffix(f.alters[7], "REMOVE TTL") {
		t.Fatalf("remove: %v %v", err, f.alters)
	}
	if _, err := r.Apply(ctx); err != nil || len(f.alters) != 8 {
		t.Fatalf("remove again: %v %v", err, f.alters)
	}

	// ClickHouse down: the error is recorded and the next apply retries.
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	if _, err := store.Set("web", 7); err != nil {
		t.Fatal(err)
	}
	st, err = r.Apply(ctx)
	if err == nil || st.Error == "" {
		t.Fatalf("apply with ClickHouse down: %+v %v", st, err)
	}
	if s := r.Status(ctx); s.Error == "" || s.State.Error == "" {
		t.Errorf("status with ClickHouse down: %+v", s)
	}
	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	st, err = r.Apply(ctx)
	if err != nil || st.Error != "" || len(f.alters) != 9 {
		t.Fatalf("retry: %+v %v %v", st, err, f.alters)
	}
}

func TestTTLOf(t *testing.T) {
	if got := ttlOf("MergeTree PARTITION BY toDate(_time) ORDER BY (index, _time) TTL toDateTime(_time) + toIntervalDay(7) WHERE index = 'a' SETTINGS index_granularity = 8192"); got != "toDateTime(_time) + toIntervalDay(7) WHERE index = 'a'" {
		t.Errorf("ttlOf = %q", got)
	}
	if got := ttlOf("MergeTree ORDER BY tuple() SETTINGS index_granularity = 8192"); got != "" {
		t.Errorf("ttlOf without = %q", got)
	}
	if got := ttlOf("MergeTree ORDER BY tuple() TTL _time + toIntervalDay(7)"); got != "_time + toIntervalDay(7)" {
		t.Errorf("ttlOf at the end = %q", got)
	}
}

// TestRun: Run applies at start, on Kick, and when the policy file
// changes under it, and Status says "applying" between a kick and the
// apply.
func TestRun(t *testing.T) {
	f := &fakeCH{}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := New(store, client, "logline", logx.Discard())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx, time.Hour) }()
	wait := func(hash string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			// The state file says applied a moment before Apply returns and
			// clears the kick; the status says applying until then.
			if st, _ := ReadState(store.st); st.Hash == hash && !st.Applying && !r.pending.Load() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("the policy %s was not applied in time", hash)
	}
	p, _ := store.Policy()
	wait(p.Hash())
	// A change plus a kick, as the API does.
	p, _ = store.Set(Default, 90)
	r.Kick()
	// Right after the kick the status is out of sync or applying; on a
	// fast machine the apply against the fake can be over before the
	// status is read, and the new policy is then applied already.
	if s := r.Status(context.Background()); !s.Applying && s.InSync && s.State.Hash != p.Hash() {
		t.Errorf("status right after the kick: neither applying nor applied: %+v", s)
	}
	wait(p.Hash())
	if s := r.Status(context.Background()); !s.InSync || s.Applying {
		t.Errorf("status after the apply: %+v", s)
	}
	cancel()
	<-done
}

// On a cluster of shards the policy goes on one replica of every shard,
// a shard changed by hand is put back alone, and a shard with no replica
// in step fails the apply and shows in the status.
func TestApplyShards(t *testing.T) {
	f1, f2 := &fakeCH{}, &fakeCH{}
	s1, s2 := httptest.NewServer(http.HandlerFunc(f1.handler)), httptest.NewServer(http.HandlerFunc(f2.handler))
	defer s1.Close()
	defer s2.Close()
	c1, err := ch.Open(s1.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := ch.Open(s2.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := New(store, c1, "logline", logx.Discard())
	down := ""
	r.Shards = func() []Target {
		return []Target{{Shard: 1, Node: "a", Client: c1}, {Shard: 2, Node: "c", Client: c2, Err: down}}
	}
	ctx := context.Background()
	st, err := r.Apply(ctx)
	if err != nil || len(f1.alters) != 1 || len(f2.alters) != 1 || st.TTL == "" {
		t.Fatalf("first apply: %+v %v, alters %v %v", st, err, f1.alters, f2.alters)
	}
	if _, err := r.Apply(ctx); err != nil || len(f1.alters) != 1 || len(f2.alters) != 1 {
		t.Fatalf("second apply: %v, alters %v %v", err, f1.alters, f2.alters)
	}
	if s := r.Status(ctx); !s.InSync || len(s.Shards) != 2 || s.Shards[1].Node != "c" || s.Shards[1].TTL != st.TTL {
		t.Errorf("status: %+v", s)
	}
	f2.mu.Lock()
	f2.ttl = "toDateTime(_time) + toIntervalDay(1)"
	f2.mu.Unlock()
	if s := r.Status(ctx); s.InSync {
		t.Errorf("in sync with shard 2 changed by hand: %+v", s)
	}
	if _, err := r.Apply(ctx); err != nil || len(f1.alters) != 1 || len(f2.alters) != 2 {
		t.Fatalf("shard 2 put back: %v, alters %v %v", err, f1.alters, f2.alters)
	}
	down = "no replica is in step"
	if _, err := store.Set(Default, 90); err != nil {
		t.Fatal(err)
	}
	if st, err := r.Apply(ctx); err == nil || !strings.Contains(st.Error, "shard 2: no replica is in step") {
		t.Fatalf("shard down: %+v %v", st, err)
	}
	if s := r.Status(ctx); s.InSync || s.Shards[1].Error == "" {
		t.Errorf("status with shard 2 down: %+v", s)
	}
	down = ""
	if _, err := r.Apply(ctx); err != nil || len(f1.alters) != 2 || len(f2.alters) != 3 {
		t.Fatalf("shard back: %v, alters %v %v", err, f1.alters, f2.alters)
	}
}

// TestDropWholeParts: one retention for everything turns on dropping
// only whole parts before the TTL goes on; an index of its own turns it
// off; a table that lost the setting by hand gets it back (D133-2).
func TestDropWholeParts(t *testing.T) {
	if !(Policy{DefaultDays: 90, Indexes: map[string]int{"web": 90}}).DropsWholeParts() || (Policy{DefaultDays: 90, Indexes: map[string]int{"web": 30}}).DropsWholeParts() ||
		(Policy{Indexes: map[string]int{"web": 30}}).DropsWholeParts() || (Policy{DefaultDays: 90, Rules: []Rule{{Index: "web", Host: "a", Days: 7}}}).DropsWholeParts() {
		t.Fatal("DropsWholeParts")
	}
	f := &fakeCH{}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := New(store, client, "logline", logx.Discard())
	ctx := context.Background()
	if err := store.Replace(Policy{DefaultDays: 90}); err != nil {
		t.Fatal(err)
	}
	st, err := r.Apply(ctx)
	if err != nil || !st.DropParts || !f.drop {
		t.Fatalf("uniform: %v %+v drop=%v", err, st, f.drop)
	}
	if len(f.alters) != 2 || !strings.Contains(f.alters[0], "MODIFY SETTING ttl_only_drop_parts = 1") || !strings.Contains(f.alters[1], "MODIFY TTL") {
		t.Errorf("alters: %q", f.alters)
	}
	// By hand someone resets it: the next apply sets it again, and the
	// TTL alone stays.
	f.drop = false
	f.alters = nil
	if st, err = r.Apply(ctx); err != nil || !f.drop || len(f.alters) != 1 {
		t.Errorf("repair: %v %q", err, f.alters)
	}
	// An index of its own: off.
	if err := store.Replace(Policy{DefaultDays: 90, Indexes: map[string]int{"web": 30}}); err != nil {
		t.Fatal(err)
	}
	f.alters = nil
	if st, err = r.Apply(ctx); err != nil || st.DropParts || f.drop || !strings.Contains(f.alters[0], "RESET SETTING") {
		t.Errorf("mixed: %v %+v %q", err, st, f.alters)
	}
}

// TestExportClause: an exported index keeps its days plus the margin,
// one under the default gets a clause of its own, and an exported index
// takes no rules (D133-3, 4).
func TestExportClause(t *testing.T) {
	p := Policy{DefaultDays: 90, Indexes: map[string]int{"web": 30, "app": 30}, Export: []string{"web", "audit"}}
	want := "toDateTime(`_time`) + toIntervalDay(30) DELETE WHERE `index` = 'app', " +
		"toDateTime(`_time`) + toIntervalDay(33) DELETE WHERE `index` = 'web', " +
		"toDateTime(`_time`) + toIntervalDay(93) DELETE WHERE `index` = 'audit', " +
		"toDateTime(`_time`) + toIntervalDay(90) DELETE WHERE `index` NOT IN ('app', 'audit', 'web')"
	if got := p.Clause(""); got != want {
		t.Errorf("clause:\n got %s\nwant %s", got, want)
	}
	if p.DropsWholeParts() || (Policy{DefaultDays: 90, Export: []string{"web"}}).DropsWholeParts() {
		t.Error("an export margin is not one retention")
	}
	if err := (Policy{Export: []string{"web"}, Rules: []Rule{{Index: "web", Host: "a", Days: 3}}}).Validate(); err == nil {
		t.Error("an exported index with rules passed")
	}
	if got := p.Describe(); !strings.HasSuffix(got, "; exported: audit, web") {
		t.Errorf("describe: %s", got)
	}
	if (Policy{DefaultDays: 90}).Hash() != (Policy{DefaultDays: 90, Export: []string{}}).Hash() {
		t.Error("an empty export list changes the hash")
	}
}

// A policy that 1.1.0 stored with more than MaxDays (it allowed 36500)
// is read as forever for those entries, is named for doctor and the
// upgrade check, and does not stop a later change to another index.
func TestStoredOverMaxReadsAsForever(t *testing.T) {
	dir := t.TempDir()
	stored := `{"default_days": 36500, "indexes": {"audit": 20000, "web": 30, "edge": 18250}}`
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(stored), 0o640); err != nil {
		t.Fatal(err)
	}
	p, exists, err := ReadDir(dir)
	if err != nil || !exists {
		t.Fatalf("read: %v %v", exists, err)
	}
	if p.DefaultDays != 0 || p.Indexes["audit"] != 0 || p.Indexes["web"] != 30 || p.Indexes["edge"] != MaxDays {
		t.Errorf("read as %+v; want the default and audit forever, web and edge as stored", p)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("the policy as read does not validate: %v", err)
	}
	if over := OverMaxDir(dir); strings.Join(over, ",") != "audit,default" {
		t.Errorf("over the maximum: %v", over)
	}
	// The document is untouched until something saves the policy.
	if data, _ := os.ReadFile(filepath.Join(dir, FileName)); string(data) != stored {
		t.Errorf("reading rewrote the document: %s", data)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.Set("web", 60)
	if err != nil {
		t.Fatalf("a change to another index is refused: %v", err)
	}
	if saved.Indexes["web"] != 60 || saved.Indexes["audit"] != 0 || saved.DefaultDays != 0 {
		t.Errorf("saved %+v", saved)
	}
	if over := OverMaxDir(dir); len(over) != 0 {
		t.Errorf("still over the maximum after a save: %v", over)
	}
	if _, err := s.Set("audit", MaxDays+1); err == nil {
		t.Error("a new retention past the maximum was accepted")
	}
}
