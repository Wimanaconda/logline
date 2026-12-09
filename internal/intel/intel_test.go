// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func TestClassify(t *testing.T) {
	for _, tc := range []struct{ in, typ, value string }{
		{"198.51.100.7", TypeIP, "198.51.100.7"},
		{" 198.51.100.7:443 ", TypeIP, "198.51.100.7"},
		{"::ffff:198.51.100.7", TypeIP, "198.51.100.7"},
		{"2001:DB8::1", TypeIP, "2001:db8::1"},
		{"203.0.113.0/24", TypeCIDR, "203.0.113.0/24"},
		{"203.0.113.9/24", TypeCIDR, "203.0.113.0/24"},
		{"203.0.113.9/32", TypeIP, "203.0.113.9"},
		{"Evil.Example.", TypeDomain, "evil.example"},
		{"*.evil.example", TypeDomain, "evil.example"},
		{"evil[.]example", TypeDomain, "evil.example"},
		{"hxxps://Evil.example/Path", TypeURL, "https://evil.example/path"},
		{"http://198.51.100.7:8080/x", TypeURL, "http://198.51.100.7:8080/x"},
		{"0123456789ABCDEF0123456789ABCDEF", TypeMD5, "0123456789abcdef0123456789abcdef"},
		{strings.Repeat("ab", 20), TypeSHA1, strings.Repeat("ab", 20)},
		{strings.Repeat("c", 64), TypeSHA256, strings.Repeat("c", 64)},
		{"Phisher@Bad.Example", TypeEmail, "phisher@bad.example"},
		{"bob[@]bad[.]example", TypeEmail, "bob@bad.example"},
		{"localhost", "", ""},
		{"not an indicator", "", ""},
		{"1234", "", ""},
		{"evil.123", "", ""},
		{"", "", ""},
	} {
		typ, v, ok := Classify(tc.in)
		if typ != tc.typ || v != tc.value || ok != (tc.typ != "") {
			t.Errorf("Classify(%q) = %q %q %v, want %q %q", tc.in, typ, v, ok, tc.typ, tc.value)
		}
	}
}

func TestTriePrefix(t *testing.T) {
	for in, want := range map[[2]string]string{
		{TypeIP, "198.51.100.7"}:    "::ffff:198.51.100.7/128",
		{TypeIP, "2001:db8::1"}:     "2001:db8::1/128",
		{TypeCIDR, "10.0.0.0/8"}:    "::ffff:10.0.0.0/104",
		{TypeCIDR, "2001:db8::/32"}: "2001:db8::/32",
		{TypeDomain, "a.example"}:   "",
	} {
		if got := TriePrefix(in[0], in[1]); got != want {
			t.Errorf("TriePrefix(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestSniffAndParse(t *testing.T) {
	text := "# comment\n198.51.100.1\n\n; another\nevil.example # phishing kit\nnope\n"
	p, err := Parse([]byte(text), FormatAuto, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != FormatText || len(p.Indicators) != 2 || p.Skipped != 1 || p.Indicators[1].Threat != "phishing kit" {
		t.Fatalf("text: %+v", p)
	}
	csvBody := "value;kind;score;seen\n198.51.100.2;ip-dst;0.9;2026-11-01\nbad.example;domain;75;1793500000\n"
	p, err = Parse([]byte(csvBody), FormatAuto, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != FormatCSV || !p.Header || len(p.Indicators) != 2 || p.Mapping.Value != "value" || p.Mapping.Type != "kind" || p.Mapping.Confidence != "score" {
		t.Fatalf("csv: %+v %+v", p, p.Mapping)
	}
	if p.Indicators[0].Confidence != 90 || p.Indicators[1].Confidence != 75 {
		t.Fatalf("csv confidence: %+v", p.Indicators)
	}
	// A header in the comment above the first row, abuse.ch's way.
	csv2 := "# made up\n# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"confidence_level\"\n\"2026-11-01 00:00:00\",\"1\",\"198.51.100.3:443\",\"ip:port\",\"botnet_cc\",\"100\"\n\"2026-11-01 00:00:00\",\"2\",\"" + strings.Repeat("d", 64) + "\",\"sha256_hash\",\"payload\",\"50\"\n"
	p, err = Parse([]byte(csv2), FormatCSV, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Indicators) != 2 || p.Indicators[0].Value != "198.51.100.3" || p.Indicators[1].Type != TypeSHA256 || p.Indicators[0].Confidence != 100 || p.Indicators[0].Threat != "botnet_cc" {
		t.Fatalf("abuse.ch-shaped csv: %+v %+v", p.Indicators, p.Mapping)
	}
	// Columns without names: the value column found by its contents.
	p, err = Parse([]byte("1,198.51.100.4,x\n2,198.51.100.5,y\n"), FormatCSV, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Header || p.Mapping.Value != "2" || len(p.Indicators) != 2 {
		t.Fatalf("headless csv: %+v %+v", p, p.Mapping)
	}
	js := `{"data":[{"indicator":"198.51.100.6","tags":["a","b"],"confidence":"high"},{"indicator":"x"}]}`
	p, err = Parse([]byte(js), FormatAuto, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != FormatJSON || len(p.Indicators) != 1 || p.Mapping.Path != "data" || p.Indicators[0].Confidence != 85 || len(p.Indicators[0].Tags) != 2 {
		t.Fatalf("json: %+v %+v", p, p.Mapping)
	}
	p, err = Parse([]byte(`["198.51.100.8","evil.example"]`), FormatAuto, nil)
	if err != nil || len(p.Indicators) != 2 {
		t.Fatalf("json strings: %+v %v", p, err)
	}
	stix := `{"type":"bundle","objects":[{"type":"indicator","spec_version":"2.1","pattern_type":"stix","pattern":"[ipv4-addr:value = '198.51.100.9'] OR [url:value = 'http://x.example/a\\'b']","confidence":70,"name":"N"},{"type":"indicator","pattern_type":"sigma","pattern":"title: x"},{"type":"domain-name","value":"obs.example"},{"type":"file","hashes":{"MD5":"` + strings.Repeat("e", 32) + `"}},{"type":"indicator","pattern":"[domain-name:value IN ('a.example', 'b.example')]","revoked":true}]}`
	p, err = Parse([]byte(stix), FormatAuto, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != FormatSTIX || len(p.Indicators) != 4 || p.Indicators[0].Confidence != 70 || p.Indicators[1].Value != "http://x.example/a'b" {
		t.Fatalf("stix: %+v", p.Indicators)
	}
}

func TestPatternValues(t *testing.T) {
	got := PatternValues(`[file:hashes.'SHA-256' = '` + strings.Repeat("a", 64) + `' AND file:name = 'x.exe'] OR [domain-name:value IN ('a.example', 'b.example')] OR [ipv4-addr:value LIKE '10.%'] OR [network-traffic:dst_ref.value = '198.51.100.10']`)
	var types []string
	for _, in := range got {
		types = append(types, in.Type)
	}
	if strings.Join(types, ",") != "sha256,domain,domain,ip" {
		t.Fatalf("pattern values: %+v", got)
	}
}

func TestMergeIndicators(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	old := now.Add(-48 * time.Hour)
	prev := []Indicator{
		{Type: TypeIP, Value: "198.51.100.1", FirstSeen: old, LastSeen: old},
		{Type: TypeIP, Value: "198.51.100.2", FirstSeen: old, LastSeen: old},
		{Type: TypeIP, Value: "198.51.100.3", FirstSeen: old, LastSeen: now.AddDate(0, 0, -40)},
	}
	cur := []Indicator{
		{Type: TypeIP, Value: "198.51.100.1"},
		{Type: TypeIP, Value: "198.51.100.4", Confidence: 10},
		{Type: TypeIP, Value: "198.51.100.4", Confidence: 90, Threat: "best"},
	}
	out, added, removed := mergeIndicators(prev, cur, Feed{ExpireDays: 30}, now, false)
	if len(out) != 2 || added != 1 || removed != 2 || !out[0].FirstSeen.Equal(old) || out[1].Confidence != 90 || out[1].Threat != "best" {
		t.Fatalf("replace: %+v %d %d", out, added, removed)
	}
	out, added, removed = mergeIndicators(prev, cur, Feed{ExpireDays: 30}, now, true)
	if len(out) != 3 || added != 1 || removed != 1 {
		t.Fatalf("keep: %+v %d %d", out, added, removed)
	}
}

func TestDue(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	feeds := []Feed{
		{ID: "new", Enabled: true, Every: 3600},
		{ID: "fresh", Enabled: true, Every: 3600, Status: Status{LastRun: now.Add(-10 * time.Minute), State: "ok"}},
		{ID: "stale", Enabled: true, Every: 3600, Status: Status{LastRun: now.Add(-2 * time.Hour), State: "ok"}},
		{ID: "failing", Enabled: true, Every: 86400, Status: Status{LastRun: now.Add(-90 * time.Minute), State: "failing"}},
		{ID: "off", Enabled: false},
		{ID: "manual", Enabled: true, Every: 0, Status: Status{LastRun: now.Add(-100 * time.Hour), State: "ok"}},
		{ID: "list", Kind: KindList, Enabled: true, Status: Status{LastRun: now, Batch: 2, State: "ok"}},
	}
	var ids []string
	for _, f := range Due(feeds, now) {
		ids = append(ids, f.ID)
	}
	if strings.Join(ids, ",") != "new,stale,failing" {
		t.Fatalf("due: %v", ids)
	}
}

func TestPresetsCheck(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Presets {
		if seen[p.ID] {
			t.Errorf("preset %s twice", p.ID)
		}
		seen[p.ID] = true
		f := FromPreset(p)
		if p.NeedsKey {
			f.Auth.Secret = "k"
		}
		if err := f.Check(); err != nil {
			t.Errorf("%s: %v", p.ID, err)
		}
		if p.Terms == "" || p.TermsURL == "" || p.License == "" {
			t.Errorf("%s: its terms are not recorded", p.ID)
		}
		if p.Every < p.MinEvery {
			t.Errorf("%s: refreshes more often than its terms allow", p.ID)
		}
		if p.NeedsKey != strings.Contains(p.URL, "{key}") {
			t.Errorf("%s: a key in the URL and NeedsKey disagree", p.ID)
		}
	}
}

func TestFeedCheck(t *testing.T) {
	for _, tc := range []struct {
		f    Feed
		want string
	}{
		{Feed{Name: "x", Kind: KindURL, URL: "ftp://a.example/x", Every: 3600}, "http or https"},
		{Feed{Name: "x", Kind: KindURL, URL: "https://user:pw@a.example/x", Every: 3600}, "credentials"},
		{Feed{Name: "x", Kind: KindURL, URL: "https://a.example/x", Every: 61}, "refresh schedule"},
		{Feed{Name: "x", Kind: KindURL, URL: "https://a.example/x", Every: 3600, Auth: Auth{Kind: "key"}}, "{key}"},
		{Feed{Name: "x", Kind: KindURL, URL: "https://a.example/x", Every: 3600, Keep: true}, "expiry"},
		{Feed{Name: "x", Kind: KindTAXII, URL: "https://a.example/api/", Every: 3600}, "collection"},
		{Feed{Name: "x", Kind: KindURL, URL: "https://a.example/x", Every: 3600, Types: []string{"ipv7"}}, "type"},
		{Feed{Name: "", Kind: KindList}, "name"},
	} {
		err := tc.f.Check()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.f, err, tc.want)
		}
	}
	f := Feed{Name: "ok", Kind: KindURL, URL: "https://a.example/x", Every: 3600, Types: []string{"hash", "ip"}}
	if err := f.Check(); err != nil || f.Confidence != 70 || !slices.Equal(f.Types, []string{"ip", "md5", "sha1", "sha256"}) {
		t.Fatalf("defaults: %+v %v", f, err)
	}
}

func TestAllow(t *testing.T) {
	now := time.Now()
	al, err := CheckAllow([]Allow{{Value: "10.0.0.0/8"}, {Value: "Corp.Example"}, {Value: "198.51.100.7"}, {Value: "corp.example"}, {Value: "old.example", Expires: now.Add(-time.Hour)}}, "me", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(al) != 4 || al[1].Type != TypeDomain || al[0].By != "me" {
		t.Fatalf("checked: %+v", al)
	}
	for _, tc := range []struct {
		typ, v string
		hit    bool
	}{
		{TypeIP, "10.1.2.3", true}, {TypeIP, "11.1.2.3", false}, {TypeDomain, "a.corp.example", true}, {TypeURL, "https://www.corp.example/x", true},
		{TypeEmail, "x@corp.example", true}, {TypeIP, "198.51.100.7", true}, {TypeDomain, "old.example", false}, {TypeDomain, "notcorp.example", false},
	} {
		if got := allowedBy(al, tc.typ, tc.v, now) != nil; got != tc.hit {
			t.Errorf("%s: allowlisted %v, want %v", tc.v, got, tc.hit)
		}
	}
	if _, err := CheckAllow([]Allow{{Value: "what is this"}}, "", now); err == nil {
		t.Fatal("a value that is no indicator was taken")
	}
}

func TestMergeSQL(t *testing.T) {
	now := time.Now()
	sql := mergeSQL("logline", 4, buildInput{Now: now, Feeds: []FeedBatch{{Feed: "a", Batch: 2, Confidence: 80}, {Feed: "b", Batch: 7, Confidence: 60, SourceConfidence: true, ExpireDays: 30}},
		Allow: []Allow{{Value: "10.0.0.0/8", Type: TypeCIDR}, {Value: "corp.example", Type: TypeDomain}, {Value: strings.Repeat("a", 32), Type: TypeMD5}}})
	for _, want := range []string{"(`feed`, `batch`) IN (('a', 2), ('b', 7))", "transform(`feed`, ['a', 'b'], [80, 60], 70)", "has(['b'], `feed`)", "isIPAddressInRange", "'corp.example'", "SELECT 4 AS `version`", "GROUP BY `v`"} {
		if !strings.Contains(sql, want) {
			t.Errorf("merge SQL lacks %q:\n%s", want, sql)
		}
	}
}

func TestListEdits(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{State: st, DB: "x"}
	f, err := m.Create(Feed{Name: "My list", Kind: KindList, Enabled: true}, "me")
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != "my-list" || f.Every != 0 {
		t.Fatalf("created: %+v", f)
	}
	res, err := m.EditList(f.ID, ListChange{Text: "198.51.100.1\nevil.example\nnope\n", Threat: "from a report"})
	if err != nil || res.Added != 2 || res.Skipped != 1 {
		t.Fatalf("add: %+v %v", res, err)
	}
	res, err = m.EditList(f.ID, ListChange{Text: "evil.example\n198.51.100.2", Remove: []string{"198.51.100.1"}})
	if err != nil || res.Added != 1 || res.Updated != 1 || res.Removed != 1 || res.Total != 2 {
		t.Fatalf("edit: %+v %v", res, err)
	}
	items, err := m.List(f.ID)
	if err != nil || len(items) != 2 {
		t.Fatalf("list: %+v %v", items, err)
	}
	if _, err := m.Create(Feed{Name: "My list", Kind: KindList, Enabled: true}, "me"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Feed("my-list-2"); err != nil {
		t.Fatalf("a second feed of one name: %v", err)
	}
	// A URL feed takes no list.
	u, err := m.Create(Feed{Name: "Remote", Kind: KindURL, URL: "https://a.example/x", Every: 3600}, "me")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.EditList(u.ID, ListChange{Text: "198.51.100.1"}); err == nil {
		t.Fatal("a URL feed took a list")
	}
	// A change keeps a stored secret the change leaves out.
	k, err := m.Create(Feed{Name: "Keyed", Kind: KindURL, URL: "https://a.example/{key}/x", Every: 3600, Auth: Auth{Kind: "key", Secret: "abc"}}, "me")
	if err != nil {
		t.Fatal(err)
	}
	conf := 20
	k2, _, err := m.Update(k.ID, Change{Confidence: &conf, Auth: &Auth{Kind: "key"}}, "me")
	if err != nil || k2.Auth.Secret != k.Auth.Secret || k2.Confidence != 20 {
		t.Fatalf("update: %+v %v", k2, err)
	}
	if pub := k2.Public(); pub.Auth.Secret != "" || !pub.Auth.SecretSet {
		t.Fatalf("public: %+v", pub.Auth)
	}
	// A preset takes its address, form and terms; its id is the preset's.
	pf, err := m.Create(Feed{Kind: KindPreset, Preset: "spamhaus-drop-v4", Name: "DROP", Every: 43200, Enabled: true}, "me")
	if err != nil || pf.ID != "spamhaus-drop-v4" || pf.URL == "" || pf.Terms == "" || pf.Mapping == nil || pf.Mapping.Value != "cidr" {
		t.Fatalf("preset: %+v %v", pf, err)
	}
	if _, err := m.Create(Feed{Kind: KindPreset, Preset: "spamhaus-drop-v6", Name: "DROP 6", Every: 900, Enabled: true}, "me"); err == nil || !strings.Contains(err.Error(), "at most every hour") {
		t.Fatalf("a refresh the terms do not allow: %v", err)
	}
	if _, err := m.Create(Feed{Kind: KindPreset, Preset: "threatfox-recent", Name: "TF", Every: 3600, Enabled: true}, "me"); err == nil || !strings.Contains(err.Error(), "needs your key") {
		t.Fatalf("a keyed preset without its key: %v", err)
	}
}
