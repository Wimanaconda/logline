// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package intel_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/intel/inteltest"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

const testDB = "logline_intel_test"

func open(t *testing.T) *ch.Client {
	t.Helper()
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	ctx := context.Background()
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+testDB+" SYNC"); err != nil {
		t.Fatal(err)
	}
	if err := admin.Exec(ctx, "CREATE DATABASE "+testDB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+testDB+" SYNC") })
	c, err := ch.Open(dsn, testDB)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCorpusBuildAndCheck(t *testing.T) {
	c := open(t)
	ctx := context.Background()
	m := inteltest.Load(t, ctx, testDB, []*ch.Client{c})
	a, err := m.ActiveDoc()
	if err != nil {
		t.Fatal(err)
	}
	if a.Rows != 9 || a.ByType["ip"] != 3 || a.ByType["cidr"] != 1 || a.ByType["domain"] != 2 {
		t.Fatalf("build: %+v", a)
	}
	def, err := m.Resolve(ctx, []intel.Node{{Name: "local", Client: c}})
	if err != nil {
		t.Fatal(err)
	}
	if def.Net != "intel_v1_net" || !def.Auto || len(def.Fields) == 0 {
		t.Fatalf("def: %+v", def)
	}
	vs, err := m.Check(ctx, []string{
		"45.33.32.156", "203.0.113.9", "203.0.113.44", "198.51.100.77", "a.evil.example", "https://evil.example/x",
		"phisher@bad.example", "someone@login.bad.example", "http://malware.example/payload.exe",
		"0123456789ABCDEF0123456789ABCDEF", "10.0.0.5", "nonsense", "hxxp://evil[.]example/",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"45.33.32.156": "45.33.32.156", "203.0.113.9": "203.0.113.0/26", "203.0.113.44": "", "198.51.100.77": "198.51.100.77",
		"a.evil.example": "evil.example", "https://evil.example/x": "evil.example", "phisher@bad.example": "phisher@bad.example",
		"someone@login.bad.example": "login.bad.example", "http://malware.example/payload.exe": "http://malware.example/payload.exe",
		"0123456789ABCDEF0123456789ABCDEF": "0123456789abcdef0123456789abcdef", "10.0.0.5": "", "nonsense": "", "hxxp://evil[.]example/": "evil.example",
	}
	for _, v := range vs {
		got := ""
		if v.Match != nil {
			got = v.Match.Value
		}
		if got != want[v.Input] {
			t.Errorf("%s: matched %q (%s), want %q", v.Input, got, v.How, want[v.Input])
		}
	}
	if vs[2].Allowed == nil {
		t.Errorf("203.0.113.44 is not said to be allowlisted: %+v", vs[2])
	}
	if vs[11].Valid {
		t.Errorf("nonsense is said to be an indicator")
	}
	if vs[3].Match == nil || vs[3].Match.Confidence != 40 || len(vs[3].Listings) != 1 || vs[3].Listings[0].Threat != "Low-confidence test address" {
		t.Errorf("198.51.100.77: %+v", vs[3])
	}

	// The browser: facets, filters, paging.
	page, err := m.Indicators(ctx, intel.Query{Types: []string{"ip"}, Sort: "confidence", Desc: true, Access: []string{"*", "_*"}})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || page.Rows[0].Value != "45.33.32.156" || page.Facets["type"]["domain"] != 2 || page.Facets["confidence"]["90"] != 1 {
		t.Fatalf("page: %+v", page)
	}
	page, err = m.Indicators(ctx, intel.Query{Q: "phish", Access: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 {
		t.Fatalf("phish: %d rows, want 3: %+v", page.Total, page.Rows)
	}

	// The matches: two runs' sightings, and the overview as a reader of
	// web alone sees them.
	now := time.Now().UTC()
	rows := []map[string]any{
		{"_time": now.Add(-time.Minute).Format(time.RFC3339), "index": "web", "sourcetype": "nginx:access", "host": "web-01", "ioc_value": "45.33.32.156", "ioc_type": "ip", "ioc_field": "clientip", "ioc_feeds": "corpus", "ioc_confidence": 90.0},
		{"_time": now.Format(time.RFC3339), "index": "web", "sourcetype": "nginx:access", "host": "web-01", "ioc_value": "45.33.32.156", "ioc_type": "ip", "ioc_field": "clientip", "ioc_feeds": "corpus", "ioc_confidence": 90.0},
		{"_time": now.Format(time.RFC3339), "index": "os", "sourcetype": "linux_secure", "host": "db-01", "ioc_value": "203.0.113.0/26", "ioc_type": "cidr", "ioc_field": "src", "ioc_feeds": "corpus", "ioc_confidence": 80.0},
	}
	ss := intel.SightingsOf(rows, now, "intel-match", func(r map[string]any) (string, int64) { return "host=" + fmt.Sprint(r["host"]), 7 })
	if len(ss) != 2 || ss[0].Count != 2 {
		t.Fatalf("sightings: %+v", ss)
	}
	if err := m.Record(ctx, ss); err != nil {
		t.Fatal(err)
	}
	ov, err := m.MatchOverview(ctx, 24, []string{"web"})
	if err != nil {
		t.Fatal(err)
	}
	if ov.Matches != 2 || len(ov.Top) != 1 || ov.Top[0].Indicator != "45.33.32.156" || ov.ByFeed["corpus"] != 2 || len(ov.TopEntity) != 1 || ov.TopEntity[0].Item != 7 {
		t.Fatalf("overview for web: %+v", ov)
	}
	ov, err = m.MatchOverview(ctx, 24, []string{"*", "_*"})
	if err != nil {
		t.Fatal(err)
	}
	if ov.Matches != 3 || ov.Indicators != 2 {
		t.Fatalf("overview for all: %+v", ov)
	}
	seen, err := m.SeenOf(ctx, "45.33.32.156", []string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	if seen.Total != 2 || seen.ByField["clientip"] != 2 || len(seen.Latest) != 1 {
		t.Fatalf("seen: %+v", seen)
	}
	fm, err := m.FeedMatches(ctx, 14, []string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	if fm["corpus"][13] != 3 {
		t.Fatalf("feed matches: %v", fm)
	}
	page, err = m.Indicators(ctx, intel.Query{Matched: true, Access: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 {
		t.Fatalf("matched only: %+v", page)
	}

	// The allowlist's preview, then the allowlist itself: the domain
	// takes its subdomain and the URL with it.
	effect, err := m.AllowEffect(ctx, []intel.Allow{{Value: "bad.example", Type: "domain"}, {Value: "45.33.32.0/24", Type: "cidr"}})
	if err != nil {
		t.Fatal(err)
	}
	if effect[0] != 2 || effect[1] != 1 {
		t.Fatalf("allowlist effect: %v", effect)
	}
	if _, err := m.SetAllowlist(append(inteltest.Allow, intel.Allow{Value: "bad.example"}), "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Build(ctx, "test", true); err != nil {
		t.Fatal(err)
	}
	vs, err = m.Check(ctx, []string{"login.bad.example", "x.login.bad.example", "evil.example"})
	if err != nil {
		t.Fatal(err)
	}
	if vs[0].Match != nil || vs[1].Match != nil || vs[2].Match == nil {
		t.Fatalf("after the allowlist: %+v", vs)
	}
	only, err := m.OnlyFrom(ctx, "corpus")
	if err != nil || only != 7 {
		t.Fatalf("only from corpus: %d, %v", only, err)
	}

	// The feed's removal takes the build with it.
	if err := m.Delete(ctx, "corpus", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve(ctx, nil); !errors.Is(err, chsql.ErrNoIntel) {
		t.Fatalf("after the removal: %v", err)
	}
}

// feedServer serves made-up feeds in each form, counting requests, and a
// TAXII 2.1 server with a collection that pages and adds over time.
type feedServer struct {
	*httptest.Server
	mu    sync.Mutex
	stage int
	auth  []string
}

const textFeed = `# A made-up blocklist
# generated for the tests
198.51.100.1
198.51.100.2 # with a comment
not-an-indicator
2001:db8::1
`

const csvFeed = `# made-up export
# id,dateadded,url,url_status,threat,tags,link
"1","2026-11-01 10:00:00","http://bad.example/a.exe","online","malware_download","exe,loader","https://ref.example/1"
"2","2026-11-02 11:00:00","http://bad.example/b.exe","online","malware_download","exe","https://ref.example/2"
"3","2026-11-03 12:00:00","hxxp://worse[.]example/c","offline","phishing","","https://ref.example/3"
`

const jsonlFeed = `{"cidr":"192.0.2.0/25","sblid":"TEST1","rir":"test"}
{"cidr":"198.18.0.0/15","sblid":"TEST2","rir":"test"}
{"type":"metadata","records":2,"copyright":"made up for the tests"}
`

func bundle(objs ...string) string {
	return `{"type":"bundle","id":"bundle--1","objects":[` + strings.Join(objs, ",") + `]}`
}

func indicator(id, pattern, name string, conf int, until string) string {
	u := ""
	if until != "" {
		u = `,"valid_until":"` + until + `"`
	}
	return fmt.Sprintf(`{"type":"indicator","spec_version":"2.1","id":"indicator--%s","created":"2026-11-01T00:00:00Z","modified":"2026-11-0%sT00:00:00Z","name":%q,"pattern":%q,"pattern_type":"stix","valid_from":"2026-11-01T00:00:00Z","confidence":%d,"labels":["test"]%s}`,
		id, id[:1], name, pattern, conf, u)
}

func newFeedServer(t *testing.T) *feedServer {
	fs := &feedServer{}
	mux := http.NewServeMux()
	note := func(r *http.Request) {
		fs.mu.Lock()
		fs.auth = append(fs.auth, r.Header.Get("Authorization")+"|"+r.Header.Get("X-Key"))
		fs.mu.Unlock()
	}
	mux.HandleFunc("/list.txt", func(w http.ResponseWriter, r *http.Request) { note(r); w.Write([]byte(textFeed)) })
	mux.HandleFunc("/export.csv", func(w http.ResponseWriter, r *http.Request) { note(r); w.Write([]byte(csvFeed)) })
	mux.HandleFunc("/drop.json", func(w http.ResponseWriter, r *http.Request) { note(r); w.Write([]byte(jsonlFeed)) })
	mux.HandleFunc("/keyed/s3cret-key/recent.csv", func(w http.ResponseWriter, r *http.Request) { note(r); w.Write([]byte(csvFeed)) })
	mux.HandleFunc("/bundle.json", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		w.Write([]byte(bundle(
			indicator("1a", "[ipv4-addr:value = '203.0.113.200'] OR [domain-name:value = 'stix.example']", "Test C2", 80, ""),
			indicator("2b", "[file:hashes.'SHA-256' = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']", "Test sample", 70, ""),
			indicator("3c", "[url:value = 'http://old.example/x']", "Expired", 90, "2020-01-01T00:00:00Z"),
			`{"type":"malware","id":"malware--1","name":"not an indicator"}`,
		)))
	})
	// TAXII 2.1: discovery, an API root, its collections, and a
	// collection whose objects come in two pages, with more added later.
	tx := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/taxii+json;version=2.1")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/taxii2/", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		if r.Header.Get("Authorization") != "Bearer taxii-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tx(w, map[string]any{"title": "Test TAXII", "default": "/api1/", "api_roots": []string{"/api1/"}})
	})
	mux.HandleFunc("/api1/", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		tx(w, map[string]any{"title": "Test root", "versions": []string{"application/taxii+json;version=2.1"}})
	})
	mux.HandleFunc("/api1/collections/", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		tx(w, map[string]any{"collections": []map[string]any{{"id": "c-1", "title": "Test indicators", "can_read": true, "can_write": false}, {"id": "c-2", "title": "Write only", "can_read": false}}})
	})
	mux.HandleFunc("/api1/collections/c-1/objects/", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		fs.mu.Lock()
		stage := fs.stage
		fs.mu.Unlock()
		after := r.URL.Query().Get("added_after")
		next := r.URL.Query().Get("next")
		switch {
		case stage == 0 && next == "":
			w.Header().Set("X-TAXII-Date-Added-Last", "2026-11-01T00:00:00.000Z")
			tx(w, map[string]any{"more": true, "next": "p2", "objects": []json.RawMessage{json.RawMessage(indicator("4d", "[ipv4-addr:value = '198.51.100.40']", "Page one", 60, ""))}})
		case stage == 0 && next == "p2":
			w.Header().Set("X-TAXII-Date-Added-Last", "2026-11-02T00:00:00.000Z")
			tx(w, map[string]any{"more": false, "objects": []json.RawMessage{json.RawMessage(indicator("5e", "[domain-name:value = 'taxii.example']", "Page two", 60, ""))}})
		case stage == 1 && after == "2026-11-02T00:00:00.000Z":
			w.Header().Set("X-TAXII-Date-Added-Last", "2026-11-03T00:00:00.000Z")
			tx(w, map[string]any{"more": false, "objects": []json.RawMessage{json.RawMessage(indicator("6f", "[ipv4-addr:value = '198.51.100.41']", "Added later", 60, ""))}})
		default:
			tx(w, map[string]any{"more": false})
		}
	})
	fs.Server = httptest.NewServer(mux)
	t.Cleanup(fs.Close)
	return fs
}

func TestFeedsFromServers(t *testing.T) {
	c := open(t)
	ctx := context.Background()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := secrets.Generate()
	m := &intel.Manager{State: st, DB: testDB, Key: key, Allow: intel.AllowAll, Nodes: func() []intel.Node { return []intel.Node{{Name: "local", Client: c}} }}
	fs := newFeedServer(t)

	// The preview tells each form from its contents.
	for _, tc := range []struct {
		path, format string
		count        int
	}{{"/list.txt", "text", 3}, {"/export.csv", "csv", 3}, {"/drop.json", "json", 2}, {"/bundle.json", "stix", 3}} {
		pv, err := m.Preview(ctx, intel.Feed{Kind: intel.KindURL, URL: fs.URL + tc.path}, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if pv.Format != tc.format || pv.Count != tc.count {
			t.Errorf("%s: format %s with %d indicators, want %s with %d (notes %v)", tc.path, pv.Format, pv.Count, tc.format, tc.count, pv.Notes)
		}
	}

	// One feed of each form, the keyed one with its key in the URL.
	feeds := []intel.Feed{
		{Name: "Text list", Kind: intel.KindURL, URL: fs.URL + "/list.txt", Every: 3600, Enabled: true},
		{Name: "CSV export", Kind: intel.KindURL, URL: fs.URL + "/export.csv", Every: 3600, ExpireDays: 30, Enabled: true},
		{Name: "JSON lines", Kind: intel.KindURL, URL: fs.URL + "/drop.json", Every: 3600, Enabled: true, Confidence: 95},
		{Name: "STIX bundle", Kind: intel.KindURL, URL: fs.URL + "/bundle.json", Every: 3600, Enabled: true, SourceConfidence: true},
		{Name: "Keyed", Kind: intel.KindURL, URL: fs.URL + "/keyed/{key}/recent.csv", Every: 3600, Enabled: true, Auth: intel.Auth{Kind: "key", Secret: "s3cret-key"}},
		{Name: "TAXII", Kind: intel.KindTAXII, URL: fs.URL + "/api1/", Collection: "c-1", Every: 3600, ExpireDays: 90, Enabled: true, Auth: intel.Auth{Kind: "header", Header: "Authorization", Secret: "Bearer taxii-token"}},
	}
	for _, f := range feeds {
		made, err := m.Create(f, "test")
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		if f.Auth.Secret != "" && !strings.HasPrefix(made.Auth.Secret, secrets.Prefix) {
			t.Fatalf("%s: the secret is stored as %q", f.Name, made.Auth.Secret)
		}
		if f.Auth.Secret != "" && strings.Contains(fmt.Sprint(made.Public()), f.Auth.Secret) {
			t.Fatalf("%s: the public view carries the secret", f.Name)
		}
		got, err := m.Refresh(ctx, made.ID, "test", true)
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		if got.Status.State != "ok" || got.Status.Count == 0 {
			t.Fatalf("%s: %+v", f.Name, got.Status)
		}
	}
	d, err := m.Discover(ctx, fs.URL+"/taxii2/", intel.Auth{Kind: "header", Header: "Authorization", Secret: "Bearer taxii-token"})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Roots) != 1 || len(d.Roots[0].Collections) != 2 || d.Roots[0].Collections[0].Title != "Test indicators" {
		t.Fatalf("discovery: %+v", d)
	}
	if _, err := m.Discover(ctx, fs.URL+"/taxii2/", intel.Auth{}); err == nil {
		t.Fatal("discovery without the token worked")
	}
	tf, err := m.Feed("taxii")
	if err != nil {
		t.Fatal(err)
	}
	if tf.Status.Count != 2 || tf.Status.Cursor != "2026-11-02T00:00:00.000Z" {
		t.Fatalf("TAXII after the first refresh: %+v", tf.Status)
	}
	// The collection gains an object; the next refresh asks for what was
	// added since and keeps what it had.
	fs.mu.Lock()
	fs.stage = 1
	fs.mu.Unlock()
	tf, err = m.Refresh(ctx, "taxii", "test", false)
	if err != nil {
		t.Fatal(err)
	}
	if tf.Status.Count != 3 || tf.History[len(tf.History)-1].Added != 1 {
		t.Fatalf("TAXII after the second refresh: %+v %+v", tf.Status, tf.History)
	}

	vs, err := m.Check(ctx, []string{"198.51.100.2", "2001:db8::1", "http://bad.example/b.exe", "HTTP://worse.example/c", "192.0.2.77", "198.19.4.4",
		"203.0.113.200", "stix.example", strings.Repeat("a", 64), "http://old.example/x", "198.51.100.41", "taxii.example"})
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range vs {
		if v.Match == nil && i != 9 {
			t.Errorf("%s did not match", v.Input)
		}
	}
	if vs[9].Match != nil {
		t.Errorf("the expired STIX indicator matched")
	}
	if vs[6].Match != nil && vs[6].Match.Confidence != 80 {
		t.Errorf("the STIX indicator's own confidence: %d", vs[6].Match.Confidence)
	}
	if vs[4].Match != nil && vs[4].Match.Confidence != 95 {
		t.Errorf("the JSON feed's confidence: %d", vs[4].Match.Confidence)
	}

	// A failing refresh keeps what the feed had and says why.
	f, _, err := m.Update("text-list", intel.Change{URL: ptr(fs.URL + "/gone.txt")}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Refresh(ctx, f.ID, "test", false); err == nil {
		t.Fatal("a refresh from a missing URL worked")
	}
	f, err = m.Feed("text-list")
	if err != nil {
		t.Fatal(err)
	}
	if f.Status.State != "failing" || f.Status.Count != 3 || !strings.Contains(f.Status.Error, "404") {
		t.Fatalf("after a failed refresh: %+v", f.Status)
	}
	vs, err = m.Check(ctx, []string{"198.51.100.1"})
	if err != nil || vs[0].Match == nil {
		t.Fatalf("the failing feed's indicators went: %+v %v", vs, err)
	}

	// Turning a feed off takes its indicators out at the next build.
	off := false
	if _, _, err := m.Update("text-list", intel.Change{Enabled: &off}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Build(ctx, "test", true); err != nil {
		t.Fatal(err)
	}
	vs, err = m.Check(ctx, []string{"198.51.100.1"})
	if err != nil || vs[0].Match != nil || len(vs[0].Inactive) != 1 {
		t.Fatalf("the disabled feed still matches: %+v %v", vs, err)
	}
	// Every request with a key or token carried it as set.
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, a := range fs.auth {
		if strings.Contains(a, "s3cret") {
			t.Fatalf("the URL key was sent in a header: %q", a)
		}
	}
}

func ptr[T any](v T) *T { return &v }
