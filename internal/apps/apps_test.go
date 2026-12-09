// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package apps

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/signing/signingtest"
	"github.com/Wimanaconda/logline/internal/state"
)

// testApp is an app in the document's shape, with a version and a
// dashboard title to vary.
func testApp(version, dashTitle string) map[string]any {
	return map[string]any{
		"format": 1, "name": "acme", "version": version, "title": "Acme audit", "description": "Acme's audit log.",
		"publisher": "Tests", "connects": []string{"acme"}, "requires": "1.0.0",
		"connectors": []any{map[string]any{
			"name": "audit", "title": "Audit log", "hosts": []string{"api.acme.example"},
			"settings": []any{map[string]any{"name": "token", "title": "Token", "type": "secret", "required": true}},
			"auth":     map[string]any{"type": "header", "name": "Authorization", "value": "Bearer {{token}}"},
			"request":  map[string]any{"url": "https://api.acme.example/audit", "query": map[string]any{"since": "{{window.start}}"}},
			"records":  map[string]any{"time": "ts", "id": "id"},
			"event":    map[string]any{"sourcetype": "acme:audit"},
		}},
		"sourcetypes": []any{
			map[string]any{"name": "acme:audit", "decoder": "json", "version": 1, "title": "Acme audit", "category": "cloud",
				"description": "Acme's audit records.", "docs": []string{"https://acme.example/docs"},
				"changes": []any{map[string]any{"version": 1, "note": "first"}}, "fields": []string{"actor"},
				"samples": []string{`{"id":"1","ts":"2026-11-10T00:00:00Z","actor":"pat"}`}},
			"nginx:error",
		},
		"dashboards": []any{map[string]any{"id": "acme-overview", "title": dashTitle, "earliest": "-24h", "latest": "now"}},
		"searches":   []any{map[string]any{"id": "acme-failures", "title": "Acme failures", "query": "index=main sourcetype=acme:audit result=failure", "schedule": map[string]any{"cron": "*/5 * * * *", "enabled": true}}},
	}
}

func appBytes(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type rig struct {
	m    *Manager
	st   state.Store
	ing  *ingest.Store
	dash *dashboard.Store
	sv   *saved.Store
}

func newRig(t *testing.T) *rig {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sv, err := saved.OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{st: st, ing: ingest.NewStoreOn(st), dash: dashboard.OpenStore(st), sv: sv}
	r.m = &Manager{St: st, Sourcetypes: r.ing, Dashboards: r.dash, Searches: r.sv, Version: "1.1.0-dev"}
	return r
}

func TestParse(t *testing.T) {
	a, err := Parse(appBytes(t, testApp("1.0.0", "Acme")), "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Sourcetypes) != 2 || a.Sourcetypes[1].Name != "nginx:error" || a.Sourcetypes[1].VRL == "" && a.Sourcetypes[1].Regex == "" {
		t.Errorf("the library reference is not written out: %+v", a.Sourcetypes[1].Entry.Sourcetype)
	}
	if strings.Join(a.Hosts(), ",") != "api.acme.example" {
		t.Errorf("hosts %v", a.Hosts())
	}
	// Written out, the reference is an entry: the stored app does not
	// change when the library does.
	out, _ := a.Marshal()
	var back struct{ Sourcetypes []json.RawMessage }
	json.Unmarshal(out, &back)
	if len(back.Sourcetypes) != 2 || !strings.HasPrefix(string(back.Sourcetypes[1]), "{") {
		t.Errorf("marshal kept the reference: %s", back.Sourcetypes[1])
	}
	for name, change := range map[string]func(m map[string]any){
		"too new":     func(m map[string]any) { m["requires"] = "9.0.0" },
		"unknown key": func(m map[string]any) { m["plugin"] = "x.so" },
		"bad name":    func(m map[string]any) { m["name"] = "Acme App" },
		"bad version": func(m map[string]any) { m["version"] = "1" },
		"empty": func(m map[string]any) {
			delete(m, "connectors")
			delete(m, "sourcetypes")
			delete(m, "dashboards")
			delete(m, "searches")
		},
		"no such entry": func(m map[string]any) { m["sourcetypes"] = []any{"nope:nope"} },
		"builtin clash": func(m map[string]any) { m["sourcetypes"].([]any)[0].(map[string]any)["name"] = "syslog" },
		"reserved dash": func(m map[string]any) { m["dashboards"].([]any)[0].(map[string]any)["id"] = "logline-x" },
		"bad connector": func(m map[string]any) { m["connectors"].([]any)[0].(map[string]any)["hosts"] = []string{} },
		"webhook": func(m map[string]any) {
			m["searches"].([]any)[0].(map[string]any)["alert"] = map[string]any{"condition": "results", "actions": []any{map[string]any{"type": "webhook", "url": "https://x"}}}
		},
		"format": func(m map[string]any) { m["format"] = 2 },
	} {
		m := testApp("1.0.0", "Acme")
		change(m)
		if _, err := Parse(appBytes(t, m), "1.1.0"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	big := testApp("1.0.0", "Acme")
	big["description"] = strings.Repeat("x", MaxSize)
	if _, err := Parse(appBytes(t, big), ""); err == nil {
		t.Error("an app over the size limit")
	}
}

func TestInstallUpgradeRemove(t *testing.T) {
	r := newRig(t)
	a, _ := Parse(appBytes(t, testApp("1.0.0", "Acme")), "")
	res, err := r.m.Install(a, Source{Kind: FromFile}, "pat")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Created) != 4 {
		t.Fatalf("created %v", res)
	}
	sv, _ := r.sv.Get("acme-failures")
	if sv.Owner != "pat" || !sv.Shared || sv.Schedule == nil || sv.Schedule.Enabled {
		t.Errorf("the search as installed: %+v", sv)
	}
	if st, err := r.ing.Sourcetype("acme:audit"); err != nil || st.Decoder != "json" {
		t.Errorf("sourcetype: %v %v", st, err)
	}
	list, _ := r.m.List()
	if len(list) != 1 || list[0].Version != "1.0.0" || len(list[0].Objects) != 4 || list[0].Connectors[0] != "audit" {
		t.Errorf("list: %+v", list)
	}
	if _, i, err := r.m.Connector("acme/audit"); err != nil || i != 0 {
		t.Errorf("connector: %v", err)
	}

	// The operator turns the alert on (a change of theirs); the upgrade
	// changes the dashboard's title and drops nginx:error.
	sv.Schedule.Enabled = true
	if _, err := r.sv.Update(sv, time.Time{}); err != nil {
		t.Fatal(err)
	}
	m2 := testApp("1.1.0", "Acme, new")
	m2["sourcetypes"] = m2["sourcetypes"].([]any)[:1]
	a2, _ := Parse(appBytes(t, m2), "")
	res, err = r.m.Install(a2, Source{Kind: FromFile}, "pat")
	if err != nil {
		t.Fatal(err)
	}
	if res.From != "1.0.0" || strings.Join(res.Kept, ",") != "search acme-failures" || len(res.Removed) != 1 || res.Removed[0] != "sourcetype nginx:error" {
		t.Errorf("upgrade: %+v", res)
	}
	if d, _ := r.dash.Get("acme-overview"); d.Title != "Acme, new" {
		t.Errorf("dashboard after the upgrade: %q", d.Title)
	}
	if sv, _ := r.sv.Get("acme-failures"); !sv.Schedule.Enabled {
		t.Error("the operator's change was lost")
	}

	// Remove: in use refused; then the unchanged objects go, the changed
	// search stays.
	r.m.InUse = func(app string) []string { return []string{"acme-prod"} }
	if _, err := r.m.Remove("acme"); !errors.Is(err, ErrInUse) {
		t.Errorf("remove in use: %v", err)
	}
	r.m.InUse = nil
	res, err = r.m.Remove("acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 2 || strings.Join(res.Kept, ",") != "search acme-failures" {
		t.Errorf("remove: %+v", res)
	}
	if _, err := r.dash.Get("acme-overview"); !errors.Is(err, dashboard.ErrNotFound) {
		t.Error("the dashboard stayed")
	}
	if list, _ := r.m.List(); len(list) != 0 {
		t.Errorf("still listed: %v", list)
	}
	if _, err := r.m.Remove("acme"); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
}

// TestConflictsAndAdoption: an object of the same name that is someone
// else's stops the install with nothing written; an identical one is
// adopted.
func TestConflictsAndAdoption(t *testing.T) {
	r := newRig(t)
	if _, err := r.dash.Create(dashboard.Dashboard{ID: "acme-overview", Title: "Mine", Owner: "kim"}); err != nil {
		t.Fatal(err)
	}
	a, _ := Parse(appBytes(t, testApp("1.0.0", "Acme")), "")
	_, err := r.m.Install(a, Source{Kind: FromFile}, "pat")
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Objects[0] != "dashboard acme-overview" {
		t.Fatalf("conflict: %v", err)
	}
	if _, err := r.ing.Sourcetype("acme:audit"); err == nil {
		t.Error("a conflicting install wrote something")
	}
	// The same dashboard as the app's: adopted.
	r.dash.Delete("acme-overview")
	if _, err := r.dash.Create(dashboard.Dashboard{ID: "acme-overview", Title: "Acme", Owner: "kim", Earliest: "-24h", Latest: "now"}); err != nil {
		t.Fatal(err)
	}
	res, err := r.m.Install(a, Source{Kind: FromFile}, "pat")
	if err != nil || strings.Join(res.Adopted, ",") != "dashboard acme-overview" {
		t.Errorf("adopt: %+v %v", res, err)
	}
}

// failingSearches fails every write, to see an install undone.
type failingSearches struct{ *saved.Store }

func (failingSearches) Create(saved.Search) (saved.Search, error) {
	return saved.Search{}, errors.New("disk full")
}

func TestInstallUndoneOnFailure(t *testing.T) {
	r := newRig(t)
	r.m.Searches = failingSearches{r.sv}
	a, _ := Parse(appBytes(t, testApp("1.0.0", "Acme")), "")
	if _, err := r.m.Install(a, Source{Kind: FromFile}, "pat"); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("install: %v", err)
	}
	if _, err := r.ing.Sourcetype("acme:audit"); err == nil {
		t.Error("the sourcetype written before the failure stayed")
	}
	if _, err := r.dash.Get("acme-overview"); err == nil {
		t.Error("the dashboard written before the failure stayed")
	}
	if list, _ := r.m.List(); len(list) != 0 {
		t.Errorf("listed after a failure: %v", list)
	}
}

func TestEnvelope(t *testing.T) {
	_, priv := signingtest.Keys(t)
	data := appBytes(t, testApp("1.0.0", "Acme"))
	env := Sign(data, Meta{Publisher: "Carbon Hammer", Official: true, Item: "acme-audit-x1y2z3", Version: 3, Signed: time.Now()}, priv)
	got, err := env.Open()
	if err != nil || string(got) != string(data) {
		t.Fatalf("open: %v", err)
	}
	// Through JSON, as it travels.
	b, _ := json.Marshal(env)
	var back Envelope
	json.Unmarshal(b, &back)
	if _, err := back.Open(); err != nil {
		t.Errorf("after JSON: %v", err)
	}
	for name, change := range map[string]func(e *Envelope){
		"app changed":       func(e *Envelope) { e.App = append([]byte(nil), e.App...); e.App[10] ^= 1 },
		"publisher changed": func(e *Envelope) { e.Meta.Publisher = "Someone" },
		"made official":     func(e *Envelope) { e.Meta.Official = false },
		"bad signature":     func(e *Envelope) { e.Signature = "AAAA" },
		"newline":           func(e *Envelope) { e.Meta.Item = "a\nb" },
	} {
		e := env
		change(&e)
		if _, err := e.Open(); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A version the library's staff approved is signed over nine lines, the
// seven of before plus the review's time and the word staff (D279-1):
// the review can be neither added to an older envelope nor taken from a
// reviewed one, and the installed list records it.
func TestEnvelopeReviewed(t *testing.T) {
	_, priv := signingtest.Keys(t)
	data := appBytes(t, testApp("1.0.0", "Acme"))
	reviewed := time.Date(2026, 11, 16, 8, 0, 0, 500_000_000, time.UTC)
	signed := time.Date(2026, 11, 16, 9, 30, 0, 0, time.UTC)
	env := Sign(data, Meta{Publisher: "Ada", Item: "acme-audit-x1y2z3", Version: 2, Signed: signed, Reviewed: &reviewed}, priv)
	// The text the site signs (its app-envelope.ts): the time to the
	// second, in UTC, then the reviewer.
	want := strings.Join([]string{"logline-app-v1", env.Meta.SHA256, "Ada", "false", "acme-audit-x1y2z3", "2", "2026-11-16T09:30:00Z", "2026-11-16T08:00:00Z", "staff"}, "\n")
	if got := env.Meta.SignedText(); got != want {
		t.Fatalf("signed text:\n%s\nwant:\n%s", got, want)
	}
	if _, err := env.Open(); err != nil {
		t.Fatal(err)
	}
	// Through JSON, as the site writes it.
	b, _ := json.Marshal(env)
	for _, s := range []string{`"reviewed":"2026-11-16T08:00:00Z"`, `"reviewer":"staff"`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("JSON lacks %s: %s", s, b)
		}
	}
	var back Envelope
	json.Unmarshal(b, &back)
	if _, err := back.Open(); err != nil {
		t.Errorf("after JSON: %v", err)
	}
	src := back.Source()
	if src.Kind != FromLibrary || src.Library != 2 || src.Reviewer != "staff" || src.Reviewed == nil || !src.Reviewed.Equal(reviewed.Truncate(time.Second)) {
		t.Errorf("source: %+v", src)
	}
	if got := src.Review(); got != "reviewed by staff on 2026-11-16" {
		t.Errorf("review: %q", got)
	}
	for name, change := range map[string]func(e *Envelope){
		"review dropped":      func(e *Envelope) { e.Meta.Reviewed, e.Meta.Reviewer = nil, "" },
		"review moved":        func(e *Envelope) { t := reviewed.Add(time.Hour); e.Meta.Reviewed = &t },
		"reviewer renamed":    func(e *Envelope) { e.Meta.Reviewer = "Ada" },
		"reviewer alone":      func(e *Envelope) { e.Meta.Reviewed = nil },
		"reviewer two lines":  func(e *Envelope) { e.Meta.Reviewer = "staff\nAda" },
		"made official":       func(e *Envelope) { e.Meta.Official = true },
		"signed time changed": func(e *Envelope) { e.Meta.Signed = signed.Add(time.Minute) },
	} {
		e := env
		change(&e)
		if _, err := e.Open(); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An envelope from before review existed verifies over seven lines
	// and says so; a review written into it does not verify.
	old := Sign(data, Meta{Publisher: "Ada", Item: "acme-audit-x1y2z3", Version: 1, Signed: signed}, priv)
	if n := len(strings.Split(old.Meta.SignedText(), "\n")); n != 7 {
		t.Errorf("seven lines, not %d", n)
	}
	if _, err := old.Open(); err != nil {
		t.Fatal(err)
	}
	if s := old.Source(); s.Reviewed != nil || s.Reviewer != "" || s.Review() != "published before review existed" {
		t.Errorf("old source: %+v, %q", s, s.Review())
	}
	forged := old
	forged.Meta.Reviewed, forged.Meta.Reviewer = &reviewed, Reviewer
	if _, err := forged.Open(); !errors.Is(err, ErrSignature) {
		t.Errorf("forged review: %v", err)
	}
	// The other sources' words, as the page and the command print them.
	if got := (Source{Kind: FromFile, Publisher: "Acme Inc."}).Review(); got != "unreviewed: from a file, published by Acme Inc." {
		t.Errorf("file: %q", got)
	}
	if got := (Source{Kind: FromBuiltin, Official: true}).Review(); got != "built into the engine" {
		t.Errorf("builtin: %q", got)
	}
}

func TestBuiltins(t *testing.T) {
	if _, err := Builtins(); err != nil {
		t.Fatal(err)
	}
}
