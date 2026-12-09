// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func allowOf(mode string, matches ...string) Allow {
	a := Allow{Mode: mode}
	for _, m := range matches {
		a.Hosts = append(a.Hosts, AllowEntry{Match: m})
	}
	return a
}

func TestPunycode(t *testing.T) {
	for in, want := range map[string]string{"bücher": "bcher-kva", "münchen": "mnchen-3ya", "ü": "tda", "例え": "r8jz45g"} {
		got, ok := punycode(in)
		if !ok || got != want {
			t.Errorf("punycode(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if h, ok := asciiHost("Bücher.Example."); !ok || h != "xn--bcher-kva.example" {
		t.Fatalf("asciiHost: %q %v", h, ok)
	}
}

func TestAllowMatch(t *testing.T) {
	a := allowOf(AllowEnforce, "logline.cloud", "*.slack.com", "203.0.113.0/24", "2001:db8::1", "BÜCHER.example", "xn--mnchen-3ya.example", ".corp.example")
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	l := compileAllow(a)
	cases := map[string]bool{
		"logline.cloud":           true,
		"LOGLINE.cloud.":          true,
		"www.logline.cloud":       false, // an exact name is only itself
		"hooks.slack.com":         true,
		"a.b.hooks.slack.com":     true,  // any depth below the suffix
		"slack.com":               false, // not the suffix itself
		"evilslack.com":           false,
		"203.0.113.77":            true,
		"203.0.114.1":             false,
		"[2001:db8::1]":           true,
		"2001:db8::2":             false,
		"::ffff:203.0.113.5":      true,
		"bücher.example":          true,
		"xn--bcher-kva.example":   true,
		"München.example":         true,
		"x.corp.example":          true,
		"corp.example":            false,
		"logline.cloud.evil.test": false,
	}
	for host, want := range cases {
		if got := l.allows(host); got != want {
			t.Errorf("allows(%q) = %v, want %v", host, got, want)
		}
	}
	// A name is never matched against a CIDR (D-PX-16): no lookup.
	if compileAllow(allowOf(AllowEnforce, "127.0.0.0/8")).allows("localhost") {
		t.Fatal("a name matched a CIDR")
	}
}

func TestAllowValidate(t *testing.T) {
	a := Allow{Mode: " Enforce ", Hosts: []AllowEntry{{Match: "Logline.Cloud", Note: " license "}, {Match: "logline.cloud", Note: "again"}, {Match: ".slack.com"}, {Match: "10.1.2.3/8"}}}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	want := Allow{Mode: AllowEnforce, Hosts: []AllowEntry{{Match: "logline.cloud", Note: "license"}, {Match: "*.slack.com"}, {Match: "10.0.0.0/8"}}}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("normalized: %+v", a)
	}
	for _, bad := range []Allow{
		{Mode: "block"},
		allowOf(AllowMonitor, "*"),
		allowOf(AllowMonitor, "https://logline.cloud"),
		allowOf(AllowMonitor, "logline.cloud:443"),
		allowOf(AllowMonitor, "a.*.example"),
		allowOf(AllowMonitor, "bad_host!"),
		{Mode: AllowMonitor, Hosts: []AllowEntry{{Match: "a.example", Note: "line\nbreak"}}},
		{Mode: AllowMonitor, Hosts: []AllowEntry{{Match: "a.example", Note: strings.Repeat("n", MaxAllowNote+1)}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	many := Allow{Mode: AllowMonitor}
	for i := 0; i <= MaxAllow; i++ {
		many.Hosts = append(many.Hosts, AllowEntry{Match: fmt.Sprintf("h%d.example", i)})
	}
	if err := many.Validate(); err == nil {
		t.Fatal("accepted more than MaxAllow")
	}
	if err := (&Allow{}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestResolveAllow(t *testing.T) {
	hosts := allowOf("", "a.example").Hosts
	cases := []struct {
		cur, next Allow
		want      string
	}{
		{Allow{}, Allow{Hosts: hosts}, AllowMonitor},                     // a first list starts in monitor
		{Allow{}, Allow{}, AllowOff},                                     // no list stays off
		{Allow{}, Allow{Mode: AllowEnforce, Hosts: hosts}, AllowEnforce}, // named: kept
		{Allow{Mode: AllowEnforce}, Allow{Hosts: hosts}, AllowEnforce},   // empty keeps the stored mode
		{Allow{Mode: AllowMonitor}, Allow{Mode: AllowOff}, AllowOff},
	}
	for _, c := range cases {
		if got := ResolveAllow(c.cur, c.next).Mode; got != c.want {
			t.Errorf("ResolveAllow(%q, %q with %d hosts) = %q, want %q", c.cur.Mode, c.next.Mode, len(c.next.Hosts), got, c.want)
		}
	}
}

func TestAllowEnforcedThroughProxyAndDirect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://blocked.example/landing", http.StatusFound)
			return
		}
		ok200(w, r)
	}))
	t.Cleanup(backend.Close)
	proxy := newProxy(t, hostOf(backend), "", "")
	var logs bytes.Buffer
	m := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL}, Allow: allowOf(AllowEnforce, "allowed.example")}, nil)
	m.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	c := &http.Client{Transport: m.Transport(PurposeWebhook, Options{}), Timeout: 5 * time.Second}

	resp, err := c.Get("http://allowed.example/ok")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	_, err = c.Get("http://blocked.example/x")
	var be *BlockedError
	if !errors.As(err, &be) || be.Host != "blocked.example" || be.Purpose != PurposeWebhook {
		t.Fatalf("through the proxy: %v", err)
	}
	if !strings.Contains(err.Error(), "egress: blocked.example is not in the outbound allow-list (Settings, Outbound and proxy)") {
		t.Fatalf("the error names the setting: %v", err)
	}
	// A redirect to a host not listed stops at that hop.
	if _, err := c.Get("http://allowed.example/redirect"); !IsBlocked(err) {
		t.Fatalf("redirect: %v", err)
	}
	for _, h := range proxy.hosts() {
		if strings.HasPrefix(h, "blocked.example") {
			t.Fatalf("the proxy was asked for %s", h)
		}
	}
	if o, ok := m.Last(PurposeWebhook, "blocked.example:80"); !ok || !strings.Contains(o.Error, "allow-list") {
		t.Fatalf("the refusal is the outcome: %+v", o)
	}

	// Directly: refused before any lookup or connection (the name does
	// not resolve, so a dial would fail differently).
	direct := manager(Settings{Proxy: Proxy{Mode: ModeOff}, Allow: allowOf(AllowEnforce, "allowed.example")}, nil)
	if _, err := (&http.Client{Transport: direct.Transport(PurposeIntel, Options{})}).Get("https://nowhere.invalid/feed"); !IsBlocked(err) {
		t.Fatalf("direct: %v", err)
	}
	// Loopback is inside the deployment: the allow-list never checks it
	// (the address policy lets a license call reach it; feeds it refuses).
	resp, err = (&http.Client{Transport: direct.Transport(PurposeRelease, Options{})}).Get(backend.URL)
	if err != nil {
		t.Fatalf("loopback: %v", err)
	}
	resp.Body.Close()

	b := m.BlocksFor("blocked.example")
	if b.Blocked != 2 || !reflect.DeepEqual(b.Purposes, []string{PurposeWebhook}) {
		t.Fatalf("counts: %+v", b)
	}
	// One line for the host within the minute, not two.
	if n := strings.Count(logs.String(), "egress: blocked"); n != 1 {
		t.Fatalf("%d lines:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "host=blocked.example") || !strings.Contains(logs.String(), "purpose=webhook") {
		t.Fatalf("line: %s", logs.String())
	}
}

func TestAllowMonitorCountsAndLetsThrough(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(ok200))
	t.Cleanup(backend.Close)
	proxy := newProxy(t, hostOf(backend), "", "")
	var logs bytes.Buffer
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	m := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL}, Allow: allowOf(AllowMonitor, "allowed.example")}, nil)
	m.Now = func() time.Time { return now }
	m.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	c := &http.Client{Transport: m.Transport(PurposeDestinations, Options{}), Timeout: 5 * time.Second}
	for i := 0; i < 3; i++ {
		resp, err := c.Get("http://hooks.example/x")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	b := m.BlocksFor("hooks.example")
	if b.WouldBlock != 3 || b.Blocked != 0 {
		t.Fatalf("counts: %+v", b)
	}
	if n := strings.Count(logs.String(), "egress: would block"); n != 1 {
		t.Fatalf("%d lines:\n%s", n, logs.String())
	}
	// A minute later the next line carries the calls since.
	now = now.Add(61 * time.Second)
	resp, err := c.Get("http://hooks.example/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(logs.String(), "count=3") {
		t.Fatalf("the second line counts the calls since the first:\n%s", logs.String())
	}
	// A day later the counts are gone.
	now = now.Add(25 * time.Hour)
	if got := m.Blocks(); len(got) != 0 {
		t.Fatalf("after a day: %+v", got)
	}
}

func TestBlockLogCap(t *testing.T) {
	var logs bytes.Buffer
	l := &blockLog{}
	l.setLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < MaxBlockLinesPerMinute+20; i++ {
		l.note(PurposeWebhook, fmt.Sprintf("h%d.example", i), false, now)
	}
	if n := strings.Count(logs.String(), `msg="egress: blocked"`); n != MaxBlockLinesPerMinute {
		t.Fatalf("%d lines in the minute", n)
	}
	l.note(PurposeWebhook, "late.example", false, now.Add(time.Minute))
	if !strings.Contains(logs.String(), "egress: blocked 20 more hosts") {
		t.Fatalf("no summary line:\n%s", logs.String()[len(logs.String())-300:])
	}
}

func TestCheckForDialers(t *testing.T) {
	m := manager(Settings{Allow: allowOf(AllowEnforce, "*.corp.example", "192.0.2.10")}, nil)
	m.SetAlwaysDirect(func() []string { return []string{"10.9.9.9"} })
	for host, blocked := range map[string]bool{
		"smtp.corp.example:587": false,
		"ldap.corp.example":     false,
		"192.0.2.10:22":         false,
		"[::1]:25":              false, // loopback
		"localhost:25":          false,
		"10.9.9.9:22":           false, // a cluster node
		"smtp.gmail.com:587":    true,
		"git.example.org":       true,
		"[2001:db8::5]:22":      true,
	} {
		for _, p := range []string{PurposeMail, PurposeLDAP, PurposeSFTP, PurposeConfGit} {
			err := m.Check(p, host)
			if blocked != IsBlocked(err) {
				t.Errorf("Check(%s, %s) = %v", p, host, err)
			}
		}
	}
	mon := manager(Settings{Allow: allowOf(AllowMonitor, "a.example")}, nil)
	if err := mon.Check(PurposeMail, "smtp.gmail.com:587"); err != nil {
		t.Fatal(err)
	}
	if b := mon.BlocksFor("smtp.gmail.com"); b.WouldBlock != 1 {
		t.Fatalf("monitor counts: %+v", b)
	}
	off := manager(Settings{}, nil)
	if err := off.Check(PurposeMail, "smtp.gmail.com:587"); err != nil || len(off.Blocks()) != 0 {
		t.Fatalf("off: %v %+v", err, off.Blocks())
	}
}

func TestDirectIsNeverChecked(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(ok200))
	t.Cleanup(backend.Close)
	saved := Default
	t.Cleanup(func() { Default = saved })
	Default = manager(Settings{Allow: allowOf(AllowEnforce)}, nil)
	req, _ := http.NewRequest(http.MethodGet, backend.URL, nil) // cannot fail: httptest's URL
	resp, err := Direct().RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(Default.Blocks()) != 0 {
		t.Fatal("Direct was counted")
	}
}

func TestTestMeetsTheAllowList(t *testing.T) {
	m := manager(Settings{Proxy: Proxy{Mode: ModeOff}, Allow: allowOf(AllowEnforce, "allowed.example")}, nil)
	res := m.Test(context.Background(), "https://blocked.example/")
	if res.OK || len(res.Steps) != 1 || res.Steps[0].Name != "allow" || res.Steps[0].OK || !strings.Contains(res.Error, "allow-list") {
		t.Fatalf("enforce: %+v", res)
	}
	if len(m.Blocks()) != 0 {
		t.Fatal("a test was counted as a refusal")
	}
	backend := httptest.NewServer(http.HandlerFunc(ok200))
	t.Cleanup(backend.Close)
	proxy := newProxy(t, hostOf(backend), "", "")
	mon := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL}, Allow: allowOf(AllowMonitor, "allowed.example")}, nil)
	res = mon.Test(context.Background(), "http://other.example/")
	if !res.OK || len(res.Steps) == 0 || res.Steps[0].Name != "allow" || !res.Steps[0].OK {
		t.Fatalf("monitor: %+v", res)
	}
}

func TestAllowInTheStoreAndHistory(t *testing.T) {
	st := OpenStore(&memDocs{}, nil)
	first := allowOf("", "logline.cloud")
	saved, v, err := st.Set(Change{Settings: Settings{Proxy: Proxy{Mode: ModeOff}}, Allow: &first, Version: VersionAbsent}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if saved.Allow.Mode != AllowMonitor {
		t.Fatalf("a first list is saved in monitor: %+v", saved.Allow)
	}
	// A change without the list keeps it.
	saved, v, err = st.Set(Change{Settings: Settings{Proxy: Proxy{Mode: ModeEnvironment}}, Version: v}, "admin")
	if err != nil || saved.Allow.Mode != AllowMonitor || len(saved.Allow.Hosts) != 1 {
		t.Fatalf("kept: %+v %v", saved.Allow, err)
	}
	enforce := allowOf(AllowEnforce, "logline.cloud", "*.slack.com")
	if _, _, err = st.Set(Change{Settings: saved, Allow: &enforce, Version: v}, "admin"); err != nil {
		t.Fatal(err)
	}
	got, _, err := st.Load()
	if err != nil || got.Allow.Mode != AllowEnforce || len(got.Allow.Hosts) != 2 {
		t.Fatalf("loaded: %+v %v", got.Allow, err)
	}
	pub := Public(got)
	if al, ok := pub["allow"].(map[string]any); !ok || al["mode"] != AllowEnforce || !reflect.DeepEqual(al["hosts"], []string{"logline.cloud", "*.slack.com"}) {
		t.Fatalf("public: %+v", pub)
	}
	if _, ok := Public(Settings{})["allow"]; ok {
		t.Fatal("an off list with no hosts is in the history")
	}
	bad := allowOf(AllowEnforce, "http://x.example/")
	if _, _, err := st.Set(Change{Settings: got, Allow: &bad, Version: VersionAny}, "admin"); err == nil {
		t.Fatal("a bad entry was stored")
	}
}

func TestPlanFor(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	if p := PlanFor(Settings{Proxy: Proxy{Mode: ModeOff}}, get); p.Proxied() {
		t.Fatalf("off: %+v", p)
	}
	p := PlanFor(Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.corp.example:3128", Username: "svc", Password: "pw",
		NoProxy: []string{"corp.example", ".internal.example", "10.0.0.0/8", "192.0.2.1", "idp.example:8443"}}}, get)
	want := Plan{HTTPS: "http://proxy.corp.example:3128", HTTP: "http://proxy.corp.example:3128", Credentials: true,
		NoProxy: []string{"corp.example", ".corp.example", ".internal.example", "10.0.0.0/8", "192.0.2.1"}}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("manual:\n got %+v\nwant %+v", p, want)
	}
	if p := PlanFor(Settings{Proxy: Proxy{Mode: ModeManual, URL: "socks5://socks.example:1080"}}, get); p.Proxied() || p.Unsupported != "socks5" {
		t.Fatalf("socks5: %+v", p)
	}
	if p := PlanFor(Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://p.example:1", NoProxy: []string{"*"}}}, get); p.Proxied() {
		t.Fatalf("no_proxy *: %+v", p)
	}
	env["HTTPS_PROXY"] = "http://user:secret@env-proxy.example:8080"
	env["no_proxy"] = ".corp.example,localhost"
	p = PlanFor(Settings{}, get)
	if p.HTTPS != "http://env-proxy.example:8080" || p.HTTP != "" || !p.Credentials || !reflect.DeepEqual(p.NoProxy, []string{".corp.example", "localhost", ".localhost"}) {
		t.Fatalf("environment: %+v", p)
	}
	if strings.Contains(fmt.Sprint(p), "secret") {
		t.Fatal("the plan carries the password")
	}
}
