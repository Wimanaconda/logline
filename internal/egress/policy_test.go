// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPolicyClasses(t *testing.T) {
	m := manager(Settings{}, nil)
	m.SetProtectedPorts(func() Ports { return Ports{Local: []int{8123}} })
	c := m.current()
	type tc struct {
		purpose string
		addr    string
		port    int
		rule    string
		refuse  bool
	}
	cases := []tc{
		// Always refused, whatever the purpose.
		{PurposeSSO, "169.254.169.254", 80, RuleMetadata, true},
		{PurposeMail, "fd00:ec2::254", 80, RuleMetadata, true},
		{PurposeBackup, "100.100.100.200", 80, RuleMetadata, true},
		{PurposeRelease, "64:ff9b::a9fe:a9fe", 80, RuleMetadata, true}, // NAT64 of 169.254.169.254
		{PurposeWebhook, "169.254.10.1", 80, RuleLinkLocal, true},
		{PurposeLDAP, "fe80::1", 389, RuleLinkLocal, true},
		{PurposeWebhook, "0.0.0.0", 80, RuleUnspecified, true},
		{PurposeMail, "0.1.2.3", 25, RuleUnspecified, true},
		{PurposeDestinations, "::", 443, RuleUnspecified, true},
		{PurposeWebhook, "224.0.0.1", 80, RuleMulticast, true},
		{PurposeWebhook, "255.255.255.255", 80, RuleMulticast, true},
		{PurposeWebhook, "ff02::1", 80, RuleMulticast, true},
		// The deployment's own ports, for every purpose; other ports of
		// loopback are each purpose's.
		{PurposeSSO, "127.0.0.1", 8123, RuleOwnPort, true},
		{PurposeMail, "::1", 8123, RuleOwnPort, true},
		{PurposeSSO, "127.0.0.1", 8080, "", false},
		{PurposeMail, "127.0.0.1", 25, "", false},
		{PurposeRelease, "127.0.0.1", 443, "", false},
		// Loopback: refused for what a user points at an address (feeds,
		// URL lookups and rule URLs refuse it with a guard of their own).
		{PurposeLookups, "127.0.0.1", 80, "", false},
		{PurposeWebhook, "127.0.0.1", 9999, RuleLoopback, true},
		{PurposeDestinations, "::1", 9999, RuleLoopback, true},
		{PurposeConnectors, "127.0.0.2", 443, RuleLoopback, true},
		// Private: the monitor mode (the default) counts and lets through
		// for webhooks, destinations and connectors; the rest may reach it.
		{PurposeWebhook, "10.0.0.5", 80, RulePrivate, false},
		{PurposeDestinations, "192.168.1.9", 443, RulePrivate, false},
		{PurposeConnectors, "fd12::5", 443, RulePrivate, false},
		{PurposeWebhook, "100.64.1.1", 80, RulePrivate, false},
		{PurposeMail, "10.0.0.5", 25, "", false},
		{PurposeLDAP, "172.16.4.4", 636, "", false},
		{PurposeSSO, "10.0.0.5", 443, "", false},
		{PurposeBackup, "10.0.0.5", 9000, "", false}, // not an address of the deployment
		{PurposeSFTP, "10.0.0.5", 22, "", false},
		{PurposeConfGit, "10.0.0.5", 22, "", false},
		{PurposeLookups, "10.0.0.5", 80, "", false},
		{PurposeIntel, "10.0.0.5", 80, "", false},
		{PurposeRelease, "10.0.0.5", 443, "", false},
		// Public addresses go.
		{PurposeWebhook, "203.0.113.7", 443, "", false},
		{PurposeWebhook, "2001:db8::7", 443, "", false},
	}
	for _, x := range cases {
		j := c.judgeAddr(x.purpose, x.addr, netip.MustParseAddr(x.addr), x.port, false)
		if j.rule != x.rule || j.refuse != x.refuse {
			t.Errorf("%s %s:%d: %+v, want rule %q refuse %v", x.purpose, x.addr, x.port, j, x.rule, x.refuse)
		}
	}

	// enforce refuses private addresses; allow lets them through uncounted.
	enf := manager(Settings{Policy: Policy{Private: PrivateEnforce}}, nil).current()
	if j := enf.judgeAddr(PurposeWebhook, "10.0.0.5", netip.MustParseAddr("10.0.0.5"), 80, false); j.rule != RulePrivate || !j.refuse {
		t.Fatalf("enforce: %+v", j)
	}
	if j := enf.judgeAddr(PurposeMail, "10.0.0.5", netip.MustParseAddr("10.0.0.5"), 25, false); j.rule != "" {
		t.Fatalf("enforce leaves SMTP alone: %+v", j)
	}
	al := manager(Settings{Policy: Policy{Private: PrivateAllow}}, nil).current()
	if j := al.judgeAddr(PurposeWebhook, "10.0.0.5", netip.MustParseAddr("10.0.0.5"), 80, false); j.rule != "" {
		t.Fatalf("allow: %+v", j)
	}

	// Internal services: by name, by address or CIDR, or by the call's
	// own mark; never past an always-refused rule.
	in := manager(Settings{Policy: Policy{Private: PrivateEnforce, Internal: []AllowEntry{{Match: "chat.corp.example"}, {Match: "10.20.0.0/16"}, {Match: "127.0.0.1"}}}}, nil)
	in.SetProtectedPorts(func() Ports { return Ports{Local: []int{8123}} })
	ic := in.current()
	for _, x := range []struct {
		host, addr string
		port       int
		internal   bool
		rule       string
	}{
		{"chat.corp.example", "10.0.0.5", 443, false, ""},
		{"other.corp.example", "10.0.0.5", 443, false, RulePrivate},
		{"x.corp.example", "10.20.3.4", 443, false, ""},
		{"10.0.0.5", "10.0.0.5", 443, true, ""},
		{"127.0.0.1", "127.0.0.1", 9999, false, ""},
		{"127.0.0.1", "127.0.0.1", 8123, false, RuleOwnPort},
		{"chat.corp.example", "169.254.169.254", 80, false, RuleMetadata},
		{"localhost", "127.0.0.1", 9999, true, ""},
	} {
		if j := ic.judgeAddr(PurposeWebhook, x.host, netip.MustParseAddr(x.addr), x.port, x.internal); j.rule != x.rule {
			t.Errorf("internal %s (%s:%d, %v): %+v, want %q", x.host, x.addr, x.port, x.internal, j, x.rule)
		}
	}

	// The ports by where they listen: a Local port on loopback only (a
	// bucket on this host's own address and ClickHouse's native port
	// number is not ClickHouse), a Node port on every address of the
	// deployment, a cluster node's included.
	saved := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = saved })
	interfaceAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.10")} }
	nm := manager(Settings{}, nil)
	nm.SetAlwaysDirect(func() []string { return []string{"192.0.2.11"} })
	nm.SetProtectedPorts(func() Ports { return Ports{Local: []int{9000}, Node: []int{443, 9181}} })
	nc := nm.current()
	for _, x := range []struct {
		addr string
		port int
		own  bool
	}{
		{"127.0.0.1", 9000, true}, {"127.0.0.1", 443, true}, {"192.0.2.10", 443, true}, {"192.0.2.11", 9181, true},
		{"192.0.2.10", 9000, false}, {"192.0.2.12", 443, false}, {"192.0.2.10", 8080, false},
	} {
		j := nc.judgeAddr(PurposeBackup, x.addr, netip.MustParseAddr(x.addr), x.port, false)
		if (j.rule == RuleOwnPort) != x.own {
			t.Errorf("%s:%d: %+v, own %v", x.addr, x.port, j, x.own)
		}
	}
}

func TestPolicyValidate(t *testing.T) {
	p := Policy{Private: " Enforce ", Internal: []AllowEntry{{Match: "Chat.Corp.Example."}, {Match: "chat.corp.example", Note: "dup"}, {Match: "10.20.0.0/16", Note: "lab"}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Private != PrivateEnforce || len(p.Internal) != 2 || p.Internal[0].Match != "chat.corp.example" || p.Internal[1].Match != "10.20.0.0/16" {
		t.Fatalf("%+v", p)
	}
	for _, bad := range []Policy{{Private: "deny"}, {Internal: []AllowEntry{{Match: "http://x/"}}}, {Internal: []AllowEntry{{Match: "x.example", Note: "a\x01b"}}}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (Policy{}).PrivateMode() != PrivateMonitor {
		t.Fatal("the default is monitor")
	}
}

func TestPolicyDirect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		w.Write([]byte("ok")) // best effort: a test server's answer
	}))
	t.Cleanup(backend.Close)
	_, port, _ := strings.Cut(strings.TrimPrefix(backend.URL, "http://"), ":")
	var logs bytes.Buffer
	m := manager(Settings{Proxy: Proxy{Mode: ModeOff}}, nil)
	m.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	hook := &http.Client{Transport: m.Transport(PurposeWebhook, Options{}), Timeout: 5 * time.Second}

	// A name that resolves to loopback is refused for a webhook, at
	// the dial, with the policy's error.
	_, err := hook.Post("http://localhost:"+port+"/x", "application/json", nil)
	pe := AsPolicy(err)
	if pe == nil || pe.Rule != RuleLoopback || pe.Purpose != PurposeWebhook {
		t.Fatalf("localhost: %v", err)
	}
	if !strings.Contains(err.Error(), "is a loopback address and webhooks may not reach it; mark it as an internal service under Settings, Outbound and proxy") {
		t.Fatalf("the error names the setting: %v", err)
	}
	// A license call to the same server goes.
	resp, err := (&http.Client{Transport: m.Transport(PurposeRelease, Options{})}).Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// A redirect from an allowed server to the metadata address stops
	// at that hop, before any connection.
	restore := m.LoopbackForTests()
	_, err = hook.Get(backend.URL + "/redirect")
	restore()
	if pe := AsPolicy(err); pe == nil || pe.Rule != RuleMetadata || pe.Addr.String() != "169.254.169.254" {
		t.Fatalf("redirect: %v", err)
	}

	// The internal switch: a host named under Settings, Outbound and
	// proxy, or a call marked Internal.
	named := manager(Settings{Proxy: Proxy{Mode: ModeOff}, Policy: Policy{Internal: []AllowEntry{{Match: "127.0.0.1"}}}}, nil)
	resp, err = (&http.Client{Transport: named.Transport(PurposeWebhook, Options{})}).Get(backend.URL)
	if err != nil {
		t.Fatalf("named internal: %v", err)
	}
	resp.Body.Close()
	dest := &http.Client{Transport: m.Transport(PurposeDestinations, Options{})}
	if _, err := dest.Get(backend.URL); AsPolicy(err) == nil {
		t.Fatalf("a destination not marked: %v", err)
	}
	req, _ := http.NewRequestWithContext(Internal(context.Background()), http.MethodGet, backend.URL, nil)
	resp, err = dest.Do(req)
	if err != nil {
		t.Fatalf("a destination marked internal: %v", err)
	}
	resp.Body.Close()
	// The marked call's connection is not the unmarked one's.
	if _, err := dest.Get(backend.URL); AsPolicy(err) == nil {
		t.Fatalf("an unmarked call after a marked one: %v", err)
	}

	// The deployment's own ports, for every purpose.
	p, _ := strconv.Atoi(port)
	m.SetProtectedPorts(func() Ports { return Ports{Local: []int{p}} })
	if _, err := (&http.Client{Transport: m.Transport(PurposeSSO, Options{})}).Get(backend.URL); AsPolicy(err) == nil || AsPolicy(err).Rule != RuleOwnPort {
		t.Fatalf("own port: %v", err)
	}
	m.SetProtectedPorts(nil)

	// Counted and logged.
	var found bool
	for _, b := range m.PolicyBlocks() {
		if b.Host == "127.0.0.1" && b.Blocked > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("counts: %+v", m.PolicyBlocks())
	}
	if !strings.Contains(logs.String(), "egress: refused by the address policy") || !strings.Contains(logs.String(), "rule=loopback") {
		t.Fatalf("logs: %s", logs.String())
	}
}

func TestPolicyThroughProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(ok200))
	t.Cleanup(backend.Close)
	proxy := newProxy(t, hostOf(backend), "", "")
	saved := lookupIP
	t.Cleanup(func() { lookupIP = saved })
	looked := map[string]int{}
	lookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		looked[host]++
		switch host {
		case "hooks.example.test":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		case "internal.example.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		case "meta.example.test":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "rebind.example.test":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	m := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL}, Policy: Policy{Private: PrivateEnforce}}, nil)
	hook := &http.Client{Transport: m.Transport(PurposeWebhook, Options{}), Timeout: 5 * time.Second}
	resp, err := hook.Get("http://hooks.example.test/ok")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, h := range []string{"internal.example.test", "meta.example.test", "rebind.example.test", "10.1.2.3", "metadata.google.internal"} {
		if _, err := hook.Get("http://" + h + "/x"); AsPolicy(err) == nil {
			t.Errorf("%s through the proxy: %v", h, err)
		}
	}
	for _, h := range proxy.hosts() {
		if !strings.HasPrefix(h, "hooks.example.test") {
			t.Fatalf("the proxy was asked for %s", h)
		}
	}
	// A name that does not resolve here is the proxy's (D404-6).
	resp, err = hook.Get("http://outside.example.test/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// A license call's name is not looked up here at all; an address
	// it names is judged.
	lic := &http.Client{Transport: m.Transport(PurposeRelease, Options{}), Timeout: 5 * time.Second}
	resp, err = lic.Get("http://license.example.test/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if looked["license.example.test"] != 0 {
		t.Fatal("a license call's name was looked up")
	}
	if _, err := lic.Get("http://169.254.169.254/latest"); AsPolicy(err) == nil {
		t.Fatalf("a metadata address through the proxy: %v", err)
	}
}

func TestPolicyCheck(t *testing.T) {
	m := manager(Settings{}, nil)
	m.SetProtectedPorts(func() Ports { return Ports{Local: []int{9000}} })
	if err := m.Check(PurposeMail, "127.0.0.1:25"); err != nil {
		t.Fatalf("a local relay: %v", err)
	}
	if err := m.Check(PurposeMail, "169.254.169.254:25"); AsPolicy(err) == nil {
		t.Fatalf("metadata: %v", err)
	}
	if err := m.Check(PurposeSFTP, "localhost:9000"); AsPolicy(err) == nil || AsPolicy(err).Rule != RuleOwnPort {
		t.Fatalf("own port by name: %v", err)
	}
	if err := m.Check(PurposeLDAP, "nowhere.invalid:389"); err != nil {
		t.Fatalf("a name that does not resolve is the dialer's: %v", err)
	}
}

func TestPolicyJudge(t *testing.T) {
	saved := lookupIP
	t.Cleanup(func() { lookupIP = saved })
	lookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "chat.corp.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		return nil, errors.New("no such host")
	}
	m := manager(Settings{}, nil)
	ctx := context.Background()
	if v := m.Judge(ctx, PurposeWebhook, "chat.corp.example:443", false); v.Result != "monitor" || v.Rule != RulePrivate || len(v.Addrs) != 1 {
		t.Fatalf("monitor: %+v", v)
	}
	if v := m.Judge(ctx, PurposeWebhook, "chat.corp.example:443", true); v.Result != "allowed" {
		t.Fatalf("marked internal: %+v", v)
	}
	if v := m.Judge(ctx, PurposeMail, "chat.corp.example:25", false); v.Result != "allowed" {
		t.Fatalf("mail: %+v", v)
	}
	if v := m.Judge(ctx, PurposeWebhook, "169.254.169.254", false); v.Result != "refused" || v.Rule != RuleMetadata {
		t.Fatalf("metadata: %+v", v)
	}
	if v := m.Judge(ctx, PurposeWebhook, "elsewhere.example", false); v.Result != "unresolved" {
		t.Fatalf("unresolved: %+v", v)
	}
	// The error names the name and the address.
	e := &PolicyError{Purpose: PurposeWebhook, Host: "chat.corp.example", Addr: netip.MustParseAddr("10.0.0.5"), Rule: RulePrivate}
	if e.Error() != "egress: chat.corp.example (10.0.0.5) is a private address and webhooks may not reach it; mark it as an internal service under Settings, Outbound and proxy" {
		t.Fatal(e.Error())
	}
	e = &PolicyError{Purpose: PurposeWebhook, Host: "10.0.0.5", Addr: netip.MustParseAddr("10.0.0.5"), Rule: RulePrivate}
	if !strings.HasPrefix(e.Error(), "egress: 10.0.0.5 is a private address and webhooks may not reach it;") {
		t.Fatal(e.Error())
	}
}

func TestPolicyStoredAndViewed(t *testing.T) {
	st := OpenStore(&memDocs{}, nil)
	p := Policy{Private: "enforce", Internal: []AllowEntry{{Match: "chat.corp.example", Note: "Mattermost"}}}
	if _, _, err := st.Set(Change{Settings: Settings{}, Policy: &p, Version: VersionAbsent}, "admin"); err != nil {
		t.Fatal(err)
	}
	// A change without a policy keeps it.
	got, v, err := st.Set(Change{Settings: Settings{Proxy: Proxy{Mode: ModeOff}}, Version: VersionAny}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy.Private != PrivateEnforce || len(got.Policy.Internal) != 1 {
		t.Fatalf("kept: %+v", got.Policy)
	}
	view := ViewOf(got, v, time.Now())
	if view.Policy.Private != PrivateEnforce || view.Policy.Internal[0].Note != "Mattermost" {
		t.Fatalf("view: %+v", view.Policy)
	}
	if def := ViewOf(Settings{}, "", time.Now()); def.Policy.Private != PrivateMonitor || def.Policy.Internal == nil {
		t.Fatalf("default view: %+v", def.Policy)
	}
	pub := Public(got)
	if pol, ok := pub["policy"].(map[string]any); !ok || pol["private"] != PrivateEnforce {
		t.Fatalf("public: %+v", pub)
	}
	if _, ok := Public(Settings{})["policy"]; ok {
		t.Fatal("a default policy is not in the history")
	}
}

// TestPolicyInternalPorts: an internal service with a port covers that
// port only, never past the deployment's own ports (D416-17).
func TestPolicyInternalPorts(t *testing.T) {
	for _, x := range []struct{ in, want string }{
		{"127.0.0.1:9000", "127.0.0.1:9000"},
		{"Relay.Corp.Example:8080", "relay.corp.example:8080"},
		{"[::1]:80", "[::1]:80"},
		{"[::ffff:127.0.0.1]:80", "127.0.0.1:80"},
		{"localhost", "localhost"},
		{"::1", "::1"},
	} {
		if got, err := normalizeInternalMatch(x.in); err != nil || got != x.want {
			t.Errorf("%q: %q %v, want %q", x.in, got, err, x.want)
		}
	}
	for _, bad := range []string{"127.0.0.1:0", "127.0.0.1:65536", "x.example:http", "*.corp.example:443", "10.0.0.0/8:80", "http://127.0.0.1:80"} {
		if got, err := normalizeInternalMatch(bad); err == nil {
			t.Errorf("accepted %q as %q", bad, got)
		}
	}
	m := manager(Settings{Policy: Policy{Internal: []AllowEntry{{Match: "127.0.0.1:9000"}, {Match: "relay.local:8088"}, {Match: "127.0.0.1:8123"}}}}, nil)
	m.SetProtectedPorts(func() Ports { return Ports{Local: []int{8123}} })
	c := m.current()
	for _, x := range []struct {
		host, addr string
		port       int
		rule       string
	}{
		{"127.0.0.1", "127.0.0.1", 9000, ""},
		{"127.0.0.1", "127.0.0.1", 9001, RuleLoopback},
		{"relay.local", "127.0.0.1", 8088, ""},
		{"relay.local", "127.0.0.1", 8089, RuleLoopback},
		{"localhost", "127.0.0.1", 8088, RuleLoopback},
		{"127.0.0.1", "127.0.0.1", 8123, RuleOwnPort},
	} {
		if j := c.judgeAddr(PurposeWebhook, x.host, netip.MustParseAddr(x.addr), x.port, false); j.rule != x.rule {
			t.Errorf("%s (%s:%d): %+v, want %q", x.host, x.addr, x.port, j, x.rule)
		}
	}
	if v := m.Judge(context.Background(), PurposeWebhook, "127.0.0.1:9000", false); v.Result != "allowed" || !v.Internal {
		t.Errorf("judge at the port: %+v", v)
	}
	if v := m.Judge(context.Background(), PurposeWebhook, "127.0.0.1:9001", false); v.Result != "refused" || v.Internal {
		t.Errorf("judge at another port: %+v", v)
	}
}

// TestPolicyMigrate: the one-time change of 1.6.0 adds the entries it is
// given, marked kept, once; a change keeps the mark only on an entry it
// keeps, and can drop it (D416-15).
func TestPolicyMigrate(t *testing.T) {
	st := OpenStore(&memDocs{}, nil)
	keep := []AllowEntry{{Match: "127.0.0.1:9000", Note: "kept from before 1.6; review: Alert webhook relay"}, {Match: "localhost:8088", Note: "kept from before 1.6; review: Chat and paging hec"}}
	added, done, err := st.Migrate(MigrationLoopbackKept, keep, "logline")
	if err != nil || !done || !slices.Equal(added, []string{"127.0.0.1:9000", "localhost:8088"}) {
		t.Fatalf("first: %v %v %v", added, done, err)
	}
	got, v, err := st.Load()
	if done, merr := st.Migrated(MigrationLoopbackKept); err != nil || merr != nil || !done || !slices.Equal(got.Policy.Kept, added) || len(got.Policy.Internal) != 2 || got.UpdatedBy != "logline" {
		t.Fatalf("stored: %+v %v %v", got, err, merr)
	}
	// Once: a second start changes nothing.
	if added, done, err := st.Migrate(MigrationLoopbackKept, []AllowEntry{{Match: "127.0.0.2:1"}}, "logline"); err != nil || done || added != nil {
		t.Fatalf("again: %v %v %v", added, done, err)
	}
	// The page sends no kept list: the mark stays on what it keeps.
	pol := Policy{Internal: []AllowEntry{{Match: "127.0.0.1:9000"}, {Match: "chat.corp.example"}}}
	got, v, err = st.Set(Change{Policy: &pol, Version: v}, "admin")
	if err != nil || !slices.Equal(got.Policy.Kept, []string{"127.0.0.1:9000"}) {
		t.Fatalf("a change: %+v %v", got.Policy, err)
	}
	// A change cannot mark an entry, and an empty list marks none.
	pol = Policy{Internal: got.Policy.Internal, Kept: []string{"chat.corp.example", "127.0.0.1:9000"}}
	got, v, err = st.Set(Change{Policy: &pol, Version: v}, "admin")
	if err != nil || !slices.Equal(got.Policy.Kept, []string{"127.0.0.1:9000"}) {
		t.Fatalf("a change marking: %+v %v", got.Policy, err)
	}
	pol = Policy{Internal: got.Policy.Internal, Kept: []string{}}
	if got, _, err = st.Set(Change{Policy: &pol, Version: v}, "admin"); err != nil || len(got.Policy.Kept) != 0 || len(got.Policy.Internal) != 2 {
		t.Fatalf("reviewed: %+v %v", got.Policy, err)
	}
	// A fresh setting records the change and writes no setting.
	docs := &memDocs{}
	fresh := OpenStore(docs, nil)
	if added, done, err := fresh.Migrate(MigrationLoopbackKept, nil, "logline"); err != nil || !done || added != nil {
		t.Fatalf("fresh: %v %v %v", added, done, err)
	}
	if v := fresh.Version(); v != VersionAbsent {
		t.Fatalf("a fresh setting was written: %q", v)
	}
	if done, err := fresh.Migrated(MigrationLoopbackKept); err != nil || !done {
		t.Fatalf("fresh record: %v %v", done, err)
	}
	// A restore of the setting leaves the record.
	if _, err := fresh.Restore(Settings{}, "admin"); err != nil {
		t.Fatal(err)
	}
	if done, err := fresh.Migrated(MigrationLoopbackKept); err != nil || !done {
		t.Fatalf("restored: %v %v", done, err)
	}
}
