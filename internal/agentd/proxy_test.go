// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestParseWinHTTP: WinHTTP's machine proxy as WinHttpGetDefaultProxyConfiguration
// answers it: a proxy for every scheme, one per scheme, http alone (so
// https goes direct), no proxy, auto-detection, and the bypass list with
// <local>.
func TestParseWinHTTP(t *testing.T) {
	sp := parseWinHTTP(winhttpNamedProxy, "proxy.corp:8080", "*.corp;10.*;<local>")
	if sp.HTTPS != "proxy.corp:8080" || !sp.Local || !slices.Equal(sp.Bypass, []string{"*.corp", "10.*"}) || sp.Source != "WinHTTP" {
		t.Errorf("one proxy: %+v", sp)
	}
	sp = parseWinHTTP(winhttpNamedProxy, "http=web.corp:80;https=secure.corp:443", "")
	if sp.HTTPS != "secure.corp:443" || sp.Local || len(sp.Bypass) != 0 {
		t.Errorf("per scheme: %+v", sp)
	}
	sp = parseWinHTTP(winhttpNamedProxy, "http=web.corp:80", "")
	if sp.HTTPS != "" {
		t.Errorf("http only serves https: %+v", sp)
	}
	sp = parseWinHTTP(winhttpNamedProxy, "http://p.corp:3128 ftp=x:21", "<LOCAL> ; *.lab")
	if sp.HTTPS != "http://p.corp:3128" || !sp.Local || !slices.Equal(sp.Bypass, []string{"*.lab"}) {
		t.Errorf("spaces and case: %+v", sp)
	}
	if sp := parseWinHTTP(winhttpNoProxy, "", ""); sp.HTTPS != "" || sp.Auto != "" {
		t.Errorf("no proxy: %+v", sp)
	}
	if sp := parseWinHTTP(winhttpDefaultProxy, "ignored:1", ""); sp.HTTPS != "" {
		t.Errorf("the default: %+v", sp)
	}
	if sp := parseWinHTTP(winhttpAutomaticProxy, "", ""); sp.HTTPS != "" || sp.Auto != "auto-detection" {
		t.Errorf("automatic: %+v", sp)
	}
}

const scutilEnabled = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
    2 : intranet.example
  }
  ExcludeSimpleHostnames : 1
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 3128
  HTTPProxy : web.example
  HTTPSEnable : 1
  HTTPSPort : 8443
  HTTPSProxy : secure.example
}
`

const scutilDisabled = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
  HTTPEnable : 0
  HTTPSEnable : 0
}
`

const scutilPAC = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
  }
  FTPPassive : 1
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://wpad.example/proxy.pac
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      HTTPSEnable : 1
      HTTPSProxy : scoped.example
    }
  }
}
`

// TestParseScutil: macOS's system proxy from scutil --proxy: an HTTPS
// proxy with exceptions and simple host names, none, and a PAC file (with
// a scoped dictionary that is not read).
func TestParseScutil(t *testing.T) {
	sp := parseScutil(scutilEnabled)
	if sp.HTTPS != "secure.example:8443" || !sp.Local || !slices.Equal(sp.Bypass, []string{"*.local", "169.254/16", "intranet.example"}) || sp.Auto != "" || sp.Source != "scutil" {
		t.Errorf("enabled: %+v", sp)
	}
	if sp := parseScutil(scutilDisabled); sp.HTTPS != "" || sp.Auto != "" || sp.Local {
		t.Errorf("disabled: %+v", sp)
	}
	sp = parseScutil(scutilPAC)
	if sp.HTTPS != "" || sp.Auto != "a PAC file (http://wpad.example/proxy.pac)" {
		t.Errorf("PAC: %+v", sp)
	}
	r := resolver{system: SystemProxyFunc(func() (SystemProxy, error) { return parseScutil(scutilPAC), nil })}.resolve(agent.Proxy{Mode: agent.ProxySystem}, "local")
	if r.proxy != nil || !strings.Contains(r.note, "the system proxy is a PAC file (http://wpad.example/proxy.pac), which the agent does not read") || !strings.Contains(r.note, "--proxy") {
		t.Errorf("PAC goes direct with a note: %+v", r)
	}
}

// TestLinuxSystemProxy: the service's environment first, else
// /etc/environment, quotes and comments and all.
func TestLinuxSystemProxy(t *testing.T) {
	file := filepath.Join(t.TempDir(), "environment")
	os.WriteFile(file, []byte("# proxies\nPATH=\"/usr/bin\"\nhttps_proxy=\"http://etc.example:3128\"\nexport no_proxy='.corp,10.0.0.0/8'\n"), 0o644)
	none := func(string) string { return "" }
	sp, err := linuxSystemProxy(none, file)
	if err != nil || sp.HTTPS != "http://etc.example:3128" || !slices.Equal(sp.Bypass, []string{".corp", "10.0.0.0/8"}) || sp.Source != file {
		t.Errorf("/etc/environment: %+v %v", sp, err)
	}
	env := map[string]string{"HTTPS_PROXY": "http://svc.example:8080", "NO_PROXY": "a.example"}
	sp, err = linuxSystemProxy(func(k string) string { return env[k] }, file)
	if err != nil || sp.HTTPS != "http://svc.example:8080" || sp.Source != "the service's environment" {
		t.Errorf("the service's environment: %+v %v", sp, err)
	}
	sp, err = linuxSystemProxy(none, filepath.Join(t.TempDir(), "missing"))
	if err != nil || sp.HTTPS != "" {
		t.Errorf("no file: %+v %v", sp, err)
	}
}

// TestBypass: NO_PROXY's, WinHTTP's and macOS's entries.
func TestBypass(t *testing.T) {
	b := parseBypass([]string{"corp.example", ".sub.example", "*.lab", "10.*", "192.168.0.0/16", "169.254/16", "203.0.113.9", "only.example:8443", "web-?"}, true)
	for host, want := range map[string]bool{
		"corp.example": true, "a.corp.example": true, "xcorp.example": false,
		"sub.example": false, "a.sub.example": true,
		"x.lab": true, "a.b.lab": true, "lab": true, // a simple name: <local>
		"10.1.2.3": true, "11.1.2.3": false,
		"192.168.4.5": true, "169.254.1.1": true, "203.0.113.9": true, "203.0.113.10": false,
		"only.example": false, // its port is 8443
		"web-1":        true, "engine.example": false, "CORP.EXAMPLE.": true,
	} {
		if got := b.match(host, "443"); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if !b.match("only.example", "8443") {
		t.Error("a port's entry")
	}
	if !parseBypass([]string{"*"}, false).match("anything.example", "443") {
		t.Error("* is everything")
	}
	if parseBypass(nil, false).match("engine", "443") {
		t.Error("a simple name without <local>")
	}
}

// TestRouteModes: each mode's proxy for the engine, loopback never
// proxied, NO_PROXY and the system's bypass list honoured.
func TestRouteModes(t *testing.T) {
	env := map[string]string{"HTTPS_PROXY": "env.example:3128", "NO_PROXY": ".internal"}
	sys := SystemProxy{Source: "WinHTTP", HTTPS: "sys.example:8080", Bypass: []string{"*.corp"}, Local: true}
	rv := resolver{getenv: func(k string) string { return env[k] }, system: SystemProxyFunc(func() (SystemProxy, error) { return sys, nil })}
	engine, _ := url.Parse("https://logline.example:8443/api")
	proxyOf := func(r *route, u *url.URL) string {
		if p := r.proxyFor(u); p != nil {
			return p.String()
		}
		return "direct"
	}
	for _, c := range []struct {
		p    agent.Proxy
		want string
	}{
		{agent.Proxy{Mode: agent.ProxyNone}, "direct"},
		{agent.Proxy{Mode: agent.ProxyManual, URL: "http://user:pw@manual.example:8080"}, "http://user:pw@manual.example:8080"},
		{agent.Proxy{Mode: agent.ProxyManual, URL: "socks5://socks.example:1080"}, "socks5://socks.example:1080"},
		{agent.Proxy{Mode: agent.ProxyEnvironment}, "http://env.example:3128"},
		{agent.Proxy{Mode: agent.ProxySystem}, "http://sys.example:8080"},
	} {
		r := rv.resolve(c.p, "local")
		if got := proxyOf(r, engine); got != c.want {
			t.Errorf("%s: %s, want %s", c.p.Mode, got, c.want)
		}
		for _, lo := range []string{"https://127.0.0.1:8443", "https://localhost", "https://[::1]:443"} {
			u, _ := url.Parse(lo)
			if r.proxyFor(u) != nil {
				t.Errorf("%s: loopback %s proxied", c.p.Mode, lo)
			}
		}
	}
	envRoute := rv.resolve(agent.Proxy{Mode: agent.ProxyEnvironment}, "local")
	sysRoute := rv.resolve(agent.Proxy{Mode: agent.ProxySystem}, "group")
	for _, c := range []struct {
		r    *route
		u    string
		want string
	}{
		{envRoute, "https://engine.internal", "direct"},
		{envRoute, "https://engine.corp", "http://env.example:3128"},
		{sysRoute, "https://engine.corp", "direct"},
		{sysRoute, "https://engine", "direct"}, // <local>
		{sysRoute, "https://engine.internal", "http://sys.example:8080"},
	} {
		u, _ := url.Parse(c.u)
		if got := proxyOf(c.r, u); got != c.want {
			t.Errorf("%s via %s: %s, want %s", c.u, c.r.setting.Mode, got, c.want)
		}
	}
	if v := sysRoute.via("https://logline.example:8443"); v != "sys.example:8080" {
		t.Errorf("via: %q", v)
	}
	// A system that cannot be read, and one with nothing set, go direct.
	rv.system = SystemProxyFunc(func() (SystemProxy, error) { return SystemProxy{Source: "WinHTTP"}, errors.New("no WinHTTP") })
	if r := rv.resolve(agent.Proxy{Mode: agent.ProxySystem}, "local"); r.proxy != nil || !strings.Contains(r.note, "no WinHTTP") {
		t.Errorf("an unreadable system proxy: %+v", r)
	}
}

// fakeClock is a clock the test moves.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func testCtl(t *testing.T, dir string, local *agent.Proxy, clock *fakeClock, log *slog.Logger) *proxyCtl {
	t.Helper()
	c := newProxyCtl(local, dir, log)
	c.now = clock.now
	c.rv = resolver{getenv: func(string) string { return "" }, system: SystemProxyFunc(func() (SystemProxy, error) { return SystemProxy{Source: "test"}, nil })}
	c.start()
	return c
}

var errUnreachable = errors.New("proxyconnect tcp: dial tcp 192.0.2.1:3128: i/o timeout")

// TestProxyFallback: a group's new setting that cannot reach the engine
// is tried three times over at least five minutes, then the agent goes
// back to the last setting that reached it, kept in proxy-good.json; it
// tries the new one once every 30 minutes and keeps it when it works.
func TestProxyFallback(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	c := testCtl(t, dir, nil, clock, quiet)
	switches := 0
	c.onSwitch = func() { switches++ }
	_, gen := c.route()
	c.result(gen, nil) // the agent's own (the environment) reached the engine
	var doc proxyDoc
	if b, err := os.ReadFile(filepath.Join(dir, proxyGoodFile)); err != nil || json.Unmarshal(b, &doc) != nil || doc.Good == nil || doc.Good.Mode != agent.ProxyEnvironment {
		t.Fatalf("proxy-good.json after the first success: %s %v", b, err)
	}
	bad := &agent.Proxy{Mode: agent.ProxyManual, URL: "http://wrong.example:3128"}
	c.setGroup(bad)
	r, gen := c.route()
	if r.setting != *bad || r.from != "group" || !c.trying || switches != 1 {
		t.Fatalf("the group's setting is not tried: %+v trying %v switches %d", r.setting, c.trying, switches)
	}
	// Three failures, or five within five minutes, are not enough.
	for i := 0; i < 5; i++ {
		c.result(gen, errUnreachable)
		clock.add(time.Minute)
	}
	if r, _ := c.route(); r.setting != *bad {
		t.Fatal("fell back before five minutes")
	}
	c.result(gen, errUnreachable) // the sixth, five minutes after the first
	r, gen = c.route()
	if r.setting.Mode != agent.ProxyEnvironment || !c.falling {
		t.Fatalf("did not fall back: %+v", r.setting)
	}
	rep := c.report("https://engine.example")
	if !rep.Falling() || rep.Wanted.Mode != agent.ProxyManual || rep.Wanted.From != "group" || rep.Wanted.Via != "wrong.example:3128" ||
		rep.Using.Mode != agent.ProxyEnvironment || rep.Error != errUnreachable.Error() || rep.RetryAt != clock.t.Add(proxyRetryEvery).Format(time.RFC3339) {
		t.Errorf("the report: %+v", rep)
	}
	// A result of the setting no longer in use is not counted.
	c.result(gen-1, nil)
	if !c.falling {
		t.Fatal("an old request's success counted")
	}
	// Restarted, the agent stays on the good setting for the same wanted one.
	c2 := testCtl(t, dir, nil, clock, quiet)
	c2.setGroup(bad)
	if r2, _ := c2.route(); r2.setting.Mode != agent.ProxyEnvironment || !c2.falling {
		t.Errorf("after a restart: %+v falling %v", r2.setting, c2.falling)
	}
	// The retry, every 30 minutes, once.
	clock.add(29 * time.Minute)
	c.tick()
	if c.retrying {
		t.Fatal("retried before 30 minutes")
	}
	clock.add(time.Minute)
	c.tick()
	r, gen = c.route()
	if !c.retrying || r.setting != *bad {
		t.Fatalf("no retry at 30 minutes: %+v", r.setting)
	}
	c.result(gen, errUnreachable)
	if r, _ := c.route(); r.setting.Mode != agent.ProxyEnvironment || c.retrying || !c.falling || c.doc.Fallback.RetryAt != clock.t.Add(proxyRetryEvery) {
		t.Fatalf("a failed retry is not one attempt: %+v %+v", r.setting, c.doc.Fallback)
	}
	// The proxy is fixed; the next retry takes it and keeps it.
	clock.add(proxyRetryEvery)
	c.tick()
	_, gen = c.route()
	c.result(gen, nil)
	r, _ = c.route()
	if r.setting != *bad || c.falling || c.report("https://engine.example").Falling() {
		t.Fatalf("a working retry is not kept: %+v", r.setting)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, proxyGoodFile)); json.Unmarshal(b, &doc) != nil || doc.Good == nil || *doc.Good != *bad || doc.GoodFrom != "group" || doc.Fallback != nil {
		t.Errorf("proxy-good.json after the retry worked: %s", b)
	}
	// The group back to inherit: the agent's own, the last good one is the group's.
	c.setGroup(&agent.Proxy{Mode: agent.ProxyInherit})
	if r, _ := c.route(); r.setting.Mode != agent.ProxyEnvironment || !c.trying {
		t.Errorf("inherit: %+v trying %v", r.setting, c.trying)
	}
}

// TestProxyNoGood: with no setting known to work (a new agent), a failing
// one is kept: there is nothing to fall back to.
func TestProxyNoGood(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	c := testCtl(t, t.TempDir(), &agent.Proxy{Mode: agent.ProxyNone}, clock, quiet)
	_, gen := c.route()
	for i := 0; i < 10; i++ {
		c.result(gen, errUnreachable)
		clock.add(time.Minute)
	}
	if r, _ := c.route(); r.setting.Mode != agent.ProxyNone || c.falling {
		t.Errorf("%+v", r.setting)
	}
}

// TestProxyCredentialsNotLogged: the local URL's password is in no log
// line and no report, even in an error that carries it.
func TestProxyCredentialsNotLogged(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	clock := &fakeClock{t: time.Now()}
	dir := t.TempDir()
	// The last good setting was direct; the local one now has a password.
	os.WriteFile(filepath.Join(dir, proxyGoodFile), []byte(`{"good":{"mode":"none"},"good_from":"local"}`), 0o600)
	c := testCtl(t, dir, &agent.Proxy{Mode: agent.ProxyManual, URL: "http://agent:s3cret-pw@proxy.example:3128"}, clock, log)
	_, gen := c.route()
	for i := 0; i < 6; i++ {
		c.result(gen, errors.New("proxy refused agent:s3cret-pw"))
		clock.add(time.Minute)
	}
	if !c.falling {
		t.Fatal("did not fall back")
	}
	rep, _ := json.Marshal(c.report("https://engine.example"))
	if strings.Contains(buf.String(), "s3cret") || strings.Contains(string(rep), "s3cret") {
		t.Errorf("the password shows:\n%s\n%s", buf.String(), rep)
	}
	if !strings.Contains(buf.String(), "http://agent:xxxxx@proxy.example:3128") {
		t.Errorf("the setting is not named, redacted:\n%s", buf.String())
	}
}

// TestProxyReread: a system proxy that changes is taken at the next read,
// five minutes on, and closes the idle connections.
func TestProxyReread(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	sys := SystemProxy{Source: "WinHTTP", HTTPS: "one.example:8080"}
	c := newProxyCtl(&agent.Proxy{Mode: agent.ProxySystem}, "", quiet)
	c.now = clock.now
	c.rv = resolver{getenv: func(string) string { return "" }, system: SystemProxyFunc(func() (SystemProxy, error) { return sys, nil })}
	c.start()
	closed := 0
	c.onSwitch = func() { closed++ }
	sys.HTTPS = "two.example:8080"
	clock.add(4 * time.Minute)
	c.tick()
	if r, _ := c.route(); r.proxy.Host != "one.example:8080" || closed != 0 {
		t.Fatal("read again before five minutes")
	}
	clock.add(time.Minute)
	c.tick()
	if r, _ := c.route(); r.proxy.Host != "two.example:8080" || closed != 1 {
		t.Errorf("the change is not taken: %v, %d", r.proxy, closed)
	}
	clock.add(5 * time.Minute)
	c.tick()
	if closed != 1 {
		t.Error("an unchanged proxy closed the connections")
	}
}

// TestProxySettingChecks: what agent.json and a group may say.
func TestProxySettingChecks(t *testing.T) {
	for _, c := range []struct {
		p     agent.Proxy
		group bool
		ok    bool
	}{
		{agent.Proxy{Mode: "system"}, false, true},
		{agent.Proxy{Mode: "inherit"}, false, false},
		{agent.Proxy{Mode: "inherit"}, true, true},
		{agent.Proxy{Mode: "manual"}, true, false},
		{agent.Proxy{Mode: "manual", URL: "http://p.example:8080"}, true, true},
		{agent.Proxy{Mode: "manual", URL: "http://u:pw@p.example:8080"}, true, false},
		{agent.Proxy{Mode: "manual", URL: "http://u:pw@p.example:8080"}, false, true},
		{agent.Proxy{Mode: "manual", URL: "socks5://p.example:1080"}, true, true},
		{agent.Proxy{Mode: "manual", URL: "ftp://p.example:21"}, false, false},
		{agent.Proxy{Mode: "manual", URL: "http://p.example"}, false, false},
		{agent.Proxy{Mode: "manual", URL: "http://p.example:8080/path"}, false, false},
		{agent.Proxy{Mode: "none", URL: "http://p.example:8080"}, false, false},
		{agent.Proxy{Mode: "pac"}, true, false},
	} {
		if err := c.p.Check(c.group); (err == nil) != c.ok {
			t.Errorf("%+v group %v: %v", c.p, c.group, err)
		}
	}
	// A URL that does not read never shows its password.
	if err := (agent.Proxy{Mode: "manual", URL: "http://u:s3cret@p.example:80%zz"}).Check(false); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a bad URL's error: %v", err)
	}
	for arg, want := range map[string]string{"system": "system", "none": "none", "environment": "environment", "http://p.example:3128": "manual"} {
		if p, err := ParseProxyArg(arg); err != nil || p.Mode != want {
			t.Errorf("--proxy %s: %+v %v", arg, p, err)
		}
	}
	for _, arg := range []string{"", "manual", "p.example:3128", "inherit"} {
		if _, err := ParseProxyArg(arg); err == nil {
			t.Errorf("--proxy %q taken", arg)
		}
	}
}

// TestSetLocalProxy: the proxy goes into agent.json, the rest stays as
// written, and a file it cannot read is left alone.
func TestSetLocalProxy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	orig := `{"servers":["https://engine.example:8443"],"public_tls":true,"enroll_key":"lle_x","tags":["prod"]}`
	os.WriteFile(path, []byte(orig), 0o600)
	if err := SetLocalProxy(path, &agent.Proxy{Mode: agent.ProxyManual, URL: "http://u:pw@p.example:3128"}); err != nil {
		t.Fatal(err)
	}
	l, err := LoadLocal(path)
	if err != nil || l.Proxy == nil || l.Proxy.URL != "http://u:pw@p.example:3128" || l.EnrollKey != "lle_x" || !l.PublicTLS || l.Tags[0] != "prod" {
		t.Fatalf("%+v %v", l, err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "state_dir") {
		t.Errorf("the default state directory was written: %s", b)
	}
	if fi, _ := os.Stat(path); !isWindows() && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if err := SetLocalProxy(path, nil); err != nil {
		t.Fatal(err)
	}
	if l, _ := LoadLocal(path); l.Proxy != nil {
		t.Error("the setting is not removed")
	}
	if err := SetLocalProxy(path, &agent.Proxy{Mode: "manual", URL: "nope"}); err == nil {
		t.Error("a bad setting written")
	}
	dst := filepath.Join(dir, "installed.json")
	if err := CopyLocalWithProxy(path, dst, &agent.Proxy{Mode: agent.ProxySystem}, 0o640); err != nil {
		t.Fatal(err)
	}
	if l, _ := LoadLocal(dst); l == nil || l.Proxy == nil || l.Proxy.Mode != agent.ProxySystem {
		t.Errorf("the installed file: %+v", l)
	}
}
