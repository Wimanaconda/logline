// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

// How the agent reaches the engine through a proxy (docs/AGENT.md,
// "Through a proxy"; issue #406). The setting comes from the agent's
// group (agent.Settings.Proxy) or, when the group leaves it to the
// agent, from agent.json; absent, it is the service's environment, as
// before the setting existed. Whatever the route, the engine connection
// is the agent's own TLS end to end (a proxy carries it in a CONNECT
// tunnel), so the engine's CA stays pinned and the client certificate
// works; a proxy that inspects TLS breaks the pin, and the agent says so
// rather than trusting it (D-PX-20).
//
// A new setting that cannot reach the engine does not cut the agent off:
// after three failed attempts over at least five minutes it goes back to
// the last setting that reached the engine (proxy-good.json), reports
// that at its check-ins, and tries the new one again every 30 minutes
// (D-PX-19).

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// The fallback's timing (D-PX-19), and how often a system or environment
// proxy is read again.
const (
	proxyFailAttempts = 3
	proxyFailOver     = 5 * time.Minute
	proxyRetryEvery   = 30 * time.Minute
	proxyRereadEvery  = 5 * time.Minute
	proxyGoodFile     = "proxy-good.json"
)

// bypassList is a list of destinations that go direct: NO_PROXY's,
// WinHTTP's bypass list or macOS's exceptions.
type bypassList struct {
	all     bool // "*"
	local   bool // simple host names (no dot)
	entries []bypassEntry
}

type bypassEntry struct {
	host   string // lower case; with suffix, the domain and its subdomains
	suffix bool   // ".corp": subdomains only
	glob   bool   // "*.corp", "10.*", "web-?"
	ip     net.IP
	net    *net.IPNet
	port   string // "" for any
}

// parseBypass reads the entries: "*", "<local>", an address, a network
// (10.0.0.0/8, or macOS's 169.254/16), "host" (and its subdomains),
// ".suffix" (its subdomains), globs with * and ?, each maybe with :port.
func parseBypass(list []string, local bool) bypassList {
	b := bypassList{local: local}
	for _, raw := range list {
		e := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case e == "":
			continue
		case e == "*":
			b.all = true
			continue
		case e == "<local>":
			b.local = true
			continue
		}
		var ent bypassEntry
		if h, p, err := net.SplitHostPort(e); err == nil {
			e, ent.port = h, p
		}
		e = strings.TrimSuffix(strings.Trim(e, "[]"), ".")
		if strings.Contains(e, "/") {
			if _, n, err := net.ParseCIDR(padNetwork(e)); err == nil {
				ent.net = n
				b.entries = append(b.entries, ent)
			}
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			ent.ip = ip
			b.entries = append(b.entries, ent)
			continue
		}
		switch {
		case strings.ContainsAny(e, "*?["):
			ent.host, ent.glob = e, true
		case strings.HasPrefix(e, "."):
			ent.host, ent.suffix = e, true
		default:
			ent.host = e
		}
		b.entries = append(b.entries, ent)
	}
	return b
}

// padNetwork completes macOS's short networks: 169.254/16 is
// 169.254.0.0/16.
func padNetwork(s string) string {
	addr, bits, _ := strings.Cut(s, "/")
	if strings.Contains(addr, ":") {
		return s
	}
	parts := strings.Split(addr, ".")
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".") + "/" + bits
}

// match says whether host (and port) goes direct.
func (b bypassList) match(host, port string) bool {
	if b.all {
		return true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	ip := net.ParseIP(host)
	if b.local && ip == nil && !strings.Contains(host, ".") {
		return true
	}
	for _, e := range b.entries {
		if e.port != "" && e.port != port {
			continue
		}
		switch {
		case e.net != nil:
			if ip != nil && e.net.Contains(ip) {
				return true
			}
		case e.ip != nil:
			if ip != nil && e.ip.Equal(ip) {
				return true
			}
		case e.glob:
			if ok, _ := path.Match(e.host, host); ok { // best effort: a bad pattern matches nothing
				return true
			}
		case e.suffix:
			if strings.HasSuffix(host, e.host) {
				return true
			}
		default:
			if host == e.host || strings.HasSuffix(host, "."+e.host) {
				return true
			}
		}
	}
	return false
}

// isLoopback says whether a host is this machine: never proxied.
func isLoopback(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// route is a setting resolved: the proxy the engine connection goes
// through, and what goes direct.
type route struct {
	setting agent.Proxy
	from    string // group or local
	proxy   *url.URL
	bypass  bypassList
	source  string // where a system or environment proxy was read
	note    string // something worth knowing, as Note in the report
}

// proxyFor is the proxy for a URL: nil to go direct.
func (r *route) proxyFor(u *url.URL) *url.URL {
	if r == nil || r.proxy == nil || u == nil {
		return nil
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	if isLoopback(host) || r.bypass.match(host, port) {
		return nil
	}
	return r.proxy
}

// via is the proxy for a server as a report shows it: host:port, with
// the scheme for https and socks5 proxies; "" when direct.
func (r *route) via(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return ""
	}
	p := r.proxyFor(u)
	if p == nil {
		return ""
	}
	if p.Scheme == "http" {
		return p.Host
	}
	return p.Scheme + "://" + p.Host
}

// key tells two resolutions apart: a system proxy that changed.
func (r *route) key() string {
	if r == nil {
		return ""
	}
	p := ""
	if r.proxy != nil {
		p = r.proxy.String()
	}
	return fmt.Sprintf("%s|%s|%v|%s", r.setting.Mode, p, r.bypass, r.note)
}

// proxyURL reads a proxy as an environment or a system gives it: a URL,
// or host[:port], which is http.
func proxyURL(s string) (*url.URL, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err == nil && u.Port() == "" && u.Hostname() != "" {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		} else if u.Scheme == "socks5" {
			port = "1080"
		}
		u.Host = net.JoinHostPort(u.Hostname(), port)
		s = u.String()
	}
	return agent.ParseProxyURL(s)
}

// resolver turns a setting into a route.
type resolver struct {
	getenv func(string) string
	system SystemProxyReader
}

func (rv resolver) resolve(p agent.Proxy, from string) *route {
	r := &route{setting: p, from: from}
	var sp SystemProxy
	switch p.Mode {
	case agent.ProxyNone:
		return r
	case agent.ProxyManual:
		u, err := agent.ParseProxyURL(p.URL)
		if err != nil {
			r.note = "the proxy URL does not read, so the agent goes direct: " + err.Error()
			return r
		}
		r.proxy = u
		return r
	case agent.ProxySystem:
		var err error
		sp, err = rv.system.ReadSystemProxy()
		if err != nil {
			r.source = sp.Source
			r.note = "the system proxy could not be read, so the agent goes direct: " + err.Error()
			return r
		}
	default: // environment
		sp = envProxy(rv.getenv, "the service's environment")
	}
	r.source = sp.Source
	if sp.HTTPS == "" {
		if sp.Auto != "" {
			r.note = "the system proxy is " + sp.Auto + ", which the agent does not read, so it goes direct; set the proxy in the group or with --proxy"
		}
		return r
	}
	u, err := proxyURL(sp.HTTPS)
	if err != nil {
		r.note = "the proxy " + sp.Source + " gives does not read, so the agent goes direct: " + err.Error()
		return r
	}
	r.proxy, r.bypass = u, parseBypass(sp.Bypass, sp.Local)
	if sp.Auto != "" {
		r.note = "the system also names " + sp.Auto + ", which the agent does not read; it uses the proxy set beside it"
	}
	return r
}

// proxyDoc is proxy-good.json: the last setting that reached the engine
// and, while the agent falls back from a newer one, that one and why.
type proxyDoc struct {
	Good     *agent.Proxy  `json:"good,omitempty"`
	GoodFrom string        `json:"good_from,omitempty"` // group or local
	At       time.Time     `json:"at,omitzero"`
	Fallback *proxyFallDoc `json:"fallback,omitempty"`
}

type proxyFallDoc struct {
	Wanted  agent.Proxy `json:"wanted"`
	Error   string      `json:"error"`
	Since   time.Time   `json:"since"`
	RetryAt time.Time   `json:"retry_at"`
}

// proxyCtl decides the route the engine connection takes, and falls back
// from a setting that cannot reach the engine.
type proxyCtl struct {
	log *slog.Logger
	now func() time.Time
	rv  resolver
	dir string // the state directory, for proxy-good.json; "" keeps nothing
	// onSwitch is called after the route changed (the client closes its
	// idle connections, which went the old way).
	onSwitch func()

	mu    sync.Mutex
	local agent.Proxy
	group *agent.Proxy
	// groupKnown is set once a configuration said what its group wants:
	// until then a fallback kept from before a restart is not forgotten.
	groupKnown bool
	wanted     agent.Proxy
	from       string // the wanted setting's: group or local
	doc        proxyDoc
	cur        *route
	gen        uint64 // bumped at every switch: results of older requests are not counted
	// trying: the route in use is a new setting not yet proven, and a
	// good one is there to fall back to.
	trying    bool
	fails     int
	firstFail time.Time
	// falling: the agent uses the good setting instead of the wanted one;
	// retrying: it tries the wanted one once.
	falling  bool
	retrying bool
	wantRt   *route // the wanted setting's route, while falling back
	readAt   time.Time
	noted    string
	secret   string // the local URL's password, scrubbed from what is reported
}

func newProxyCtl(local *agent.Proxy, dir string, log *slog.Logger) *proxyCtl {
	c := &proxyCtl{log: log, now: time.Now, rv: resolver{getenv: os.Getenv, system: SystemProxyFunc(readSystemProxy)}, dir: dir}
	c.local = agent.Proxy{Mode: agent.ProxyEnvironment}
	if local != nil && local.Mode != "" {
		c.local = *local
	}
	if u, err := url.Parse(c.local.URL); err == nil && u.User != nil {
		c.secret, _ = u.User.Password() // best effort: no password, nothing to scrub
	}
	if dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, proxyGoodFile)) // #nosec G304 -- a fixed name in the agent's own state directory
		if err == nil && json.Unmarshal(b, &c.doc) != nil {
			log.Warn(proxyGoodFile + " does not read; the agent learns the good proxy setting again")
			c.doc = proxyDoc{}
		}
	}
	return c
}

// start resolves the agent's own setting; the group's comes with the
// configuration (setGroup).
func (c *proxyCtl) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wanted, c.from = c.local, "local"
	c.reconsider()
}

// setGroup takes a configuration's proxy setting: nil or inherit leaves
// the agent's own.
func (c *proxyCtl) setGroup(p *agent.Proxy) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p != nil && (p.Mode == "" || p.Mode == agent.ProxyInherit) {
		p = nil
	}
	if p != nil {
		cp := *p
		p = &cp
	}
	c.group, c.groupKnown = p, true
	w, from := c.local, "local"
	if p != nil {
		w, from = *p, "group"
	}
	if c.cur != nil && w == c.wanted && from == c.from {
		return
	}
	c.wanted, c.from = w, from
	c.reconsider()
}

// reconsider sets the route after the wanted setting changed. With mu.
func (c *proxyCtl) reconsider() {
	c.trying, c.retrying, c.fails, c.firstFail = false, false, 0, time.Time{}
	good := c.doc.Good
	if good == nil || *good == c.wanted {
		c.falling, c.wantRt = false, nil
		c.clearFallback()
		c.use(c.wanted, c.from)
		return
	}
	// A fallback from this same setting before a restart stays one, with
	// its retry when it was due.
	if fb := c.doc.Fallback; fb != nil && fb.Wanted == c.wanted {
		c.falling = true
		c.wantRt = c.rv.resolve(c.wanted, c.from)
		c.use(*good, c.doc.GoodFrom)
		return
	}
	c.falling, c.wantRt = false, nil
	c.clearFallback()
	c.use(c.wanted, c.from)
	c.trying = true
	c.log.Info("trying a new proxy setting; the agent goes back to the last one that reached the engine if this one cannot", "setting", c.wanted.String(), "from", c.from, "last_good", good.String())
}

// clearFallback forgets a fallback from a setting no longer wanted. With
// mu.
func (c *proxyCtl) clearFallback() {
	if c.doc.Fallback != nil && c.groupKnown {
		c.doc.Fallback = nil
		c.save()
	}
}

// use switches the route to a setting. With mu.
func (c *proxyCtl) use(p agent.Proxy, from string) {
	r := c.rv.resolve(p, from)
	c.readAt = c.now()
	c.setRoute(r)
}

func (c *proxyCtl) setRoute(r *route) {
	changed := c.cur.key() != r.key() || c.cur == nil || c.cur.from != r.from
	c.cur = r
	c.gen++
	if r.note != "" && r.note != c.noted {
		c.log.Warn("proxy: " + r.note)
	}
	c.noted = r.note
	if changed && c.onSwitch != nil {
		c.onSwitch()
	}
}

// route is the route in use and its generation.
func (c *proxyCtl) route() (*route, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur, c.gen
}

// result takes what came of a request that went the route of generation
// gen: nil when the engine answered (any answer: it was reached), else
// the error that kept it from answering.
func (c *proxyCtl) result(gen uint64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen || c.cur == nil {
		return // a request of a route no longer in use
	}
	now := c.now()
	if err == nil {
		c.fails, c.firstFail = 0, time.Time{}
		using := c.cur.setting
		if c.retrying || c.trying {
			c.log.Info("the proxy setting reaches the engine; the agent keeps it", "setting", using.String(), "from", c.cur.from)
		}
		c.trying, c.retrying = false, false
		if c.falling && using == c.wanted {
			c.falling, c.wantRt = false, nil
		}
		if c.doc.Good == nil || *c.doc.Good != using || c.doc.GoodFrom != c.cur.from || (c.doc.Fallback != nil && !c.falling) {
			c.doc.Good, c.doc.GoodFrom, c.doc.At = &using, c.cur.from, now.UTC()
			if !c.falling {
				c.doc.Fallback = nil
			}
			c.save()
		}
		return
	}
	msg := c.scrub(err.Error())
	switch {
	case c.retrying:
		c.retrying = false
		c.doc.Fallback.Error, c.doc.Fallback.RetryAt = msg, now.Add(proxyRetryEvery).UTC()
		c.log.Warn("the wanted proxy setting still does not reach the engine; back to the last one that did", "wanted", c.wanted.String(), "err", msg, "retry_in", proxyRetryEvery.String())
		c.use(*c.doc.Good, c.doc.GoodFrom)
		c.save()
	case c.trying:
		c.fails++
		if c.fails == 1 {
			c.firstFail = now
		}
		if c.fails < proxyFailAttempts || now.Sub(c.firstFail) < proxyFailOver {
			return
		}
		c.trying, c.falling = false, true
		c.wantRt = c.cur
		c.doc.Fallback = &proxyFallDoc{Wanted: c.wanted, Error: msg, Since: now.UTC(), RetryAt: now.Add(proxyRetryEvery).UTC()}
		c.log.Error("the engine cannot be reached through the new proxy setting; going back to the last one that reached it, and trying the new one again every 30 minutes",
			"wanted", c.wanted.String(), "from", c.from, "back_to", c.doc.Good.String(), "attempts", c.fails, "err", msg)
		c.use(*c.doc.Good, c.doc.GoodFrom)
		c.save()
	}
}

// tick does what is due: the retry of a wanted setting, and reading a
// system or environment proxy again.
func (c *proxyCtl) tick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.falling && !c.retrying && c.doc.Fallback != nil && !now.Before(c.doc.Fallback.RetryAt) {
		c.retrying = true
		c.log.Info("trying the wanted proxy setting again", "setting", c.wanted.String(), "from", c.from)
		c.use(c.wanted, c.from)
		return
	}
	if c.cur == nil || now.Sub(c.readAt) < proxyRereadEvery {
		return
	}
	c.readAt = now
	if m := c.cur.setting.Mode; m != agent.ProxySystem && m != agent.ProxyEnvironment {
		return
	}
	r := c.rv.resolve(c.cur.setting, c.cur.from)
	if r.key() == c.cur.key() {
		return
	}
	c.log.Info("the "+c.cur.setting.Mode+" proxy changed", "source", r.source, "proxy", redactURL(r.proxy))
	c.setRoute(r)
}

func redactURL(u *url.URL) string {
	if u == nil {
		return "none (direct)"
	}
	return u.Redacted()
}

// scrub takes the local URL's password out of a message.
func (c *proxyCtl) scrub(s string) string {
	if c.secret == "" {
		return s
	}
	s = strings.ReplaceAll(s, c.secret, "xxxxx")
	return strings.ReplaceAll(s, url.QueryEscape(c.secret), "xxxxx")
}

// save writes proxy-good.json. With mu.
func (c *proxyCtl) save() {
	if c.dir == "" {
		return
	}
	b, _ := json.MarshalIndent(c.doc, "", "  ") // cannot fail: plain data
	if err := writeFile(filepath.Join(c.dir, proxyGoodFile), append(b, '\n'), 0o600); err != nil {
		c.log.Warn(proxyGoodFile+" not written", "err", err.Error())
	}
}

// report is what the check-in's facts say of the proxy, for the server
// in use.
func (c *proxyCtl) report(server string) agent.ProxyReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	var rep agent.ProxyReport
	if c.cur == nil {
		return rep
	}
	rep.Using = agent.ProxyUse{Mode: c.cur.setting.Mode, From: c.cur.from, Via: c.cur.via(server), Source: c.cur.source}
	rep.Note = c.cur.note
	if c.falling && c.doc.Fallback != nil {
		rep.Wanted = agent.ProxyUse{Mode: c.wanted.Mode, From: c.from}
		if c.wantRt != nil {
			rep.Wanted.Via, rep.Wanted.Source = c.wantRt.via(server), c.wantRt.source
		}
		rep.Error = c.doc.Fallback.Error
		rep.RetryAt = c.doc.Fallback.RetryAt.Format(time.RFC3339)
	}
	cut := func(s string, n int) string {
		if len(s) > n {
			return s[:n]
		}
		return s
	}
	rep.Error, rep.Note = cut(rep.Error, 500), cut(rep.Note, 300)
	return rep
}

// errReached is what a request's error is to the fallback: nil when the
// engine answered (an HTTP answer is the engine's: the TLS under it is
// pinned), else err.
func errReached(err error) error {
	var se *SendError
	if err == nil || errors.As(err, &se) {
		return nil
	}
	return err
}
