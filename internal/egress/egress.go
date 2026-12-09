// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package egress is how the engine and its CLI reach outside: every
// outbound HTTP call takes its client here, named by a purpose
// ("license", "release", "intel", ...), and goes through the proxy the
// setting chooses with the system's roots plus the trusted CA bundle
// (docs/OUTBOUND.md). The setting is egress.json in the state store:
// the environment mode (the default, each process's HTTPS_PROXY,
// HTTP_PROXY and NO_PROXY, as before), a manual proxy, or off. Internal
// traffic (ClickHouse, the HEC front's upstream, Vector's API) takes
// Direct, which never proxies whatever the environment says (D-PX-8).
// Two checks stand in every purpose's way: the allow-list on the name
// (allow.go, #405) and the address policy on the address reached
// (policy.go, #416).
//
// A process installs the setting with Use; until then, and in a
// process that has no store, every client behaves as Go's default
// transport did: the environment's proxy and the system's roots.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The purposes the call sites name, which the destinations list and
// the recorded outcomes are kept by.
const (
	PurposeRelease      = "release"
	PurposeDownload     = "download"
	PurposeSupport      = "support"
	PurposeApps         = "apps"
	PurposeVulns        = "vulns"
	PurposeIntel        = "intel"
	PurposeLookups      = "lookups"
	PurposeRules        = "rules"
	PurposeDestinations = "destinations"
	PurposeWebhook      = "webhook"
	PurposeSSO          = "sso"
	PurposeConnectors   = "connectors"
	PurposeBackup       = "backup"
	PurposeACME         = "acme"
	// The dialers that are not HTTP, which ask Check before they dial.
	PurposeMail    = "mail"
	PurposeLDAP    = "ldap"
	PurposeSFTP    = "sftp"
	PurposeConfGit = "confgit"
	// PurposeTest is the Test button's own calls.
	PurposeTest = "test"
)

// pollEvery is how often a user of the setting asks the store whether
// it changed: a stat on one host, the poll's answer on ClickHouse.
const pollEvery = 2 * time.Second

// Source is where the manager reads the setting: *Store.
type Source interface {
	Load() (Settings, string, error)
	Version() string
}

// Manager holds the compiled setting and builds the transports. The
// package's functions use one Manager for the process (Default).
type Manager struct {
	mu      sync.Mutex
	src     Source
	cfg     *config
	checked time.Time
	loadErr error
	extra   func() []string
	onLoad  func(Settings)
	// Getenv reads the environment mode's variables; os.Getenv when nil.
	Getenv func(string) string
	// Now is the clock; time.Now when nil.
	Now      func() time.Time
	rec      recorder
	blocks   blockStats
	blockLog blockLog
	// The address policy's (policy.go): its counts and lines, and this
	// deployment's own addresses and ports.
	pblocks   blockStats
	pblockLog blockLog
	own       ownSet
	loopTest  atomic.Int32 // LoopbackForTests
}

// Default is the process's manager.
var Default = &Manager{}

// config is a compiled setting: what one generation of transports is
// built from.
type config struct {
	gen      uint64
	version  string // the store's version it was read at
	settings Settings
	proxyURL *url.URL // manual: the proxy, with its credentials
	noProxy  noProxy
	roots    *x509.CertPool // nil: the system's
	bundle   []*x509.Certificate
	allow    allowList
	internal internalList // the address policy's internal services
	m        *Manager
}

var genCounter struct {
	sync.Mutex
	n uint64
}

func nextGen() uint64 {
	genCounter.Lock()
	defer genCounter.Unlock()
	genCounter.n++
	return genCounter.n
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) getenv(k string) string {
	if m.Getenv != nil {
		return m.Getenv(k)
	}
	return os.Getenv(k)
}

// Use installs the setting's source on the process's manager and reads
// it once; the error is the first read's (the clients then use what
// could be read, or the environment mode).
func Use(src Source) error { return Default.Use(src) }

// Use installs src and reads it.
func (m *Manager) Use(src Source) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.src = src
	m.cfg = nil
	m.checked = time.Time{}
	m.reloadLocked()
	return m.loadErr
}

// Install sets the source without reading it: the first outbound call
// reads it (a CLI process that never calls out never opens the store).
func (m *Manager) Install(src Source) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.src = src
	m.cfg = nil
	m.loadErr = nil
}

// SetAlwaysDirect names hosts beyond loopback that never go through a
// proxy whatever the setting (D-PX-5): the cluster's node addresses
// and the ClickHouse host. fn is called on each request.
func SetAlwaysDirect(fn func() []string) { Default.SetAlwaysDirect(fn) }

// SetAlwaysDirect is the package function on m.
func (m *Manager) SetAlwaysDirect(fn func() []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.extra = fn
}

func (m *Manager) extraHosts() []string {
	m.mu.Lock()
	fn := m.extra
	m.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn()
}

// Refresh reads the setting again now rather than at the next poll:
// the page's save calls it, so the next request uses the new setting.
func (m *Manager) Refresh() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
}

// LoadError is the last read's error, nil when the setting was read.
func (m *Manager) LoadError() error {
	m.current()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadErr
}

// Settings is the setting in force (with its password) and its version.
func (m *Manager) Settings() Settings {
	return m.current().settings
}

// current is the compiled setting, read again when the store's version
// changed since the last look (at most every pollEvery).
func (m *Manager) current() *config {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil {
		m.reloadLocked()
		return m.cfg
	}
	if m.src == nil || m.now().Sub(m.checked) < pollEvery {
		return m.cfg
	}
	m.checked = m.now()
	if v := m.src.Version(); v != m.cfg.version {
		m.reloadLocked()
	}
	return m.cfg
}

func (m *Manager) reloadLocked() {
	m.checked = m.now()
	s := Settings{Proxy: Proxy{Mode: ModeEnvironment}}
	var err error
	if m.src != nil {
		var v string
		s, v, err = m.src.Load()
		if err != nil && !errors.Is(err, ErrPassword) && m.cfg != nil {
			// A read that fails keeps what was in force, and is tried
			// again at the next poll.
			m.loadErr = err
			return
		}
		m.loadErr = err
		m.cfg = m.compile(s)
		m.cfg.version = v
		if m.onLoad != nil && (err == nil || errors.Is(err, ErrPassword)) {
			m.onLoad(s)
		}
		return
	}
	m.loadErr = nil
	m.cfg = m.compile(s)
}

// compile turns settings into a config; a part that does not compile
// (it was validated when stored, so only a bundle expired since) is
// left out rather than failing every call.
func (m *Manager) compile(s Settings) *config {
	c := &config{gen: nextGen(), settings: s, m: m, allow: compileAllow(s.Allow), internal: compileInternal(s.Policy.Internal)}
	if s.Proxy.Mode == ModeManual && s.Proxy.URL != "" {
		if u, err := ParseProxyURL(s.Proxy.URL); err == nil {
			if s.Proxy.Username != "" {
				u.User = url.UserPassword(s.Proxy.Username, s.Proxy.Password)
			}
			c.proxyURL = u
		}
	}
	c.noProxy, _, _ = parseNoProxy(s.Proxy.NoProxy, false) // cannot fail: lenient
	if s.CABundle != "" {
		certs := bundleCerts(s.CABundle)
		if len(certs) > 0 {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			for _, cert := range certs {
				pool.AddCert(cert)
			}
			c.roots, c.bundle = pool, certs
		}
	}
	return c
}

// bundleCerts are the bundle's certificates, expired ones included (Go
// refuses a chain through an expired root on its own; doctor warns).
func bundleCerts(bundle string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// Route is how a request to u would go: through a proxy (its URL
// without credentials) or direct, and why.
type Route struct {
	Via    string `json:"via"` // "proxy" or "direct"
	Proxy  string `json:"proxy,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// proxyFor is the transports' Proxy function.
func (c *config) proxyFor(req *http.Request) (*url.URL, error) {
	u, _, err := c.route(req.URL)
	return u, err
}

// route decides for a URL. Errors are an environment variable that
// does not parse, as Go's own reader reports them.
func (c *config) route(target *url.URL) (*url.URL, string, error) {
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		port = defaultPort(target.Scheme)
	}
	if alwaysDirect(host, c.m.extraHosts()) {
		return nil, "always direct (loopback, a cluster node or ClickHouse)", nil
	}
	switch c.settings.Proxy.Mode {
	case ModeOff:
		return nil, "the mode is off", nil
	case ModeManual:
		if c.proxyURL == nil {
			return nil, "no proxy URL", nil
		}
		if c.noProxy.match(host, port) {
			return nil, "no_proxy", nil
		}
		return c.proxyURL, "", nil
	}
	return c.m.envProxy(target, host, port)
}

func defaultPort(scheme string) string {
	switch scheme {
	case "https", "wss":
		return "443"
	case "socks5":
		return "1080"
	}
	return "80"
}

// envProxy is Go's reading of the environment, made again on each call
// (Go's own reads it once per process): HTTPS_PROXY for https,
// HTTP_PROXY for http (not under CGI), NO_PROXY, upper case first.
func (m *Manager) envProxy(target *url.URL, host, port string) (*url.URL, string, error) {
	get := func(names ...string) string {
		for _, n := range names {
			if v := m.getenv(n); v != "" {
				return v
			}
		}
		return ""
	}
	var raw string
	switch target.Scheme {
	case "https", "wss":
		raw = get("HTTPS_PROXY", "https_proxy")
	case "http", "ws":
		if m.getenv("REQUEST_METHOD") == "" {
			raw = get("HTTP_PROXY", "http_proxy")
		}
	}
	if raw == "" {
		return nil, "no proxy in the environment", nil
	}
	np, _, _ := parseNoProxy([]string{get("NO_PROXY", "no_proxy")}, false) // cannot fail: lenient
	if np.match(host, port) {
		return nil, "NO_PROXY", nil
	}
	u, err := parseEnvProxy(raw)
	if err != nil {
		return nil, "", err
	}
	return u, "", nil
}

// parseEnvProxy reads a proxy variable as Go does: a URL, or a bare
// host[:port] taken as http.
func parseEnvProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
		if u2, err2 := url.Parse("http://" + raw); err2 == nil {
			return u2, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("invalid proxy address in the environment: %v", Redact(err.Error()))
	}
	return u, nil
}

// RouteOf says how a request to rawURL would go under the setting in
// force.
func (m *Manager) RouteOf(rawURL string) Route {
	return m.current().routeOf(rawURL)
}

func (c *config) routeOf(rawURL string) Route {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return Route{Via: "direct", Reason: "not a URL"}
	}
	p, reason, err := c.route(u)
	if err != nil {
		return Route{Via: "direct", Reason: err.Error()}
	}
	if p == nil {
		return Route{Via: "direct", Reason: reason}
	}
	return Route{Via: "proxy", Proxy: redactURL(p)}
}

// redactURL is a proxy's URL without its credentials.
func redactURL(u *url.URL) string {
	c := *u
	c.User = nil
	return c.String()
}

// Options shape one call site's transport.
type Options struct {
	// Guard, when set, is asked about every address a request would
	// reach: the dialed one when direct, every address the target's
	// name resolves to when through a proxy, before the proxy is asked
	// (D-PX-9). The proxy's own address is never put to it, so a local
	// proxy on loopback works.
	Guard func(netip.Addr) error
	// MaxIdleConnsPerHost, ResponseHeaderTimeout and TLSHandshakeTimeout
	// override the defaults (Go's default transport's) when set.
	MaxIdleConnsPerHost   int
	ResponseHeaderTimeout time.Duration
	TLSHandshakeTimeout   time.Duration
}

// Transport is the round tripper for a purpose: the setting's proxy
// and roots, rebuilt when the setting changes, the outcome of each
// request recorded.
func Transport(purpose string) http.RoundTripper { return Default.Transport(purpose, Options{}) }

// TransportWith is Transport with options.
func TransportWith(purpose string, o Options) http.RoundTripper {
	return Default.Transport(purpose, o)
}

// Client is an *http.Client on Transport(purpose) with a timeout (0
// for none).
func Client(purpose string, timeout time.Duration) *http.Client {
	return &http.Client{Transport: Transport(purpose), Timeout: timeout}
}

// Transport is the package function on m.
func (m *Manager) Transport(purpose string, o Options) http.RoundTripper {
	return &roundTripper{m: m, purpose: purpose, o: o}
}

// direct is the one transport for internal traffic.
var direct = &http.Transport{
	Proxy:                 nil,
	DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
}

// Direct is the transport for internal traffic (ClickHouse, the HEC
// front's upstream, the forwarder, Vector's API): never through a
// proxy, whatever the environment or the setting (D-PX-8). It is
// shared; do not change it.
func Direct() *http.Transport { return direct }

type roundTripper struct {
	m       *Manager
	purpose string
	o       Options
	mu      sync.Mutex
	// tr carries the purpose's calls, itr those marked Internal: they
	// never share a connection, which the policy judged for one of them.
	tr, itr *http.Transport
	gen     uint64
}

// transport is the http.Transport for c's generation, built on first
// use after a change; the old one's idle connections are closed, so
// the next request uses the new setting.
func (rt *roundTripper) transport(c *config, internal bool) *http.Transport {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.gen != c.gen {
		for _, t := range []*http.Transport{rt.tr, rt.itr} {
			if t != nil {
				t.CloseIdleConnections()
			}
		}
		rt.tr, rt.itr, rt.gen = nil, nil, c.gen
	}
	if internal {
		if rt.itr == nil {
			rt.itr = c.build(rt.purpose, rt.o, true)
		}
		return rt.itr
	}
	if rt.tr == nil {
		rt.tr = c.build(rt.purpose, rt.o, false)
	}
	return rt.tr
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the
// transport.
func (rt *roundTripper) CloseIdleConnections() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, t := range []*http.Transport{rt.tr, rt.itr} {
		if t != nil {
			t.CloseIdleConnections()
		}
	}
}

// build makes a transport like Go's default one, with the setting's
// proxy and roots and the options. Every connection it makes to a
// target (not to a proxy) asks the address policy about the address
// dialed, then the options' guard.
func (c *config) build(purpose string, o Options, internal bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy:                 c.proxyFor,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		MaxIdleConnsPerHost:   o.MaxIdleConnsPerHost,
		ResponseHeaderTimeout: o.ResponseHeaderTimeout,
	}
	if o.TLSHandshakeTimeout > 0 {
		t.TLSHandshakeTimeout = o.TLSHandshakeTimeout
	}
	if c.roots != nil {
		t.TLSClientConfig = &tls.Config{RootCAs: c.roots, MinVersion: tls.VersionTLS12}
	}
	guard := o.Guard
	timeout := 30 * time.Second
	if guard != nil {
		timeout = 15 * time.Second
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c.isProxyAddr(addr) {
			return dialer.DialContext(ctx, network, addr)
		}
		host, ps, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(ps) // cannot fail: the transport dials host:port with a numeric port
		d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			a, err := netip.ParseAddr(h)
			if err != nil {
				return err
			}
			a = a.Unmap()
			if guard != nil {
				if err := guard(a); err != nil {
					return err
				}
			}
			return c.m.enforce(c, purpose, host, a, port, internal)
		}}
		return d.DialContext(ctx, network, addr)
	}
	return t
}

// isProxyAddr says addr (host:port as the transport dials it) is one
// of the proxies this config may use, which the guard leaves alone.
func (c *config) isProxyAddr(addr string) bool {
	for _, u := range c.proxies() {
		port := u.Port()
		if port == "" {
			port = defaultPort(u.Scheme)
		}
		if strings.EqualFold(net.JoinHostPort(u.Hostname(), port), addr) {
			return true
		}
	}
	return false
}

// proxies are every proxy the config may send through.
func (c *config) proxies() []*url.URL {
	switch c.settings.Proxy.Mode {
	case ModeOff:
		return nil
	case ModeManual:
		if c.proxyURL != nil {
			return []*url.URL{c.proxyURL}
		}
		return nil
	}
	var out []*url.URL
	for _, n := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := c.m.getenv(n); v != "" {
			if u, err := parseEnvProxy(v); err == nil {
				out = append(out, u)
			}
		}
	}
	return out
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c := rt.m.current()
	proxy, _, perr := c.route(req.URL)
	via := "direct"
	if proxy != nil {
		via = "proxy"
	}
	// The allow-list, before any connection: http.Client calls this for
	// every redirect hop, so a redirect to a host not on it stops there.
	if err := rt.m.decide(c, rt.purpose, req.URL.Hostname()); err != nil {
		closeBody(req)
		rt.m.rec.record(rt.purpose, req.URL, via, 0, err, rt.m.now())
		return nil, err
	}
	internal := IsInternal(req.Context())
	tr := rt.transport(c, internal)
	if err := rt.precheck(req, c, perr == nil && proxy != nil, internal); err != nil {
		closeBody(req)
		rt.m.rec.record(rt.purpose, req.URL, via, 0, err, rt.m.now())
		return nil, err
	}
	resp, err := tr.RoundTrip(req)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	rt.m.rec.record(rt.purpose, req.URL, via, status, err, rt.m.now())
	return resp, err
}

// precheck is the address policy before any connection: a metadata
// service's name is refused whatever the route; through a proxy, which
// resolves the name itself, the address the URL names is judged, and for
// the purposes a user points at an address (and those with a guard) the
// name is resolved here and every address judged first (D-PX-9). The
// other purposes' names are left to the proxy: a host behind one often
// has no outside DNS, and a lookup that hangs would hold every license
// or release call. The direct route is judged at dial time instead.
func (rt *roundTripper) precheck(req *http.Request, c *config, viaProxy, internal bool) error {
	host := req.URL.Hostname()
	if err := rt.m.refuseName(rt.purpose, host); err != nil {
		return err
	}
	if !viaProxy {
		return nil
	}
	port, _ := strconv.Atoi(req.URL.Port()) // best effort: no port is the scheme's, below
	if port == 0 {
		port, _ = strconv.Atoi(defaultPort(req.URL.Scheme)) // cannot fail: a number
	}
	loop, private := guarded(rt.purpose)
	resolve := loop || private || rt.o.Guard != nil
	if _, err := netip.ParseAddr(host); err != nil && !resolve {
		return nil
	}
	guard := func(a netip.Addr) error {
		if rt.o.Guard != nil {
			if err := rt.o.Guard(a); err != nil {
				return err
			}
		}
		return rt.m.enforce(c, rt.purpose, host, a, port, internal)
	}
	lctx, cancel := context.WithTimeout(req.Context(), resolveWait)
	defer cancel()
	err := checkResolved(lctx, host, guard)
	if errors.Is(err, context.DeadlineExceeded) && req.Context().Err() == nil {
		// The lookup ran out of time: the proxy resolves the name.
		return nil
	}
	return err
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		req.Body.Close() // best effort: the request is refused, its body unread
	}
}

// lookupIP is the DNS lookup of the guard's pre-check; tests replace it.
var lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// checkResolved puts every address host resolves to to the guard: one
// unsafe address refuses the request.
func checkResolved(ctx context.Context, host string, guard func(netip.Addr) error) error {
	if a, err := netip.ParseAddr(host); err == nil {
		return guard(a.Unmap())
	}
	addrs, err := lookupIP(ctx, host)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		// A name this host cannot resolve (servers behind an explicit
		// proxy often have no outside DNS) is the proxy's to resolve:
		// it cannot name an address of this host through this host's
		// resolver, and what the proxy reaches is in its own network
		// (D404-6).
		return nil
	}
	for _, a := range addrs {
		if err := guard(a.Unmap()); err != nil {
			return err
		}
	}
	return nil
}

// userinfoRE is a URL's user:password@.
var userinfoRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)([^/@\s:"']*):([^@\s"'/]*)@`)

// Redact removes passwords from the URLs in a message:
// scheme://user:password@ becomes scheme://user:xxxxx@.
func Redact(msg string) string {
	return userinfoRE.ReplaceAllString(msg, "${1}${2}:xxxxx@")
}
