// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TestTimeout bounds one test.
const TestTimeout = 10 * time.Second

// Step is one stage of a test: the name lookup, the connection, the
// proxy's answer to CONNECT, a TLS handshake, the HTTP answer.
type Step struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Millis int64  `json:"ms"`
	Detail string `json:"detail,omitempty"`
}

// TestResult is what a test found.
type TestResult struct {
	URL    string `json:"url"`
	Route  Route  `json:"route"`
	Steps  []Step `json:"steps"`
	Status int    `json:"status,omitempty"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	// Issuer names who issued the certificate the server presented
	// (the top of the chain), when it is not a public CA's.
	Issuer string `json:"issuer,omitempty"`
	// TrustedBy is "system" or "bundle": which roots verified the chain.
	TrustedBy string `json:"trusted_by,omitempty"`
	// Inspected says the chain verifies only with the bundle, or not at
	// all for an unknown issuer: something re-signs the traffic.
	Inspected bool   `json:"inspected,omitempty"`
	Message   string `json:"message,omitempty"`
	Millis    int64  `json:"ms"`
}

// Test reaches rawURL with the setting in force: no credentials of any
// feature are sent, redirects are not followed, the body is not read.
func (m *Manager) Test(ctx context.Context, rawURL string) TestResult {
	return m.current().test(ctx, rawURL)
}

// TestSettings is Test with settings that are not stored yet (the save
// of the page tests the new setting first, D-PX-12).
func (m *Manager) TestSettings(ctx context.Context, s Settings, rawURL string) TestResult {
	return m.compile(s).test(ctx, rawURL)
}

type verdict struct {
	server string
	issuer string
	by     string
	err    error
}

// verifier checks a TLS chain itself, against the system's roots and
// then the bundle's, to tell which trusts it and who issued it.
type verifier struct {
	roots *x509.CertPool
	names []string // the server names in handshake order
	mu    sync.Mutex
	n     int
	got   []verdict
}

func (v *verifier) verify(cs tls.ConnectionState) error {
	v.mu.Lock()
	name := cs.ServerName
	if v.n < len(v.names) {
		name = v.names[v.n]
	}
	v.n++
	v.mu.Unlock()
	certs := cs.PeerCertificates
	if len(certs) == 0 {
		return errors.New("tls: the server presented no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	top := certs[len(certs)-1]
	out := verdict{server: name, issuer: certName(top.Issuer.CommonName, top.Issuer.String())}
	opts := x509.VerifyOptions{DNSName: name, Intermediates: inter}
	_, err := certs[0].Verify(opts)
	if err == nil {
		out.by = "system"
	} else if v.roots != nil {
		opts.Roots = v.roots
		if _, berr := certs[0].Verify(opts); berr == nil {
			out.by, err = "bundle", nil
		}
	}
	out.err = err
	v.mu.Lock()
	v.got = append(v.got, out)
	v.mu.Unlock()
	return err
}

func (v *verifier) last(server string) (verdict, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := len(v.got) - 1; i >= 0; i-- {
		if strings.EqualFold(v.got[i].server, server) {
			return v.got[i], true
		}
	}
	return verdict{}, false
}

type stepLog struct {
	mu    sync.Mutex
	steps []Step
	start map[string]time.Time
}

func (l *stepLog) begin(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.start == nil {
		l.start = map[string]time.Time{}
	}
	l.start[key] = time.Now()
}

func (l *stepLog) end(key, name string, err error, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var ms int64
	if t, ok := l.start[key]; ok {
		ms = time.Since(t).Milliseconds()
	}
	s := Step{Name: name, OK: err == nil, Millis: ms, Detail: detail}
	if err != nil {
		if detail != "" {
			s.Detail = detail + ": " + errText(err)
		} else {
			s.Detail = errText(err)
		}
	}
	l.steps = append(l.steps, s)
}

func (c *config) test(ctx context.Context, rawURL string) TestResult {
	res := TestResult{URL: rawURL, Steps: []Step{}}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		res.Error = "the URL to test is http:// or https:// and a host"
		return res
	}
	u.User = nil
	res.URL = u.String()
	res.Route = c.routeOf(res.URL)
	// The allow-list first, as a real call meets it; the test is not
	// counted among the refusals.
	switch c.judge(u.Hostname()) {
	case allowBlock:
		h, _, ok := normalizeHost(u.Hostname())
		if !ok {
			h = u.Hostname()
		}
		be := &BlockedError{Purpose: PurposeTest, Host: h}
		res.Steps = append(res.Steps, Step{Name: "allow", Detail: be.Error()})
		res.Error = be.Error()
		return res
	case allowWould:
		res.Steps = append(res.Steps, Step{Name: "allow", OK: true, Detail: "not in the outbound allow-list: the monitor mode lets the call through and logs it"})
	}
	proxy, _, _ := c.route(u) // cannot fail here: routeOf reported it
	names := []string{}
	if proxy != nil && proxy.Scheme == "https" {
		names = append(names, proxy.Hostname())
	}
	names = append(names, u.Hostname())
	v := &verifier{roots: c.roots, names: names}
	steps := &stepLog{}
	t := c.build(PurposeTest, Options{}, false)
	t.DisableKeepAlives = true
	// The chain is verified by VerifyConnection, against the same roots,
	// so the answer can say which roots trusted it and who issued it.
	t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, VerifyConnection: v.verify, MinVersion: tls.VersionTLS12} // #nosec G402 -- VerifyConnection verifies the chain and the name
	t.OnProxyConnectResponse = func(_ context.Context, p *url.URL, _ *http.Request, resp *http.Response) error {
		var perr error
		if resp.StatusCode != http.StatusOK {
			perr = fmt.Errorf("the proxy answered %s", resp.Status)
		}
		steps.end("proxy", "proxy", perr, fmt.Sprintf("CONNECT %s through %s: %s", HostKey(u), redactURL(p), resp.Status))
		return nil
	}
	tlsServer := func() string {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		for _, s := range steps.steps {
			if s.Name == "tls" || s.Name == "proxy_tls" {
				return u.Hostname()
			}
		}
		return names[0]
	}
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { steps.begin("dns") },
		DNSDone: func(i httptrace.DNSDoneInfo) {
			var addrs []string
			for _, a := range i.Addrs {
				addrs = append(addrs, a.IP.String())
			}
			steps.end("dns", "dns", i.Err, strings.Join(addrs, ", "))
		},
		ConnectStart: func(_, addr string) { steps.begin("connect " + addr) },
		ConnectDone: func(_, addr string, err error) {
			what := addr
			if proxy != nil {
				what = addr + " (the proxy)"
			}
			steps.end("connect "+addr, "connect", err, what)
			steps.begin("proxy")
		},
		TLSHandshakeStart: func() { steps.begin("tls") },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			server := tlsServer()
			name := "tls"
			if proxy != nil && proxy.Scheme == "https" && strings.EqualFold(server, proxy.Hostname()) && !strings.EqualFold(server, u.Hostname()) {
				name = "proxy_tls"
			}
			detail := server
			if vd, ok := v.last(server); ok {
				detail = fmt.Sprintf("%s, issued by %s", server, vd.issuer)
				if vd.by != "" {
					detail += ", trusted by the " + map[string]string{"system": "system's roots", "bundle": "Trusted CA bundle"}[vd.by]
				}
			}
			steps.end("tls", name, err, detail)
		},
		GotConn:              func(httptrace.GotConnInfo) { steps.begin("http") },
		GotFirstResponseByte: func() {},
	}
	ctx, cancel := context.WithTimeout(ctx, TestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, res.URL, nil)
	if err != nil {
		res.Error = errText(err)
		return res
	}
	req.Header.Set("User-Agent", "logline-egress-test")
	client := &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	started := time.Now()
	resp, err := client.Do(req)
	res.Millis = time.Since(started).Milliseconds()
	if err == nil {
		resp.Body.Close() // best effort: only the status is wanted
		res.Status, res.OK = resp.StatusCode, true
		steps.end("http", "http", nil, resp.Status)
	} else {
		res.Error = errText(err)
		if len(steps.steps) > 0 && steps.steps[len(steps.steps)-1].OK {
			steps.end("http", "http", err, "")
		}
	}
	res.Steps = append(res.Steps, steps.steps...)
	vd, seen := v.last(u.Hostname())
	if seen {
		res.TrustedBy = vd.by
		var ua x509.UnknownAuthorityError
		switch {
		case vd.by == "bundle":
			res.Issuer, res.Inspected = vd.issuer, true
			res.Message = fmt.Sprintf("The certificate presented for %s is issued by %s, which the system's roots do not trust and the Trusted CA bundle does: %s", u.Hostname(), vd.issuer, inspector(proxy != nil, true))
		case vd.err != nil && errors.As(vd.err, &ua):
			res.Issuer, res.Inspected = vd.issuer, true
			res.Message = fmt.Sprintf("The certificate presented for %s is issued by %s, not a public CA: %s", u.Hostname(), vd.issuer, inspector(proxy != nil, false))
		}
	}
	return res
}

func inspector(viaProxy, covered bool) string {
	switch {
	case viaProxy && covered:
		return "a TLS-inspecting proxy is in the path, and the bundle covers it."
	case viaProxy:
		return "a TLS-inspecting proxy is in the path. Add its root CA under Trusted CA."
	case covered:
		return "the server uses a private CA, or a transparent TLS-inspecting proxy is in the path, and the bundle covers it."
	}
	return "the server uses a private CA, or a transparent TLS-inspecting proxy (a client connector) is in the path. Add that root CA under Trusted CA."
}
