// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// SendError is an answer from the engine that is not a success.
type SendError struct {
	Status     int
	Kind       string // revoked, busy, invalid, too_large, firewall, or "" for another failure
	Msg        string
	RetryAfter time.Duration
	// Address is the address the engine saw, when its firewall refused
	// the agent (Kind firewall).
	Address string
}

func (e *SendError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("the engine answered %d: %s", e.Status, e.Msg)
	}
	return fmt.Sprintf("the engine answered %d", e.Status)
}

// IsRevoked says whether err means the agent's credential is refused.
func IsRevoked(err error) bool {
	var se *SendError
	return errors.As(err, &se) && se.Kind == "revoked"
}

// IsFirewall says whether err is the engine's firewall refusing the
// agent's address: no proxy setting changes that, so the agent waits its
// check-in interval and tries again.
func IsFirewall(err error) bool {
	var se *SendError
	return errors.As(err, &se) && se.Kind == "firewall"
}

// IsCertRefused says whether err means the engine refused the agent's
// client certificate, or its lack of one.
func IsCertRefused(err error) bool {
	var se *SendError
	return errors.As(err, &se) && se.Kind == "certificate"
}

// Client talks to the engine: the servers in order, the current one kept
// until it fails, over TLS trusting the CA the download carried, with
// the agent's client certificate when it has one.
type Client struct {
	UserAgent string

	http   *http.Client
	dl     *http.Client // no overall timeout: a download is bounded by its context
	tr     *http.Transport
	dialer *net.Dialer
	// proxy decides the route to the engine: direct or through a proxy,
	// with the fallback from a setting that cannot reach it (proxy.go).
	proxy *proxyCtl
	cert  atomic.Pointer[tls.Certificate]
	mu    sync.Mutex
	srv   []string
	cur   int
	id    *Identity
}

// SetCertificate sets the client certificate the next connections
// present (nil for none), and closes the idle ones so the next request
// makes a new handshake with it.
func (c *Client) SetCertificate(cert *tls.Certificate) {
	c.cert.Store(cert)
	c.tr.CloseIdleConnections()
}

// Certificate is the client certificate in use, or nil.
func (c *Client) Certificate() *tls.Certificate { return c.cert.Load() }

// NewClient makes a client for the local file's servers and CA.
func NewClient(l *Local, version string) (*Client, error) {
	cl := &Client{UserAgent: "logline-agent/" + version, srv: append([]string(nil), l.Servers...)}
	tc := &tls.Config{MinVersion: tls.VersionTLS12,
		// The agents' protocol beside HTTP's tells the engine to ask for
		// the client certificate (agent.ALPN).
		NextProtos: []string{"h2", "http/1.1", agent.ALPN},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if c := cl.cert.Load(); c != nil {
				return c, nil
			}
			return &tls.Certificate{}, nil // none: the engine decides
		}}
	if l.CA != "" {
		pool, err := certPool(l.CA)
		if err != nil {
			return nil, err
		}
		if l.PublicTLS {
			sys, err := x509.SystemCertPool()
			if err == nil {
				for _, c := range poolCerts(l.CA) {
					sys.AddCert(c)
				}
				pool = sys
			}
		}
		tc.RootCAs = pool
	}
	cl.dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: tc,
		// The route the proxy setting gives (proxy.go). Through a proxy
		// the engine connection is a CONNECT tunnel (or SOCKS5) carrying
		// the agent's own TLS: the pin and the client certificate hold
		// end to end.
		Proxy:                 cl.proxyFor,
		DialContext:           cl.dial,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 90 * time.Second, // the engine holds an events request until the events are durable
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   2,
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
	}
	cl.tr, cl.http, cl.dl = tr, &http.Client{Transport: tr, Timeout: 2 * time.Minute}, &http.Client{Transport: tr}
	cl.setProxy(newProxyCtl(l.Proxy, "", slog.New(slog.DiscardHandler)))
	return cl, nil
}

// setProxy puts a proxy controller in charge of the route, before the
// first request.
func (c *Client) setProxy(p *proxyCtl) {
	p.onSwitch = c.tr.CloseIdleConnections
	c.proxy = p
	p.start()
}

// proxyFor is the transport's proxy for a request. An https proxy is
// given to the transport as http: dial speaks TLS to it with the
// system's roots, which the engine's pinned configuration would refuse.
func (c *Client) proxyFor(req *http.Request) (*url.URL, error) {
	r, _ := c.proxy.route()
	p := r.proxyFor(req.URL)
	if p != nil && p.Scheme == "https" {
		cp := *p
		cp.Scheme = "http"
		return &cp, nil
	}
	return p, nil
}

// proxyTLSError is a failed TLS handshake with an https proxy itself, not
// with the engine.
type proxyTLSError struct {
	proxy string
	err   error
}

func (e *proxyTLSError) Error() string {
	return fmt.Sprintf("TLS with the proxy %s: %v", e.proxy, e.err)
}
func (e *proxyTLSError) Unwrap() error { return e.err }

// dial opens a connection; to an https proxy, it is TLS checked against
// the system's roots and the proxy's name.
func (c *Client) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	r, _ := c.proxy.route()
	if r == nil || r.proxy == nil || r.proxy.Scheme != "https" || !strings.EqualFold(addr, r.proxy.Host) {
		return conn, nil
	}
	tc := tls.Client(conn, &tls.Config{ServerName: r.proxy.Hostname(), MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, &proxyTLSError{proxy: r.proxy.Host, err: err}
	}
	return tc, nil
}

// PinError is the engine's address answering with a certificate the
// engine's CA did not sign: something between the agent and the engine
// is inspecting TLS (a proxy, with a CA of its own), or the address is
// not the engine's. The agent never trusts it (D-PX-20).
type PinError struct {
	Host   string // the engine's
	Issuer string // of the certificate it was shown
	Via    string // the proxy, when there is one
	Err    error
}

func (e *PinError) Error() string {
	if e.Via != "" {
		return fmt.Sprintf("the certificate for %s is issued by %s, not the engine's CA: a proxy (%s) is inspecting TLS. Exempt the engine's address from inspection; the agent never trusts a proxy's CA for the engine connection", e.Host, e.Issuer, e.Via)
	}
	return fmt.Sprintf("the certificate for %s is issued by %s, not the engine's CA: something between the agent and the engine is inspecting TLS, or the address is not this engine's. Exempt the engine's address from inspection; the agent never trusts another CA for the engine connection", e.Host, e.Issuer)
}

func (e *PinError) Unwrap() error { return e.Err }

// explainTLS names the issuer of a certificate the pin refused.
func explainTLS(err error, host, via string) error {
	var pe *proxyTLSError
	var cv *tls.CertificateVerificationError
	if err == nil || errors.As(err, &pe) || !errors.As(err, &cv) || len(cv.UnverifiedCertificates) == 0 {
		return err
	}
	var ua x509.UnknownAuthorityError
	if !errors.As(cv.Err, &ua) {
		return err
	}
	iss := cv.UnverifiedCertificates[0].Issuer
	name := iss.CommonName
	if name == "" && len(iss.Organization) > 0 {
		name = strings.Join(iss.Organization, ", ")
	}
	if name == "" {
		name = iss.String()
	}
	return &PinError{Host: host, Issuer: name, Via: via, Err: err}
}

// reached tells the proxy controller what came of a request that went
// the route of generation gen.
func (c *Client) reached(ctx context.Context, gen uint64, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return // the agent is stopping, or the caller gave up: says nothing of the route
	}
	c.proxy.result(gen, errReached(err))
}

func poolCerts(caPEM string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(caPEM)
	for {
		block, r := decodePEM(rest)
		if block == nil {
			return out
		}
		rest = r
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// SetIdentity sets the credential every request after enrollment carries.
func (c *Client) SetIdentity(id *Identity) {
	c.mu.Lock()
	c.id = id
	c.mu.Unlock()
}

// SetServers replaces the server list (from a check-in), keeping the
// current one when it is still there.
func (c *Client) SetServers(s []string) {
	var ok []string
	for _, u := range s {
		if pu, err := url.Parse(u); err == nil && pu.Scheme == "https" && pu.Host != "" {
			ok = append(ok, strings.TrimRight(u, "/"))
		}
	}
	if len(ok) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.srv[c.cur]
	c.srv, c.cur = ok, 0
	for i, u := range ok {
		if u == cur {
			c.cur = i
		}
	}
}

// Servers is the list now, and the one in use.
func (c *Client) Servers() ([]string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.srv...), c.srv[c.cur]
}

func (c *Client) server() (string, *Identity) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimRight(c.srv[c.cur], "/"), c.id
}

// failover moves to the next server after one that could not be reached.
func (c *Client) failover(from string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.TrimRight(c.srv[c.cur], "/") == from && len(c.srv) > 1 {
		c.cur = (c.cur + 1) % len(c.srv)
	}
}

// do sends a request with a JSON (or already encoded) body to the current
// server, decoding a JSON answer into out.
func (c *Client) do(ctx context.Context, method, path string, body []byte, gz bool, out any) error {
	base, id := c.server()
	req, err := http.NewRequestWithContext(ctx, method, base+agent.PathPrefix+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if id != nil {
		req.Header.Set("Authorization", "Bearer "+id.ID+"."+id.Secret)
	}
	rt, gen := c.proxy.route()
	res, err := c.http.Do(req)
	if err != nil {
		err = explainTLS(err, req.URL.Hostname(), rt.via(base))
		c.reached(ctx, gen, err)
		if ctx.Err() == nil {
			c.failover(base)
		}
		return err
	}
	c.reached(ctx, gen, nil)
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		se := &SendError{Status: res.StatusCode}
		var e struct {
			agent.Error
			Address string `json:"address"` // the engine's firewall's refusal
		}
		if json.Unmarshal(data, &e) == nil {
			se.Msg, se.Kind, se.Address = e.Error.Error, e.Kind, e.Address
		}
		switch {
		case (res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden) && se.Kind == "":
			// The engine names its refusals; one that does not is
			// taken as the credential refused, which the agent checks
			// again every ten minutes.
			se.Kind = "revoked"
		case res.StatusCode == http.StatusRequestEntityTooLarge:
			se.Kind = "too_large"
		case res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable:
			se.Kind = "busy"
		case res.StatusCode == http.StatusBadRequest && se.Kind == "":
			se.Kind = "invalid"
		}
		if ra, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && ra > 0 && ra < 3600 {
			se.RetryAfter = time.Duration(ra) * time.Second
		}
		// A server error, or a server without the agents' endpoints (an
		// engine of an older version during a rolling upgrade, something
		// else at that address): the next server is tried.
		if res.StatusCode >= 500 || res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed {
			c.failover(base)
		}
		return se
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Download writes what an agent path answers (an upgrade's build) to w,
// at most max bytes, with the agent's credential; the caller's context
// bounds it, since a build on a slow link takes longer than a request.
func (c *Client) Download(ctx context.Context, path string, max int64, w io.Writer) error {
	base, id := c.server()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	if id != nil {
		req.Header.Set("Authorization", "Bearer "+id.ID+"."+id.Secret)
	}
	rt, gen := c.proxy.route()
	res, err := c.dl.Do(req)
	if err != nil {
		err = explainTLS(err, req.URL.Hostname(), rt.via(base))
		c.reached(ctx, gen, err)
		return err
	}
	c.reached(ctx, gen, nil)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return &SendError{Status: res.StatusCode, Msg: "the build's download answered " + res.Status}
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, max+1))
	if err != nil {
		return err
	}
	if n > max {
		return fmt.Errorf("the build is larger than the %d bytes the engine announced", max)
	}
	return nil
}

// Enroll trades the enrollment key for the agent's own identity.
func (c *Client) Enroll(ctx context.Context, req agent.EnrollRequest) (*agent.EnrollResponse, error) {
	b, _ := json.Marshal(req) // cannot fail: plain data
	var out agent.EnrollResponse
	if err := c.do(ctx, http.MethodPost, "/enroll", b, false, &out); err != nil {
		return nil, err
	}
	if out.ID == "" || out.Secret == "" {
		return nil, errors.New("the engine's enrollment answer has no id or secret")
	}
	return &out, nil
}

// Checkin reports and receives the configuration.
func (c *Client) Checkin(ctx context.Context, req agent.CheckinRequest) (*agent.CheckinResponse, error) {
	b, _ := json.Marshal(req) // cannot fail: plain data
	var out agent.CheckinResponse
	if err := c.do(ctx, http.MethodPost, "/checkin", b, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SendEvents posts a batch, one JSON object a line, gzip-compressed at the
// fastest level; it returns once the engine says the events are durable.
func (c *Client) SendEvents(ctx context.Context, evs []agent.Event) error {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed) // cannot fail: a valid level
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	for i := range evs {
		if err := enc.Encode(&evs[i]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/events", buf.Bytes(), true, nil)
}
