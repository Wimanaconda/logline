// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/secrets"
)

var errConflict = errors.New("conflict")

// memDocs is a state store of one process, with versions counted.
type memDocs struct {
	mu   sync.Mutex
	data map[string][]byte
	ver  map[string]int
}

func (d *memDocs) Read(name string) ([]byte, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.data[name]
	if !ok {
		return nil, "", errors.New("no such document")
	}
	return b, fmt.Sprint(d.ver[name]), nil
}

func (d *memDocs) Stat(name string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.data[name]; !ok {
		return "", nil
	}
	return fmt.Sprint(d.ver[name]), nil
}

func (d *memDocs) Write(name string, b []byte, expect string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.data == nil {
		d.data, d.ver = map[string][]byte{}, map[string]int{}
	}
	cur := ""
	if _, ok := d.data[name]; ok {
		cur = fmt.Sprint(d.ver[name])
	}
	if expect != VersionAny && expect != cur {
		return "", errConflict
	}
	d.ver[name]++
	d.data[name] = b
	return fmt.Sprint(d.ver[name]), nil
}

// testCA is a root of the tests' own, and a server certificate it
// issues for the names given.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newCA(t *testing.T, name string, notAfter time.Time) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: c, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (ca *testCA) leaf(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if a := net.ParseIP(n); a != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, a)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// testProxy is an HTTP proxy: CONNECT tunnels and absolute-URL
// requests, Basic credentials when set, every host name sent to one
// backend address.
type testProxy struct {
	*httptest.Server
	user, pass string
	backend    string
	mu         sync.Mutex
	seen       []string
}

func newProxy(t *testing.T, backend, user, pass string) *testProxy {
	t.Helper()
	p := &testProxy{user: user, pass: pass, backend: backend}
	p.Server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.Close)
	return p
}

func (p *testProxy) hosts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

func (p *testProxy) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.seen = append(p.seen, r.Host)
	p.mu.Unlock()
	if p.user != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.pass))
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			http.Error(w, "proxy credentials required", http.StatusProxyAuthRequired)
			return
		}
	}
	if r.Method == http.MethodConnect {
		up, err := net.Dial("tcp", p.backend)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, _ := w.(http.Hijacker)
		conn, buf, err := hj.Hijack()
		if err != nil {
			up.Close()
			return
		}
		fmt.Fprint(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() {
			io.Copy(up, buf) // best effort: a test tunnel
			up.Close()
		}()
		io.Copy(conn, up) // best effort: a test tunnel
		conn.Close()
		return
	}
	// A plain request through the proxy: its URL is absolute.
	out, err := http.NewRequest(r.Method, "http://"+p.backend+r.URL.RequestURI(), r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out.Host = r.Host
	resp, err := Direct().RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.Header().Set("X-Via-Test-Proxy", "1")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body) // best effort: a test relay
}

// tlsBackend is an HTTPS server with a certificate the CA issues for
// secure.example.test.
func tlsBackend(t *testing.T, ca *testCA, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, "secure.example.test", "127.0.0.1")}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func ok200(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }

func hostOf(s *httptest.Server) string {
	u, _ := url.Parse(s.URL) // cannot fail: httptest's URL
	return u.Host
}

// staticSource is a Source that never changes.
type staticSource struct{ s Settings }

func (s staticSource) Load() (Settings, string, error) { return s.s, "1", nil }
func (s staticSource) Version() string                 { return "1" }

func manager(s Settings, env map[string]string) *Manager {
	m := &Manager{Getenv: func(k string) string { return env[k] }}
	m.Use(staticSource{s}) // best effort: a static source never fails
	return m
}

func TestNoProxyMatch(t *testing.T) {
	np, norm, err := parseNoProxy([]string{".Corp.Example", "*.svc.test", "idp.example.org", "10.0.0.0/8", "192.0.2.7", "[2001:db8::1]:8443", "api.example.net:8080", "fd00::/8"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if norm[0] != ".corp.example" {
		t.Fatalf("not lower-cased: %v", norm)
	}
	cases := []struct {
		host, port string
		want       bool
	}{
		{"a.corp.example", "443", true},
		{"A.CORP.EXAMPLE.", "443", true},
		{"corp.example", "443", false}, // .suffix: only the names under it
		{"x.svc.test", "80", true},
		{"svc.test", "80", false},
		{"idp.example.org", "443", true},
		{"login.idp.example.org", "443", true}, // a name covers the names under it
		{"evilidp.example.org", "443", false},
		{"10.20.30.40", "443", true},
		{"11.0.0.1", "443", false},
		{"192.0.2.7", "80", true},
		{"2001:db8::1", "8443", true},
		{"2001:db8::1", "443", false},
		{"api.example.net", "8080", true},
		{"api.example.net", "443", false},
		{"fd00::5", "443", true},
		{"::ffff:10.1.1.1", "443", true},
	}
	for _, c := range cases {
		if got := np.match(c.host, c.port); got != c.want {
			t.Errorf("match(%s, %s) = %v, want %v", c.host, c.port, got, c.want)
		}
	}
	all, _, _ := parseNoProxy([]string{"*"}, true) // cannot fail: a literal
	if !all.match("anything.example", "1") {
		t.Fatal("* matches everything")
	}
	for _, bad := range []string{"http://x.example", "a b", "host:99999", "bad..name", "user@host"} {
		if _, _, err := parseNoProxy([]string{bad}, true); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAlwaysDirect(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "::1", "localhost", "api.localhost", "0.0.0.0", "127.8.9.10"} {
		if !alwaysDirect(h, nil) {
			t.Errorf("%s is not always direct", h)
		}
	}
	if alwaysDirect("10.0.0.5", nil) || alwaysDirect("ch.example", nil) {
		t.Fatal("an ordinary host is always direct")
	}
	if !alwaysDirect("10.0.0.5", []string{"10.0.0.5"}) || !alwaysDirect("CH.example", []string{"ch.example"}) {
		t.Fatal("an extra host is not always direct")
	}
	// Whatever the mode and the list, loopback and the extra hosts go
	// direct (D-PX-5).
	m := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.example:3128"}}, nil)
	m.SetAlwaysDirect(func() []string { return []string{"node2.cluster.example"} })
	for _, u := range []string{"http://127.0.0.1:8123/", "http://localhost:9000/", "https://node2.cluster.example/"} {
		if r := m.RouteOf(u); r.Via != "direct" {
			t.Errorf("%s: %+v", u, r)
		}
	}
	if r := m.RouteOf("https://logline.cloud/"); r.Via != "proxy" || r.Proxy != "http://proxy.example:3128" {
		t.Fatalf("logline.cloud: %+v", r)
	}
}

func TestModes(t *testing.T) {
	env := map[string]string{"HTTPS_PROXY": "http://env-proxy.example:8080", "NO_PROXY": ".internal.example"}
	m := manager(Settings{}, env)
	if r := m.RouteOf("https://logline.cloud/"); r.Via != "proxy" || r.Proxy != "http://env-proxy.example:8080" {
		t.Fatalf("environment: %+v", r)
	}
	if r := m.RouteOf("http://logline.cloud/"); r.Via != "direct" {
		t.Fatalf("environment, http without HTTP_PROXY: %+v", r)
	}
	if r := m.RouteOf("https://a.internal.example/"); r.Via != "direct" || r.Reason != "NO_PROXY" {
		t.Fatalf("environment NO_PROXY: %+v", r)
	}
	off := manager(Settings{Proxy: Proxy{Mode: ModeOff}}, env)
	if r := off.RouteOf("https://logline.cloud/"); r.Via != "direct" {
		t.Fatalf("off: %+v", r)
	}
	man := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: "socks5://socks.example:1080", NoProxy: []string{"10.0.0.0/8", "idp.corp.example"}}}, env)
	if r := man.RouteOf("https://logline.cloud/"); r.Via != "proxy" || r.Proxy != "socks5://socks.example:1080" {
		t.Fatalf("manual: %+v", r)
	}
	for _, u := range []string{"https://10.1.2.3/", "https://idp.corp.example/x"} {
		if r := man.RouteOf(u); r.Via != "direct" || r.Reason != "no_proxy" {
			t.Fatalf("manual no_proxy %s: %+v", u, r)
		}
	}
	// The environment is read on each call, not once per process.
	env["HTTPS_PROXY"] = "http://other.example:9"
	if r := m.RouteOf("https://logline.cloud/"); r.Proxy != "http://other.example:9" {
		t.Fatalf("the environment was not read again: %+v", r)
	}
}

func TestValidate(t *testing.T) {
	now := time.Now()
	good := []Settings{
		{},
		{Proxy: Proxy{Mode: "MANUAL", URL: "proxy.corp.example:8080"}},
		{Proxy: Proxy{Mode: ModeManual, URL: "https://proxy.corp.example", Username: "svc", Password: "pw"}},
		{Proxy: Proxy{Mode: ModeOff, URL: "socks5://10.0.0.1:1080"}},
	}
	for i := range good {
		if err := good[i].Validate(now); err != nil {
			t.Errorf("good %d: %v", i, err)
		}
	}
	if good[1].Proxy.URL != "http://proxy.corp.example:8080" || good[1].Proxy.Mode != ModeManual {
		t.Fatalf("not normalized: %+v", good[1].Proxy)
	}
	bad := []Settings{
		{Proxy: Proxy{Mode: "pac"}},
		{Proxy: Proxy{Mode: ModeManual}},
		{Proxy: Proxy{Mode: ModeManual, URL: "ftp://proxy.example"}},
		{Proxy: Proxy{Mode: ModeManual, URL: "http://user:secret@proxy.example:8080"}},
		{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.example:8080/path"}},
		{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.example", Password: "x"}},
		{Proxy: Proxy{NoProxy: []string{"http://x"}}},
		{CABundle: "not pem"},
	}
	for i, s := range bad {
		if err := s.Validate(now); err == nil {
			t.Errorf("bad %d accepted: %+v", i, s)
		}
	}
	// The user's password never shows in the refusal of a URL holding it.
	s := Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://user:hunter2-secret@proxy.example:8080"}}
	if err := s.Validate(now); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("refusal: %v", err)
	}
}

func TestBundle(t *testing.T) {
	now := time.Now()
	root := newCA(t, "Inspecting Root CA", now.Add(365*24*time.Hour))
	other := newCA(t, "Second Root", now.Add(20*24*time.Hour))
	s := Settings{CABundle: "junk before\n" + root.pem + root.pem + other.pem}
	if err := s.Validate(now); err != nil {
		t.Fatal(err)
	}
	cas := DescribeBundle(s.CABundle, now)
	if len(cas) != 2 || cas[0].Subject != "Inspecting Root CA" || cas[0].InSystem || cas[1].ExpiresSoon != true {
		t.Fatalf("described: %+v", cas)
	}
	if cas[0].SHA256 != Fingerprint(root.cert) {
		t.Fatal("fingerprint")
	}
	rest, ok := RemoveCA(s.CABundle, cas[1].SHA256)
	if !ok || len(DescribeBundle(rest, now)) != 1 {
		t.Fatal("remove")
	}
	expired := newCA(t, "Old Root", now.Add(-time.Hour))
	if err := (&Settings{CABundle: expired.pem}).Validate(now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired CA: %v", err)
	}
	// A server's own certificate is not a CA.
	leaf := root.leaf(t, "srv.example")
	lp := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}))
	if err := (&Settings{CABundle: lp}).Validate(now); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("a leaf: %v", err)
	}
	var many strings.Builder
	for i := 0; i <= MaxCAs; i++ {
		many.WriteString(newCA(t, fmt.Sprintf("CA %d", i), now.Add(time.Hour*48)).pem)
	}
	if err := (&Settings{CABundle: many.String()}).Validate(now); err == nil {
		t.Fatal("more than MaxCAs accepted")
	}
	if err := (&Settings{CABundle: strings.Repeat("x", MaxBundleSize+1)}).Validate(now); err == nil {
		t.Fatal("an oversized bundle accepted")
	}
}

// TestThroughProxy is each mode end to end: an HTTPS server with a
// certificate from the tests' own CA, behind a CONNECT proxy that wants
// credentials.
func TestThroughProxy(t *testing.T) {
	ca := newCA(t, "Inspecting Root CA", time.Now().Add(24*time.Hour))
	backend := tlsBackend(t, ca, http.HandlerFunc(ok200))
	proxy := newProxy(t, hostOf(backend), "svc-logline", "s3cret-pw")
	target := "https://secure.example.test/ping"

	m := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL, Username: "svc-logline", Password: "s3cret-pw"}, CABundle: ca.pem}, nil)
	for _, purpose := range []string{PurposeRelease, PurposeSupport, PurposeIntel, PurposeDestinations, PurposeSSO, PurposeBackup, PurposeACME} {
		c := &http.Client{Transport: m.Transport(purpose, Options{}), Timeout: 10 * time.Second}
		resp, err := c.Get(target)
		if err != nil {
			t.Fatalf("%s: %v", purpose, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %s", purpose, resp.Status)
		}
		o, ok := m.Last(purpose, "secure.example.test:443")
		if !ok || o.Via != "proxy" || o.Status != 200 {
			t.Fatalf("%s outcome: %+v", purpose, o)
		}
	}
	if h := proxy.hosts(); len(h) == 0 || h[0] != "secure.example.test:443" {
		t.Fatalf("the proxy saw %v", h)
	}

	// Without the bundle the server is not trusted.
	nob := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL, Username: "svc-logline", Password: "s3cret-pw"}}, nil)
	if _, err := (&http.Client{Transport: nob.Transport(PurposeRelease, Options{})}).Get(target); err == nil {
		t.Fatal("trusted without the bundle")
	}

	// Wrong credentials: the proxy refuses, and the password is in no
	// recorded outcome.
	bad := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL, Username: "svc-logline", Password: "wrong-pw-xyz"}, CABundle: ca.pem}, nil)
	if _, err := (&http.Client{Transport: bad.Transport(PurposeRelease, Options{})}).Get(target); err == nil {
		t.Fatal("wrong credentials accepted")
	}
	b, _ := json.Marshal(bad.Outcomes()) // cannot fail: plain values
	if strings.Contains(string(b), "wrong-pw-xyz") || !strings.Contains(string(b), "Proxy Authentication Required") {
		t.Fatalf("outcomes: %s", b)
	}

	// The environment mode: the proxy from the variables.
	open := newProxy(t, hostOf(backend), "", "")
	env := manager(Settings{CABundle: ca.pem}, map[string]string{"HTTPS_PROXY": open.URL})
	resp, err := (&http.Client{Transport: env.Transport(PurposeIntel, Options{})}).Get(target)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(open.hosts()) != 1 {
		t.Fatalf("environment: the proxy saw %v", open.hosts())
	}

	// Off, and no_proxy: the proxy is not asked.
	for _, s := range []Settings{
		{Proxy: Proxy{Mode: ModeOff}, CABundle: ca.pem},
		{Proxy: Proxy{Mode: ModeManual, URL: open.URL, NoProxy: []string{".example.test"}}, CABundle: ca.pem},
	} {
		mm := manager(s, map[string]string{"HTTPS_PROXY": open.URL})
		// The name does not resolve here, so the direct attempt fails;
		// what matters is that the proxy never saw it.
		resp, err := (&http.Client{Transport: mm.Transport(PurposeIntel, Options{}), Timeout: 5 * time.Second}).Get(target)
		if err == nil {
			resp.Body.Close()
		}
		if len(open.hosts()) != 1 {
			t.Fatalf("%s: the proxy was asked: %v", s.Proxy.Mode, open.hosts())
		}
		if o, _ := mm.Last(PurposeIntel, "secure.example.test:443"); o.Via != "direct" {
			t.Fatalf("%s: %+v", s.Proxy.Mode, o)
		}
	}

	// A plain-HTTP target through the proxy carries the credentials too.
	plain := httptest.NewServer(http.HandlerFunc(ok200))
	t.Cleanup(plain.Close)
	pp := newProxy(t, hostOf(plain), "u", "p")
	pm := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: pp.URL, Username: "u", Password: "p"}}, nil)
	resp, err = (&http.Client{Transport: pm.Transport(PurposeWebhook, Options{})}).Get("http://hooks.example.test/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Via-Test-Proxy") != "1" || resp.StatusCode != 200 {
		t.Fatalf("plain HTTP: %s %v", resp.Status, resp.Header)
	}
}

func TestTestNamesTheIssuer(t *testing.T) {
	ca := newCA(t, "Corp Inspection Root CA", time.Now().Add(24*time.Hour))
	backend := tlsBackend(t, ca, http.HandlerFunc(ok200))
	proxy := newProxy(t, hostOf(backend), "svc", "pw-never-shown")
	s := Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL, Username: "svc", Password: "pw-never-shown"}}
	m := manager(s, nil)
	res := m.Test(context.Background(), "https://secure.example.test/")
	if res.OK || !res.Inspected || res.Issuer != "Corp Inspection Root CA" {
		t.Fatalf("without the bundle: %+v", res)
	}
	if !strings.Contains(res.Message, "issued by Corp Inspection Root CA, not a public CA: a TLS-inspecting proxy is in the path. Add its root CA under Trusted CA.") {
		t.Fatalf("message: %s", res.Message)
	}
	var names []string
	for _, st := range res.Steps {
		names = append(names, st.Name)
	}
	if strings.Join(names, ",") != "connect,proxy,tls" {
		t.Fatalf("steps: %+v", res.Steps)
	}
	// With the bundle (as candidate settings, not stored) it passes, and
	// says the bundle trusted it.
	s.CABundle = ca.pem
	res = m.TestSettings(context.Background(), s, "https://secure.example.test/")
	if !res.OK || res.Status != 200 || res.TrustedBy != "bundle" || !res.Inspected {
		t.Fatalf("with the bundle: %+v", res)
	}
	b, _ := json.Marshal(res) // cannot fail: plain values
	if strings.Contains(string(b), "pw-never-shown") {
		t.Fatalf("the password is in the answer: %s", b)
	}
	if res.Route.Proxy != proxy.URL {
		t.Fatalf("route: %+v", res.Route)
	}
	// Refused credentials show as the proxy's step.
	s.Proxy.Password = "nope"
	res = m.TestSettings(context.Background(), s, "https://secure.example.test/")
	if res.OK || len(res.Steps) < 2 || res.Steps[1].Name != "proxy" || res.Steps[1].OK || strings.Contains(fmt.Sprint(res), "nope") {
		t.Fatalf("refused: %+v", res)
	}
	if r := m.Test(context.Background(), "ftp://x"); r.Error == "" {
		t.Fatal("ftp accepted")
	}
}

func TestGuardThroughProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://metadata.example.test/latest", http.StatusFound)
			return
		}
		io.WriteString(w, "feed")
	}))
	t.Cleanup(backend.Close)
	proxy := newProxy(t, hostOf(backend), "", "")
	saved := lookupIP
	t.Cleanup(func() { lookupIP = saved })
	lookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "feeds.example.test":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		case "metadata.example.test":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("no such host")
	}
	guard := func(a netip.Addr) error {
		if a.IsLoopback() || a.IsLinkLocalUnicast() {
			return fmt.Errorf("feeds are not fetched from %s", a)
		}
		return nil
	}
	m := manager(Settings{Proxy: Proxy{Mode: ModeManual, URL: proxy.URL}}, nil)
	c := &http.Client{Transport: m.Transport(PurposeIntel, Options{Guard: guard}), Timeout: 5 * time.Second}
	// The proxy on 127.0.0.1 is allowed; the target's address is fine.
	resp, err := c.Get("http://feeds.example.test/list")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := len(proxy.hosts()); n != 1 {
		t.Fatalf("proxy saw %d", n)
	}
	// An unsafe target is refused before the proxy is asked.
	if _, err := c.Get("http://metadata.example.test/latest"); err == nil || !strings.Contains(err.Error(), "169.254.169.254") {
		t.Fatalf("unsafe target: %v", err)
	}
	// A redirect to one is refused the same way.
	if _, err := c.Get("http://feeds.example.test/redirect"); err == nil || !strings.Contains(err.Error(), "169.254.169.254") {
		t.Fatalf("redirect: %v", err)
	}
	if n := len(proxy.hosts()); n != 2 {
		t.Fatalf("the proxy was asked for the unsafe target: %v", proxy.hosts())
	}
	// A name this host cannot resolve goes to the proxy, which resolves
	// it (D404-6).
	resp, err = c.Get("http://outside-only.example.test/list")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := len(proxy.hosts()); n != 3 {
		t.Fatalf("an unresolvable name: the proxy saw %v", proxy.hosts())
	}
	// Direct (off), the dial is checked as before.
	off := manager(Settings{Proxy: Proxy{Mode: ModeOff}}, nil)
	dc := &http.Client{Transport: off.Transport(PurposeLookups, Options{Guard: guard})}
	if _, err := dc.Get(backend.URL); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("direct loopback: %v", err)
	}
}

func TestDirectNeverProxies(t *testing.T) {
	if Direct().Proxy != nil {
		t.Fatal("Direct has a proxy function")
	}
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	s := httptest.NewServer(http.HandlerFunc(ok200))
	defer s.Close()
	// A non-loopback-looking request is not possible here; the transport
	// itself is what matters: no proxy function at all.
	resp, err := (&http.Client{Transport: Direct()}).Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestStoreSealsAndReloads(t *testing.T) {
	st := &memDocs{}
	key := secrets.Generate()
	store := OpenStore(st, key)
	pw := "Pr0xy-Passw0rd"
	_, v1, err := store.Set(Change{Settings: Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.example:8080", Username: "svc"}}, Password: &pw, Version: VersionAbsent}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.Read(File)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), pw) || !strings.Contains(string(raw), secrets.Prefix) {
		t.Fatalf("not sealed: %s", raw)
	}
	got, _, err := store.Load()
	if err != nil || got.Proxy.Password != pw {
		t.Fatalf("load: %v %q", err, got.Proxy.Password)
	}
	view, _ := json.Marshal(ViewOf(got, v1, time.Now())) // cannot fail: plain values
	if strings.Contains(string(view), pw) || strings.Contains(string(view), secrets.Prefix) || !strings.Contains(string(view), `"password_set":true`) {
		t.Fatalf("view: %s", view)
	}
	pub, _ := json.Marshal(Public(got)) // cannot fail: plain values
	if strings.Contains(string(pub), pw) || strings.Contains(string(pub), "password") {
		t.Fatalf("public: %s", pub)
	}
	// A stale version is a conflict.
	if _, _, err := store.Set(Change{Settings: got, Version: "stale"}, "admin"); !errors.Is(err, errConflict) {
		t.Fatalf("stale write: %v", err)
	}
	// Omitted keeps the password; "" clears it.
	got.Proxy.Password = ""
	kept, v2, err := store.Set(Change{Settings: got, Version: v1}, "admin")
	if err != nil || kept.Proxy.Password != pw {
		t.Fatalf("kept: %v %q", err, kept.Proxy.Password)
	}
	empty := ""
	cleared, _, err := store.Set(Change{Settings: got, Password: &empty, Version: v2}, "admin")
	if err != nil || cleared.Proxy.Password != "" {
		t.Fatalf("cleared: %v", err)
	}

	// The manager follows the store's version.
	clock := time.Now()
	m := &Manager{Now: func() time.Time { return clock }, Getenv: func(string) string { return "" }}
	if err := m.Use(store); err != nil {
		t.Fatal(err)
	}
	if r := m.RouteOf("https://logline.cloud/"); r.Via != "proxy" {
		t.Fatalf("before: %+v", r)
	}
	tr := m.Transport(PurposeRelease, Options{}).(*roundTripper)
	first := tr.transport(m.current(), false)
	if _, _, err := store.Set(Change{Settings: Settings{Proxy: Proxy{Mode: ModeOff}}, Version: VersionAny}, "admin"); err != nil {
		t.Fatal(err)
	}
	if r := m.RouteOf("https://logline.cloud/"); r.Via != "proxy" {
		t.Fatalf("read again before the poll: %+v", r)
	}
	clock = clock.Add(3 * time.Second)
	if r := m.RouteOf("https://logline.cloud/"); r.Via != "direct" {
		t.Fatalf("after the poll: %+v", r)
	}
	if tr.transport(m.current(), false) == first {
		t.Fatal("the transport was not rebuilt")
	}

	// Without the key the rest of the setting still applies.
	_, _, err = store.Set(Change{Settings: Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.example:8080", Username: "svc"}}, Password: &pw, Version: VersionAny}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	nokey := &Manager{Getenv: func(string) string { return "" }}
	if err := nokey.Use(OpenStore(st, nil)); !errors.Is(err, ErrPassword) {
		t.Fatalf("no key: %v", err)
	}
	if r := nokey.RouteOf("https://logline.cloud/"); r.Via != "proxy" {
		t.Fatalf("no key route: %+v", r)
	}

	// A restore keeps the password when the URL and user match.
	without, err := store.Restore(Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://proxy.example:8080", Username: "svc"}}, "admin")
	if err != nil || without {
		t.Fatalf("restore: %v %v", err, without)
	}
	without, err = store.Restore(Settings{Proxy: Proxy{Mode: ModeManual, URL: "http://other.example:8080", Username: "svc"}}, "admin")
	if err != nil || !without {
		t.Fatalf("restore elsewhere: %v %v", err, without)
	}
}

func TestRedact(t *testing.T) {
	in := `proxyconnect tcp: dial "http://svc:hunter2@proxy.example:8080" and socks5://a:b@h:1`
	out := Redact(in)
	if strings.Contains(out, "hunter2") || strings.Contains(out, "a:b@") || !strings.Contains(out, "svc:xxxxx@proxy.example") {
		t.Fatal(out)
	}
	var e error = &url.Error{Op: "Post", URL: "https://hooks.example/services/T0/B0/SECRETPATH", Err: errors.New("dial tcp: refused")}
	if got := errText(e); strings.Contains(got, "SECRETPATH") {
		t.Fatal(got)
	}
}

func TestEnvProxyBareHost(t *testing.T) {
	m := manager(Settings{}, map[string]string{"HTTPS_PROXY": "proxy.corp.example:3128"})
	if r := m.RouteOf("https://logline.cloud/"); r.Proxy != "http://proxy.corp.example:3128" {
		t.Fatalf("%+v", r)
	}
	m = manager(Settings{}, map[string]string{"HTTP_PROXY": "http://p.example:1", "REQUEST_METHOD": "GET"})
	if r := m.RouteOf("http://logline.cloud/"); r.Via != "direct" {
		t.Fatalf("CGI: %+v", r)
	}
}
