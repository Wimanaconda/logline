// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/state"
)

// fwEnv is a server with a firewall on a files store.
type fwEnv struct {
	*testEnv
	st     state.Store
	g      *firewall.Guard
	mu     sync.Mutex
	system []string // the guard's audit events
}

func newFirewallEnv(t *testing.T) *fwEnv {
	t.Helper()
	fe := &fwEnv{}
	fe.testEnv = newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := state.OpenFiles(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		fe.st = st
		c.State = st
		fe.g = firewall.New(firewall.Options{State: st, Proxies: c.SSO.TrustedProxies, Logger: logx.Discard(),
			Audit: func(ev string, _ map[string]any) { fe.mu.Lock(); fe.system = append(fe.system, ev); fe.mu.Unlock() }})
		c.Firewall = fe.g
	})
	return fe
}

// rules writes scopes straight to the store, as another engine or the
// host's command would, and has the guard read them.
func (fe *fwEnv) rules(t *testing.T, scopes map[string]firewall.Scope) {
	t.Helper()
	_, _, err := firewall.Update(fe.st, "test", time.Now, func(s map[string]firewall.Scope) error {
		for k := range s {
			delete(s, k)
		}
		for k, v := range scopes {
			s[k] = v
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fe.g.Refresh(context.Background())
}

// direct serves one request from a peer address, signed in as the
// admin when admin is set.
func (fe *fwEnv) direct(t *testing.T, method, path, peer, body string, admin bool, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = peer
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if admin {
		u, _ := url.Parse(fe.srv.URL)
		for _, c := range fe.admin.Jar.Cookies(u) {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	fe.server.ServeHTTP(rec, req)
	return rec
}

// adminVia sends as the admin through the test server (peer 127.0.0.1)
// with headers.
func (fe *fwEnv) adminVia(t *testing.T, method, path, body string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, fe.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := fe.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out) // best effort: an empty body is a nil map
	return resp.StatusCode, out
}

func fwJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("not JSON: %s", rec.Body.String())
	}
	return out
}

func TestFirewallScopesAndRefusals(t *testing.T) {
	fe := newFirewallEnv(t)
	fe.rules(t, map[string]firewall.Scope{
		"all":    {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "198.51.100.0/24"}}},
		"ui":     {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
		"agents": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.20.0.0/16"}}},
	})
	// A browser gets a page that says why, with its own style allowed.
	rec := fe.direct(t, "GET", "/", "203.0.113.7:5000", "", false, map[string]string{"Accept": "text/html,*/*"})
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "This address, 203.0.113.7, may not open this Logline instance.") ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "style-src 'sha256-") || rec.Header().Get("X-Request-Id") == "" {
		t.Errorf("page: %d %s %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// The API, and a client that asks for JSON, get JSON.
	for _, x := range []struct{ path, accept string }{{"/api/health", ""}, {"/", "application/json"}} {
		rec = fe.direct(t, "GET", x.path, "203.0.113.7:5000", "", false, map[string]string{"Accept": x.accept})
		if b := fwJSON(t, rec); rec.Code != 403 || b["kind"] != "firewall" || b["address"] != "203.0.113.7" || b["request_id"] == nil {
			t.Errorf("%s: %d %v", x.path, rec.Code, b)
		}
	}
	// /healthz is exempt (D-FW-7), loopback always gets in (D-FW-5).
	if rec = fe.direct(t, "GET", "/healthz", "203.0.113.7:5000", "", false, nil); rec.Code != 200 {
		t.Errorf("healthz: %d", rec.Code)
	}
	if rec = fe.direct(t, "GET", "/", "127.0.0.1:5000", "", false, nil); rec.Code != 200 {
		t.Errorf("loopback: %d", rec.Code)
	}
	if rec = fe.direct(t, "GET", "/", "[::1]:5000", "", false, nil); rec.Code != 200 {
		t.Errorf("loopback v6: %d", rec.Code)
	}
	if rec = fe.direct(t, "GET", "/", "10.1.2.3:5000", "", false, nil); rec.Code != 200 {
		t.Errorf("allowed: %d", rec.Code)
	}
	// The agent API is its own scope.
	if rec = fe.direct(t, "POST", "/api/agent/v1/checkin", "10.1.2.3:5000", "{}", false, nil); rec.Code != 403 || fwJSON(t, rec)["kind"] != "firewall" {
		t.Errorf("agents from a ui address: %d %s", rec.Code, rec.Body.String())
	}
	if rec = fe.direct(t, "POST", "/api/agent/v1/checkin", "10.20.1.1:5000", "{}", false, nil); rec.Code == 403 && strings.Contains(rec.Body.String(), "firewall") {
		t.Errorf("agents from an agents address: %d %s", rec.Code, rec.Body.String())
	}
	// all's deny wins over ui's allow; a mapped address is the IPv4 one.
	if rec = fe.direct(t, "GET", "/", "[::ffff:198.51.100.4]:5000", "", false, nil); rec.Code != 403 {
		t.Errorf("all deny: %d", rec.Code)
	}

	// Behind a trusted proxy the client it forwards is judged.
	if code, body := call(t, fe.admin, fe.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":["127.0.0.1"]}`); code != 200 {
		t.Fatalf("proxies: %d %v", code, body)
	}
	fe.g.Refresh(context.Background())
	plain := &http.Client{}
	get := func(xff string) int {
		req, _ := http.NewRequest("GET", fe.srv.URL+"/api/auth/providers", nil)
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("203.0.113.7"); code != 403 {
		t.Errorf("forwarded refused client: %d", code)
	}
	if code := get("203.0.113.7, 10.1.2.3"); code != 200 {
		t.Errorf("forwarded allowed client: %d", code)
	}
	// An untrusted peer's header means nothing.
	if rec = fe.direct(t, "GET", "/", "203.0.113.7:5000", "", false, map[string]string{"X-Forwarded-For": "10.1.2.3"}); rec.Code != 403 {
		t.Errorf("untrusted header believed: %d", rec.Code)
	}
}

func TestFirewallMonitorCounts(t *testing.T) {
	fe := newFirewallEnv(t)
	fe.rules(t, map[string]firewall.Scope{"agents": {Mode: firewall.Monitor, Allow: []firewall.Entry{{Match: "10.20.0.0/16"}}}})
	for i := 0; i < 3; i++ {
		if rec := fe.direct(t, "POST", "/api/agent/v1/checkin", "203.0.113.7:5000", "{}", false, nil); rec.Code == 403 && strings.Contains(rec.Body.String(), "firewall") {
			t.Fatalf("monitor refused: %s", rec.Body.String())
		}
	}
	if c := fe.g.Counts()["agents"]; c.WouldRefuse != 3 || c.Refused != 0 {
		t.Errorf("counts: %+v", c)
	}
	code, body := call(t, fe.admin, fe.srv, "GET", "/api/firewall", "")
	counts, _ := body["counts"].(map[string]any)
	agents, _ := counts["agents"].(map[string]any)
	if code != 200 || agents["would_refuse"] != float64(3) {
		t.Errorf("GET counts: %d %v", code, body["counts"])
	}
	if st := fe.server.EngineStats(); st.Firewall["agents"].WouldRefuse != 3 {
		t.Errorf("engine stats: %+v", st.Firewall)
	}
	// The peers and the preview see the address.
	code, body = call(t, fe.admin, fe.srv, "GET", "/api/firewall/peers?scope=agents", "")
	if code != 200 || !strings.Contains(mustJSON(body["scopes"]), `"address":"203.0.113.7"`) {
		t.Errorf("peers: %d %v", code, body)
	}
	code, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/preview", `{"scopes":{"agents":{"mode":"monitor","allow":[{"match":"10.20.0.0/16"}]}}}`)
	if code != 200 || !strings.Contains(mustJSON(body["scopes"]), `"refused_count":1`) || !strings.Contains(mustJSON(body["scopes"]), `"would_change":true`) {
		t.Errorf("preview: %d %v", code, body)
	}
	code, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/check", `{"address":"203.0.113.7","scope":"agents"}`)
	if code != 200 || mustJSON(body["verdict"]) == "" || body["verdict"].(map[string]any)["action"] != "would_refuse" || body["if_enforced"].(map[string]any)["action"] != "refuse" {
		t.Errorf("check: %d %v", code, body)
	}
}

func TestFirewallSelfBlockAndTrial(t *testing.T) {
	fe := newFirewallEnv(t)
	if code, _ := call(t, fe.admin, fe.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":["127.0.0.1","192.0.2.10"]}`); code != 200 {
		t.Fatal("proxies")
	}
	fe.g.Refresh(context.Background())
	tighten := `{"version":0,"scopes":{"ui":{"mode":"enforce","allow":[{"match":"10.0.0.0/8"}]}}}`
	// The caller's own address, resolved through the proxy, would be
	// refused: the save is refused.
	code, body := fe.adminVia(t, "PUT", "/api/firewall", tighten, map[string]string{"X-Forwarded-For": "203.0.113.7"})
	if code != 409 || body["kind"] != "self_block" || !strings.Contains(body["error"].(string), "this change would block your own address 203.0.113.7") {
		t.Fatalf("self block: %d %v", code, body)
	}
	if ev := auditLines(t, fe.dir, "firewall.update"); len(ev) != 1 || ev[0].OK {
		t.Errorf("audit of the refusal: %+v", ev)
	}
	// Through a proxy the rules would refuse: refused too.
	rec := fe.direct(t, "PUT", "/api/firewall", "192.0.2.10:443", tighten, true, map[string]string{"X-Forwarded-For": "10.0.0.5"})
	if b := fwJSON(t, rec); rec.Code != 409 || b["kind"] != "self_block" || !strings.Contains(b["error"].(string), "192.0.2.10 (a trusted proxy)") {
		t.Errorf("self block through a proxy: %d %v", rec.Code, b)
	}
	if !strings.Contains(body["error"].(string), "not on the allow list of ui); add it to the ui allow list") {
		t.Errorf("a miss on ui's allow list: %v", body["error"])
	}
	// Denying your own address on all: only taking the entry out helps,
	// whatever ui allows.
	code, body = fe.adminVia(t, "PUT", "/api/firewall", `{"version":0,"scopes":{"all":{"mode":"enforce","deny":[{"match":"203.0.113.0/24"}]}}}`, map[string]string{"X-Forwarded-For": "203.0.113.7"})
	if msg, _ := body["error"].(string); code != 409 || !strings.Contains(msg, "take 203.0.113.0/24 out of the deny list of all") || strings.Contains(msg, "allow list") {
		t.Errorf("self block on all: %d %v", code, body)
	}
	// From an allowed address the change saves, as a trial.
	code, body = fe.adminVia(t, "PUT", "/api/firewall", tighten, map[string]string{"X-Forwarded-For": "10.0.0.5"})
	if code != 200 || body["trial"].(map[string]any)["state"] != "running" {
		t.Fatalf("trial: %d %v", code, body)
	}
	// In force at once: an outside address is refused now.
	if rec := fe.direct(t, "GET", "/", "203.0.113.7:5000", "", false, nil); rec.Code != 403 {
		t.Errorf("trial rules not in force: %d", rec.Code)
	}
	// A stale version is refused.
	if code, body := fe.adminVia(t, "PUT", "/api/firewall", tighten, map[string]string{"X-Forwarded-For": "10.0.0.5"}); code != 409 || body["kind"] != "stale" {
		t.Errorf("stale: %d %v", code, body)
	}
	// The confirm ends the trial; a second has nothing to end.
	if code, body := fe.adminVia(t, "POST", "/api/firewall/confirm", "", map[string]string{"X-Forwarded-For": "10.0.0.5"}); code != 200 || body["trial"].(map[string]any)["state"] != "none" {
		t.Errorf("confirm: %d %v", code, body)
	}
	if code, body := fe.adminVia(t, "POST", "/api/firewall/confirm", "", nil); code != 409 || body["kind"] != "no_trial" {
		t.Errorf("confirm again: %d %v", code, body)
	}
	for _, ev := range []string{"firewall.update", "firewall.confirm"} {
		if lines := auditLines(t, fe.dir, ev); len(lines) == 0 || !lines[len(lines)-1].OK {
			t.Errorf("audit %s: %+v", ev, lines)
		}
	}
	// Loopback always passes the self-check: the SSH tunnel's way in.
	code, body = call(t, fe.admin, fe.srv, "PUT", "/api/firewall", `{"version":2,"scopes":{"ui":{"mode":"enforce","allow":[{"match":"10.9.0.0/16"}]}}}`)
	if code != 200 {
		t.Fatalf("from loopback: %d %v", code, body)
	}
	// Unconfirmed, the trial reverts: past until the previous rules hold,
	// and the first engine to see it writes them back as the system.
	doc, ver, _ := firewall.Read(fe.st)
	doc.Trial.Until = time.Now().Add(-time.Second)
	if _, err := firewall.Write(fe.st, doc, ver); err != nil {
		t.Fatal(err)
	}
	fe.g.Refresh(context.Background())
	if rec := fe.direct(t, "GET", "/", "10.0.0.5:5000", "", false, nil); rec.Code != 200 {
		t.Errorf("previous rules not back: %d", rec.Code)
	}
	doc, _, _ = firewall.Read(fe.st)
	fe.mu.Lock()
	if doc.Trial != nil || doc.UpdatedBy != "system" || len(fe.system) != 1 || fe.system[0] != "firewall.revert" {
		t.Errorf("revert: %+v %v", doc, fe.system)
	}
	fe.mu.Unlock()
	// A bad entry is named.
	if code, body := call(t, fe.admin, fe.srv, "PUT", "/api/firewall", `{"version":4,"scopes":{"ui":{"deny":[{"match":"10.0.0.300"}]}}}`); code != 400 || !strings.Contains(body["error"].(string), "10.0.0.300") {
		t.Errorf("bad entry: %d %v", code, body)
	}
	if code, _ := call(t, fe.admin, fe.srv, "PUT", "/api/firewall", `{"scopes":{}}`); code != 400 {
		t.Errorf("without a version: %d", code)
	}
	// Settings.write only.
	viewer := fe.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, fe.srv, "GET", "/api/firewall", ""); code != 403 {
		t.Errorf("viewer: %d", code)
	}
}

// TestFirewallConfigRestore: a restore from the Configuration page that
// tightens ui goes through the same self-check and trial as a change.
func TestFirewallConfigRestore(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	var repo *confgit.Repo
	var g *firewall.Guard
	var st state.Store
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		var err error
		if st, err = state.OpenFiles(c.Root); err != nil {
			t.Fatal(err)
		}
		c.State = st
		g = firewall.New(firewall.Options{State: st, Proxies: c.SSO.TrustedProxies, Logger: logx.Discard()})
		c.Firewall = g
		if repo, err = confgit.Open(context.Background(), confgit.Options{DataDir: c.Root, State: st, Hostname: "test"}); err != nil {
			t.Fatal(err)
		}
		c.ConfGit = repo
	})
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":["127.0.0.1"]}`); code != 200 {
		t.Fatal("proxies")
	}
	g.Refresh(context.Background())
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/firewall", `{"version":0,"scopes":{"ui":{"mode":"enforce","allow":[{"match":"10.0.0.0/8"}]}}}`); code != 200 {
		t.Fatalf("put: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/firewall/confirm", ""); code != 200 {
		t.Fatal("confirm")
	}
	repo.Flush(context.Background())
	_, body := call(t, env.admin, env.srv, "GET", "/api/config/log?n=1&path=firewall.json", "")
	commits := body["commits"].([]any)
	if len(commits) == 0 {
		t.Fatalf("no commit of firewall.json: %v", body)
	}
	tight := commits[0].(map[string]any)["sha"].(string)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/firewall", `{"version":2,"scopes":{"ui":{"mode":"off"}}}`); code != 200 {
		t.Fatalf("loosen: %d %v", code, body)
	}
	repo.Flush(context.Background())

	restore := `{"ref":"` + tight + `","paths":["firewall.json"]}`
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/config/restore", strings.NewReader(restore))
	req.Header.Set(ClientHeader, "web")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	resp, err := env.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(out["error"].(string), "block your own address 203.0.113.7") {
		t.Fatalf("restore that blocks the caller: %d %v", resp.StatusCode, out)
	}
	if doc, _, _ := firewall.Read(st); doc.Scopes["ui"].ModeOf() != firewall.Off {
		t.Errorf("a refused restore changed the rules: %+v", doc.Scopes)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/config/restore", restore); code != 200 || body["firewall"] != true {
		t.Fatalf("restore: %d %v", code, body)
	}
	doc, _, _ := firewall.Read(st)
	if doc.Scopes["ui"].ModeOf() != firewall.Enforce || doc.TrialAt(time.Now()) != firewall.TrialRunning {
		t.Errorf("restored without a trial: %+v", doc)
	}
}

// pipeListener hands out the server ends of pipes, each with a remote
// address of the test's choosing.
type pipeListener struct{ conns chan net.Conn }

func (l *pipeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *pipeListener) Close() error   { return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// TestFirewallAcceptClose: a peer on all's enforced deny list is closed
// as it is accepted, before any byte of a handshake; a trusted proxy on
// the same list is not, since its clients are judged by their requests.
func TestFirewallAcceptClose(t *testing.T) {
	fe := newFirewallEnv(t)
	if code, _ := call(t, fe.admin, fe.srv, "PUT", "/api/sso/trusted-proxies", `{"trusted_proxies":["203.0.113.10"]}`); code != 200 {
		t.Fatal("proxies")
	}
	fe.rules(t, map[string]firewall.Scope{"all": {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "203.0.113.0/24"}}}})
	pl := &pipeListener{conns: make(chan net.Conn, 2)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fe.server.Serve(ctx, pl, "", "") }()
	t.Cleanup(func() { close(pl.conns); cancel(); <-done })

	deniedServer, deniedClient := net.Pipe()
	pl.conns <- addrConn{deniedServer, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4000}}
	deniedClient.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := deniedClient.Read(make([]byte, 1)); err == nil {
		t.Error("the denied peer's connection is open")
	}

	proxyServer, proxyClient := net.Pipe()
	pl.conns <- addrConn{proxyServer, &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 4000}}
	proxyClient.SetDeadline(time.Now().Add(5 * time.Second))
	go io.WriteString(proxyClient, "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 10.0.0.5\r\nConnection: close\r\n\r\n")
	reply, _ := io.ReadAll(proxyClient) // best effort: an error shows as a short reply
	if !strings.HasPrefix(string(reply), "HTTP/1.1 200") {
		t.Errorf("the trusted proxy was closed: %q", reply)
	}
}

func TestFirewallAcceptAndTLS(t *testing.T) {
	fe := newFirewallEnv(t)
	cert, _ := selfSigned(t)
	fe.server.cfg.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	fe.rules(t, map[string]firewall.Scope{"ui": {TLSMin: "1.3"}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fe.server.Serve(ctx, ln, "", "") }()
	t.Cleanup(func() { cancel(); <-done })
	dial := func(max uint16) error {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: max}) // #nosec G402 -- a test's self-signed certificate
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(tls.VersionTLS12); err == nil {
		t.Error("a TLS 1.2 handshake passed a 1.3 minimum")
	}
	if err := dial(tls.VersionTLS13); err != nil {
		t.Errorf("TLS 1.3: %v", err)
	}
	// Per handshake: back to 1.2 without a restart.
	fe.rules(t, map[string]firewall.Scope{"ui": {}})
	if err := dial(tls.VersionTLS12); err != nil {
		t.Errorf("TLS 1.2 after the minimum went back: %v", err)
	}
	if srv := fe.server.httpServer(); srv.IdleTimeout != 2*time.Minute || srv.MaxHeaderBytes != 64<<10 || srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("hardening: %v %v %v", srv.IdleTimeout, srv.MaxHeaderBytes, srv.ReadHeaderTimeout)
	}
}
