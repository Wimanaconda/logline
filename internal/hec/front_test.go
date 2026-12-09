// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// fakeVector stands in for Vector's splunk_hec source: it records what
// reaches it and answers as Vector 0.61 does with acknowledgements on.
type fakeVector struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	ackID    int
}

func (v *fakeVector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	v.mu.Lock()
	v.requests = append(v.requests, r)
	v.bodies = append(v.bodies, string(b))
	v.ackID++
	id := v.ackID
	v.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/services/collector/health":
		w.Write([]byte(`{"text":"HEC is healthy","code":17}`))
	case "/services/collector/ack":
		if r.Header.Get("X-Splunk-Request-Channel") == "" {
			w.WriteHeader(400)
			w.Write([]byte(`{"text":"Data channel is missing","code":10}`))
			return
		}
		w.Write([]byte(`{"acks":{"1":true}}`))
	case "/services/collector/event":
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"text":"Token is required","code":2}`))
			return
		}
		if r.Header.Get("X-Splunk-Request-Channel") == "" && r.URL.Query().Get("channel") == "" {
			w.WriteHeader(400)
			w.Write([]byte(`{"text":"Data channel is missing","code":10}`))
			return
		}
		w.Write([]byte(`{"text":"Success","code":0,"ackId":` + strconv.Itoa(id) + `}`))
	default:
		w.WriteHeader(404)
	}
}

func (v *fakeVector) last() (*http.Request, string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.requests[len(v.requests)-1], v.bodies[len(v.bodies)-1]
}

func newFront(t *testing.T, upstream string) (*Front, *httptest.Server) {
	t.Helper()
	f := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: func(*ingest.Input) string { return upstream }})
	in := &ingest.Input{ID: "hec", Type: ingest.InputHEC, Enabled: true, Port: 8088, Tokens: testTokens}
	srv := httptest.NewServer(f.Handler(in, upstream))
	t.Cleanup(srv.Close)
	return f, srv
}

func post(t *testing.T, url, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

const auth = "Splunk 0123abcd-4567-89ef-0123-456789abcdef"

// testTokens is the input's one token, the one auth carries.
var testTokens = []ingest.HECToken{{Name: "default", Enabled: true, Secret: strings.TrimPrefix(auth, "Splunk ")}}

func TestEventForwarded(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	_, srv := newFront(t, strings.TrimPrefix(up.URL, "http://"))

	// A client with its own channel sees Vector's answer, ack id included.
	resp, body := post(t, srv.URL+"/services/collector/event", `{"event":"hello","sourcetype":"x"}`, map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "ch-1", "Content-Type": "application/json"})
	if resp.StatusCode != 200 || !strings.Contains(body, `"ackId":1`) {
		t.Errorf("with a channel: %d %s", resp.StatusCode, body)
	}
	r, got := v.last()
	if got != `{"event":"hello","sourcetype":"x"}` || r.Header.Get("Authorization") != auth || r.Header.Get("X-Splunk-Request-Channel") != "ch-1" || r.URL.Path != "/services/collector/event" {
		t.Errorf("forwarded as %s %s %q, channel %q", r.URL.Path, r.Header.Get("Authorization"), got, r.Header.Get("X-Splunk-Request-Channel"))
	}
	// A client without one gets the front's channel and no ack id.
	resp, body = post(t, srv.URL+"/services/collector", `{"event":"plain"}`, map[string]string{"Authorization": auth})
	if resp.StatusCode != 200 || body != success {
		t.Errorf("without a channel: %d %q", resp.StatusCode, body)
	}
	r, _ = v.last()
	if r.Header.Get("X-Splunk-Request-Channel") == "" {
		t.Error("the front lent no channel")
	}
	// A channel in the query string counts as the client's.
	resp, body = post(t, srv.URL+"/services/collector/event/1.0?channel=q-1", `{"event":"q"}`, map[string]string{"Authorization": auth})
	if resp.StatusCode != 200 || !strings.Contains(body, "ackId") {
		t.Errorf("query channel: %d %s", resp.StatusCode, body)
	}
	// Vector's refusals pass through.
	resp, body = post(t, srv.URL+"/services/collector/event", `{"event":"x"}`, nil)
	if resp.StatusCode != 401 || !strings.Contains(body, "Token is required") {
		t.Errorf("no token: %d %s", resp.StatusCode, body)
	}
	// Only POST.
	if resp, err := http.Get(srv.URL + "/services/collector/event"); err != nil || resp.StatusCode != 405 {
		t.Errorf("GET event: %v %v", resp, err)
	}
	if resp, err := http.Get(srv.URL + "/nothing"); err != nil || resp.StatusCode != 404 {
		t.Errorf("unknown path: %v %v", resp, err)
	}
}

func TestRawRebuilt(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	_, srv := newFront(t, strings.TrimPrefix(up.URL, "http://"))

	resp, body := post(t, srv.URL+"/services/collector/raw?sourcetype=nginx:access&host=web-01&source=/var/log/x&index=web&time=1700000000.5&channel=c1",
		"line one\r\n\nline two\n", map[string]string{"Authorization": auth, "Content-Type": "text/plain"})
	if resp.StatusCode != 200 || !strings.Contains(body, "ackId") {
		t.Fatalf("raw: %d %s", resp.StatusCode, body)
	}
	r, got := v.last()
	if r.URL.Path != "/services/collector/event" || r.URL.RawQuery != "channel=c1" || r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("forwarded to %s?%s as %s", r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 2 {
		t.Fatalf("events = %d:\n%s", len(lines), got)
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"event": "line one", "sourcetype": "nginx:access", "host": "web-01", "source": "/var/log/x", "index": "web", "time": 1700000000.5} {
		if ev[k] != want {
			t.Errorf("%s = %v, want %v", k, ev[k], want)
		}
	}
	if !strings.Contains(lines[1], `"event":"line two"`) {
		t.Errorf("second event: %s", lines[1])
	}
	// Without parameters only the event is set, so the token's defaults apply.
	post(t, srv.URL+"/services/collector/raw", "bare", map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "c"})
	if _, got := v.last(); strings.TrimSpace(got) != `{"event":"bare"}` {
		t.Errorf("bare raw = %s", got)
	}
	// gzip is unpacked here, since the body is rebuilt.
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write([]byte("zipped one\nzipped two\n"))
	zw.Close()
	resp, body = post(t, srv.URL+"/services/collector/raw/1.0?sourcetype=z", zb.String(), map[string]string{"Authorization": auth, "Content-Encoding": "gzip"})
	if resp.StatusCode != 200 {
		t.Fatalf("gzip raw: %d %s", resp.StatusCode, body)
	}
	r, got = v.last()
	if r.Header.Get("Content-Encoding") != "" || strings.Count(got, `"sourcetype":"z"`) != 2 || !strings.Contains(got, "zipped two") {
		t.Errorf("gzip raw forwarded with encoding %q as %s", r.Header.Get("Content-Encoding"), got)
	}
	// An empty body and a bad time are refused before anything is forwarded.
	if resp, body := post(t, srv.URL+"/services/collector/raw", "\n\n", map[string]string{"Authorization": auth}); resp.StatusCode != 400 || !strings.Contains(body, "No data") {
		t.Errorf("empty raw: %d %s", resp.StatusCode, body)
	}
	if resp, body := post(t, srv.URL+"/services/collector/raw?time=yesterday", "x", map[string]string{"Authorization": auth}); resp.StatusCode != 400 || !strings.Contains(body, "Invalid timestamp") {
		t.Errorf("bad time: %d %s", resp.StatusCode, body)
	}
}

func TestAckAndHealth(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	_, srv := newFront(t, strings.TrimPrefix(up.URL, "http://"))

	resp, body := post(t, srv.URL+"/services/collector/ack", `{"acks":[1]}`, map[string]string{"Authorization": auth, "X-Splunk-Request-Channel": "ch-1", "Content-Type": "application/json"})
	if resp.StatusCode != 200 || body != `{"acks":{"1":true}}` {
		t.Errorf("ack: %d %s", resp.StatusCode, body)
	}
	// No channel on /ack is Vector's error, not a lent channel: the
	// front's channel would never hold the client's ids.
	resp, body = post(t, srv.URL+"/services/collector/ack", `{"acks":[1]}`, map[string]string{"Authorization": auth, "Content-Type": "application/json"})
	if resp.StatusCode != 400 || !strings.Contains(body, "Data channel is missing") {
		t.Errorf("ack without channel: %d %s", resp.StatusCode, body)
	}
	resp, err := http.Get(srv.URL + "/services/collector/health/1.0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "HEC is healthy") {
		t.Errorf("health: %d %s", resp.StatusCode, b)
	}
	// Vector gone: 503, Splunk's "busy" shape, for health and events alike.
	up.Close()
	resp, err = http.Get(srv.URL + "/services/collector/health")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || !strings.Contains(string(b), `"code":9`) {
		t.Errorf("health with Vector down: %d %s", resp.StatusCode, b)
	}
	if resp, body := post(t, srv.URL+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": auth}); resp.StatusCode != 503 || !strings.Contains(body, "Server is busy") {
		t.Errorf("event with Vector down: %d %s", resp.StatusCode, body)
	}
}

// testListens is the front's Listen in tests: each address the front
// asks for gets a listener on a port the system picks, so no test picks
// a free port, lets go of it, and loses it to another process before
// the front binds it. An address marked busy answers as a port in use.
type testListens struct {
	mu   sync.Mutex
	busy map[string]bool
	last map[string]*trackedListener // by the address asked for
	// mem hands out listeners that bind nothing, for a test that only
	// asks whether the front closed them.
	mem bool
}

// memListener accepts nothing until it is closed.
type memListener struct {
	done chan struct{}
	once sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	<-l.done
	return nil, net.ErrClosed
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// trackedListener says whether the front closed it.
type trackedListener struct {
	net.Listener
	closed atomic.Bool
}

func (l *trackedListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

func newTestListens() *testListens {
	return &testListens{busy: map[string]bool{}, last: map[string]*trackedListener{}}
}

func (s *testListens) listen(network, addr string) (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[addr] {
		return nil, &net.OpError{Op: "listen", Net: network, Err: errors.New("address already in use")}
	}
	var ln net.Listener = &memListener{done: make(chan struct{})}
	if !s.mem {
		var err error
		if ln, err = net.Listen(network, "127.0.0.1:0"); err != nil {
			return nil, err
		}
	}
	tl := &trackedListener{Listener: ln}
	s.last[addr] = tl
	return tl, nil
}

func (s *testListens) setBusy(addr string, busy bool) {
	s.mu.Lock()
	s.busy[addr] = busy
	s.mu.Unlock()
}

// of is the latest listener handed out for addr.
func (s *testListens) of(t *testing.T, addr string) *trackedListener {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.last[addr]
	if l == nil {
		t.Fatalf("no listener for %s", addr)
	}
	return l
}

// The inputs' ports in these tests are only names: testListens binds
// ports the system picks.
const (
	testPort1, testPort2 = 18001, 18002
	testAddr1, testAddr2 = "127.0.0.1:18001", "127.0.0.1:18002"
)

// TestReconcile checks that listeners follow the inputs: opened for an
// enabled HEC input, kept while unchanged, restarted on a change,
// closed when the input goes or is disabled, and a bind failure named.
func TestReconcile(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	ls := newTestListens()
	f := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: func(*ingest.Input) string { return strings.TrimPrefix(up.URL, "http://") }, Listen: ls.listen})
	defer f.Close()
	inputs := []ingest.Input{
		{ID: "hec", Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: testPort1, Tokens: testTokens},
		{ID: "off", Type: ingest.InputHEC, Enabled: false, Bind: "127.0.0.1", Port: testPort2},
		{ID: "tcp", Type: ingest.InputTCP, Enabled: true, Bind: "127.0.0.1", Port: testPort2},
	}
	f.Reconcile(inputs)
	if got := f.Listening(); len(got) != 1 || got[0] != "hec" {
		t.Fatalf("listening = %v", got)
	}
	url := "http://" + ls.of(t, testAddr1).Addr().String()
	if resp, body := post(t, url+"/services/collector/event", `{"event":"x"}`, map[string]string{"Authorization": auth}); resp.StatusCode != 200 || body != success {
		t.Errorf("through the listener: %d %s", resp.StatusCode, body)
	}
	// Unchanged: the same server stays.
	before := f.listeners["hec"].srv
	f.Reconcile(inputs)
	if f.listeners["hec"].srv != before {
		t.Error("an unchanged input was restarted")
	}
	// A port in use is reported, and retried once it is free.
	ls.setBusy(testAddr2, true)
	inputs[1].Enabled = true
	inputs[2].Enabled = false
	f.Reconcile(inputs)
	if e := f.Error("off"); e == "" {
		t.Error("no error for the port in use")
	}
	ls.setBusy(testAddr2, false)
	f.Reconcile(inputs)
	if e := f.Error("off"); e != "" || len(f.Listening()) != 2 {
		t.Errorf("after the port freed: %q, %v", e, f.Listening())
	}
	// TLS without a certificate is refused with the sentence.
	inputs[0].TLS = true
	f.Reconcile(inputs)
	if e := f.Error("hec"); !strings.Contains(e, "no certificate") {
		t.Errorf("tls without certificate: %q", e)
	}
	// Gone: closed, and the port answers no more.
	off := ls.of(t, testAddr2)
	f.Reconcile(inputs[2:])
	if got := f.Listening(); len(got) != 0 {
		t.Errorf("after removal: %v", got)
	}
	if !off.closed.Load() {
		t.Error("the removed input's listener is still open")
	} else if _, err := off.Listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the removed input's listener still accepts: %v", err)
	}
	if f.Error("hec") != "" {
		t.Error("a removed input kept its error")
	}
}

// An input stopped right after it was started gives its port back before
// Reconcile returns: the next listener on the same port (a changed input,
// another process) must not find the address in use.
// The port is given back when the listener is closed, so the test asks
// whether it was by the time Reconcile returned: a server stopped before
// its Serve goroutine ran has not closed it itself.
func TestStopFreesThePortAtOnce(t *testing.T) {
	ls := newTestListens()
	ls.mem = true // 200 rounds: no socket for each
	f := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: func(*ingest.Input) string { return "127.0.0.1:1" }, Listen: ls.listen})
	defer f.Close()
	in := []ingest.Input{{ID: "hec", Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: testPort1}}
	for i := 0; i < 200; i++ {
		f.Reconcile(in)
		if e := f.Error("hec"); e != "" {
			t.Fatalf("round %d: not listening: %s", i, e)
		}
		l := ls.of(t, testAddr1)
		f.Reconcile(nil)
		if !l.closed.Load() {
			t.Fatalf("round %d: the port is still held after the input was removed", i)
		}
	}
}
