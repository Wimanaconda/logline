// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package hec is the engine's HTTP Event Collector listener. Vector's
// splunk_hec source does the parsing and the tokens, but it ignores the
// query parameters Splunk accepts on /services/collector/raw, requires a
// channel on every request once acknowledgements are on, and keeps the
// token logic out of the engine's reach; so the engine listens on the
// input's port itself (with TLS when the input asks for it) and forwards
// each request to Vector's source on loopback (Input.HECUpstream), as
// DESIGN.md section 3 wants:
//
//   - /services/collector/event (and /1.0, and /services/collector):
//     forwarded as it is, unless a batch's events would take fields from
//     the one before them (carry.go); a client without a channel gets one
//     from the front and never sees an ack id.
//   - /services/collector/raw (and /1.0): the body is split into lines,
//     one event each, and the host, source, sourcetype, index and time
//     query parameters are applied to every one, then sent to Vector as
//     /event JSON, so they are honored as Splunk honors them.
//   - /services/collector/ack: forwarded; Vector answers for the channel.
//   - /services/collector/health (and /1.0): Vector's answer, or 503 when
//     it does not answer.
//
// The firewall's input:<id> scope holds here (docs/FIREWALL.md): a peer
// on an enforced deny list is closed as it connects, before TLS; every
// request's client, resolved through the trusted proxies as the main
// listener resolves it (D-FW-8), is checked and a refusal is a 403 in
// the collector's shape; past the scope's connection limit a client is
// answered 503 "Server is busy" (code 9), which senders retry (D-FW-9);
// and the scope's TLS minimum sets the listener's, restarting it when
// it changes.
//
// Acknowledgements are Vector's own, end to end to the ClickHouse sink's
// buffer (ingest.Render turns them on), so an ack id answers true once
// the events are on disk in Vector's buffer, not merely received.
package hec

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// Options configure the front.
type Options struct {
	Logger *slog.Logger
	// CertFile and KeyFile are the engine's certificate, used by the
	// listeners of inputs with TLS; empty refuses such an input.
	CertFile, KeyFile string
	// Load returns the inputs; the front listens for the enabled HEC ones
	// (Reconcile, Run).
	Load func() ([]ingest.Input, error)
	// Upstream overrides where an input's requests go (tests); the default
	// is Input.HECUpstream.
	Upstream func(in *ingest.Input) string
	// Client sends the forwarded requests; nil is a client with a timeout.
	Client *http.Client
	// Listen opens an input's listener; nil is net.Listen. Tests hand
	// out listeners of their own, so no port is picked and then lost.
	Listen func(network, addr string) (net.Listener, error)
	// Firewall holds each input's connections and requests to its
	// input:<id> scope; nil lets everyone in.
	Firewall *firewall.Guard
	// MemBudget is how many bytes of request bodies the front holds at
	// once across its inputs (membudget.go); 0 is DefaultMemBudget.
	MemBudget int64
	// ReadTimeout bounds reading one request, body included; 0 is
	// readTimeout.
	ReadTimeout time.Duration
	// Halt says resource protection holds new events back now, and why
	// (internal/guard): events and raw requests are answered 503 "Server
	// is busy" with Retry-After, which senders retry, so they keep their
	// events; nil never halts.
	Halt func() (bool, string)
	// HaltRetry is the Retry-After of a halted answer, in seconds; 0 is
	// 30.
	HaltRetry int
}

// Front holds one listener per enabled HEC input.
type Front struct {
	o         Options
	channel   string // the front's own channel, for clients that send none
	mu        sync.Mutex
	listeners map[string]*listener
	errs      map[string]string // input id -> why it is not listening
	logged    map[string]string // input id -> the last error logged
	closed    bool

	// tokens holds, per input, the tokens Vector takes from it (tokens.go),
	// so a request with none of them is refused before its body is read.
	tmu    sync.RWMutex
	tokens map[string][]tokenSum

	// mem is the budget of request bytes held at once (membudget.go).
	mem *memBudget
}

type listener struct {
	key  string
	srv  *http.Server
	ln   net.Listener
	addr string
}

const (
	maxRawBody   = 32 << 20 // Splunk's default is far larger; this is one request
	maxReply     = 1 << 20
	upstreamWait = 30 * time.Second
	// idleTimeout and maxHeaderBytes bound slow and oversized clients
	// with no setting (D-FW-10); no sender comes near them. readTimeout
	// bounds reading a whole request (#413): a body of the largest size
	// arrives in it at under 5 Mbit/s, and the answer, which waits on
	// Vector, is not part of it.
	readTimeout    = 60 * time.Second
	idleTimeout    = 2 * time.Minute
	maxHeaderBytes = 64 << 10
)

// New makes a front; nothing listens until Reconcile or Run.
func New(o Options) *Front {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Upstream == nil {
		o.Upstream = func(in *ingest.Input) string { return in.HECUpstream() }
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: upstreamWait, Transport: egress.Direct()} // Vector on this host: never proxied (D-PX-8)
	}
	if o.Listen == nil {
		o.Listen = net.Listen
	}
	if o.MemBudget <= 0 {
		o.MemBudget = DefaultMemBudget()
	}
	if o.ReadTimeout <= 0 {
		o.ReadTimeout = readTimeout
	}
	var b [16]byte
	rand.Read(b[:]) // cannot fail: crypto/rand panics rather than return short
	return &Front{o: o, channel: hex.EncodeToString(b[:]), listeners: map[string]*listener{}, errs: map[string]string{}, logged: map[string]string{}, tokens: map[string][]tokenSum{}, mem: newMemBudget(o.MemBudget)}
}

// Run reconciles from Load now and every interval, so an apply from the
// command line is picked up too, and closes every listener when ctx ends.
func (f *Front) Run(ctx context.Context, every time.Duration) {
	f.Refresh()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			f.Close()
			return
		case <-t.C:
			f.Refresh()
		}
	}
}

// Refresh reconciles with the inputs Load returns.
func (f *Front) Refresh() {
	if f.o.Load == nil {
		return
	}
	inputs, err := f.o.Load()
	if err != nil {
		f.o.Logger.Warn("hec front: reading the inputs", "err", err)
		return
	}
	f.Reconcile(inputs)
}

// Reconcile starts a listener for every enabled HEC input, restarts one
// whose address, TLS or certificate changed, and stops the rest. A bind
// that fails is recorded (Error) and retried on the next call.
func (f *Front) Reconcile(inputs []ingest.Input) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	want := map[string]bool{}
	for i := range inputs {
		in := &inputs[i]
		if in.Type != ingest.InputHEC || !in.Enabled {
			continue
		}
		want[in.ID] = true
		f.setTokens(in) // a token change keeps the listener
		addr := in.Bind
		if addr == "" {
			addr = "0.0.0.0"
		}
		addr = net.JoinHostPort(addr, strconv.Itoa(in.Port))
		upstream := f.o.Upstream(in)
		key := fmt.Sprintf("%s|%v|%s|%s|%s", addr, in.TLS, upstream, f.certStamp(in.TLS), f.tlsMin(in))
		if l, ok := f.listeners[in.ID]; ok {
			if l.key == key {
				continue
			}
			f.stop(in.ID, l)
		}
		if err := f.start(in, addr, upstream, key); err != nil {
			f.errs[in.ID] = err.Error()
			if f.logged[in.ID] != err.Error() {
				f.o.Logger.Warn("hec front: not listening", "input", in.ID, "addr", addr, "err", err)
				f.logged[in.ID] = err.Error()
			}
			continue
		}
		delete(f.errs, in.ID)
		delete(f.logged, in.ID)
	}
	for id, l := range f.listeners {
		if !want[id] {
			f.stop(id, l)
		}
	}
	for id := range f.errs {
		if !want[id] {
			delete(f.errs, id)
			delete(f.logged, id)
		}
	}
	f.keepTokens(want)
}

// tlsMin is the TLS minimum the firewall sets for a TLS input, part of
// the listener's key so a change restarts it; "" without TLS.
func (f *Front) tlsMin(in *ingest.Input) string {
	if !in.TLS {
		return ""
	}
	if f.o.Firewall == nil {
		return firewall.TLS12
	}
	return f.o.Firewall.TLSMin(firewall.InputPrefix + in.ID)
}

// certStamp changes when the certificate files do, so a reissued
// certificate restarts the TLS listeners on the next reconcile.
func (f *Front) certStamp(tlsOn bool) string {
	if !tlsOn {
		return ""
	}
	var parts []string
	for _, p := range []string{f.o.CertFile, f.o.KeyFile} {
		if st, err := os.Stat(p); err == nil {
			parts = append(parts, st.ModTime().UTC().Format(time.RFC3339Nano))
		}
	}
	return strings.Join(parts, ",")
}

func (f *Front) start(in *ingest.Input, addr, upstream, key string) error {
	ln, err := f.o.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// Under TLS: a denied peer never costs a handshake (D-FW-6), and the
	// connection limit counts connections, not handshakes.
	ln = f.o.Firewall.Listener(ln, firewall.InputPrefix+in.ID)
	if in.TLS {
		if f.o.CertFile == "" || f.o.KeyFile == "" {
			ln.Close()
			return errors.New("TLS asked for, but the engine has no certificate (LOGLINE_TLS_CERT and LOGLINE_TLS_KEY)")
		}
		cert, err := tls.LoadX509KeyPair(f.o.CertFile, f.o.KeyFile)
		if err != nil {
			ln.Close()
			return fmt.Errorf("certificate: %w", err)
		}
		minVersion := uint16(tls.VersionTLS12)
		if f.tlsMin(in) == firewall.TLS13 {
			minVersion = tls.VersionTLS13
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minVersion})
	}
	srv := &http.Server{
		Handler:           f.Handler(in, upstream),
		ReadHeaderTimeout: min(10*time.Second, f.o.ReadTimeout),
		ReadTimeout:       f.o.ReadTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ConnContext:       firewall.ConnContext,
		ErrorLog:          slog.NewLogLogger(f.o.Logger.Handler(), slog.LevelDebug),
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			f.o.Logger.Warn("hec front: listener ended", "input", in.ID, "addr", addr, "err", err)
		}
	}()
	f.listeners[in.ID] = &listener{key: key, srv: srv, ln: ln, addr: addr}
	f.o.Logger.Info("hec front: listening", "input", in.ID, "addr", addr, "tls", in.TLS, "upstream", upstream)
	return nil
}

func (f *Front) stop(id string, l *listener) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := l.srv.Shutdown(ctx); err != nil {
		l.srv.Close() // best effort: a request still running after the grace period is cut
	}
	// Shutdown closes the listeners Serve has taken. A server stopped
	// before its Serve goroutine ran has taken none, and would hold the
	// port until that goroutine is scheduled: a changed input starting on
	// the same port would then find the address in use.
	l.ln.Close() // best effort: already closed by Shutdown in the usual case
	delete(f.listeners, id)
	f.o.Logger.Info("hec front: stopped", "input", id, "addr", l.addr)
}

// Close stops every listener.
func (f *Front) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for id, l := range f.listeners {
		f.stop(id, l)
	}
}

// Error says why an input's listener is not up, "" when it is or when
// the input has none.
func (f *Front) Error(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.errs[id]
}

// Listening lists the inputs with a listener up, sorted.
func (f *Front) Listening() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.listeners))
	for id := range f.listeners {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Handler serves the collector endpoints for one input, forwarding to
// upstream, Vector's splunk_hec source.
func (f *Front) Handler(in *ingest.Input, upstream string) http.Handler {
	h := &handler{f: f, input: in.ID, upstream: upstream}
	f.setTokens(in)
	mux := http.NewServeMux()
	mux.HandleFunc("/services/collector/health", h.health)
	mux.HandleFunc("/services/collector/health/1.0", h.health)
	mux.HandleFunc("/services/collector/ack", h.ack)
	mux.HandleFunc("/services/collector/raw", h.raw)
	mux.HandleFunc("/services/collector/raw/1.0", h.raw)
	mux.HandleFunc("/services/collector/event", h.event)
	mux.HandleFunc("/services/collector/event/1.0", h.event)
	mux.HandleFunc("/services/collector", h.event)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusNotFound, "Not found", 404)
	})
	return f.guard(firewall.InputPrefix+in.ID, mux)
}

// guard holds every request to the input's scope: a connection past
// the limit is answered busy and closed, and a client the rules refuse
// gets a 403.
func (f *Front) guard(scope string, next http.Handler) http.Handler {
	g := f.o.Firewall
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if firewall.BusyRequest(r.Context()) {
			w.Header().Set("Connection", "close")
			reply(w, http.StatusServiceUnavailable, "Server is busy", 9)
			return
		}
		client, forwarded := g.Client(firewall.AddrOf(r.RemoteAddr), r.Header)
		if v := g.Check(scope, client, forwarded); v.Action == firewall.Refuse {
			reply(w, http.StatusForbidden, "Address not allowed", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type handler struct {
	f        *Front
	input    string
	upstream string
}

// reply writes Splunk's answer shape.
func reply(w http.ResponseWriter, status int, text string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"text": text, "code": code}) // best effort: the client went away if this fails
}

const success = `{"text":"Success","code":0}` + "\n"

// channel is the client's channel, from the header or the query string,
// in Splunk's order of precedence.
func channel(r *http.Request) string {
	if c := r.Header.Get("X-Splunk-Request-Channel"); c != "" {
		return c
	}
	return r.URL.Query().Get("channel")
}

// forward sends body to the upstream path with the client's token,
// content headers and channel (the front's own when the client has none
// and lend is set), and relays Vector's answer. A client without a
// channel is not told the ack id, which it could not query.
func (h *handler) forward(w http.ResponseWriter, r *http.Request, path, rawQuery string, body io.Reader, length int64, contentType string, lend bool) {
	url := "http://" + h.upstream + path
	if rawQuery != "" {
		url += "?" + rawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, url, body) // #nosec G704 -- upstream is this host's Vector, from the configuration, never the request
	if err != nil {
		reply(w, http.StatusBadRequest, "Invalid data format", 6)
		return
	}
	req.ContentLength = length
	for _, k := range []string{"Authorization", "Content-Encoding", "X-Splunk-Request-Channel"} {
		if v := r.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	} else if v := r.Header.Get("Content-Type"); v != "" {
		req.Header.Set("Content-Type", v)
	}
	own := false
	if lend && channel(r) == "" {
		req.Header.Set("X-Splunk-Request-Channel", h.f.channel)
		own = true
	}
	resp, err := h.f.o.Client.Do(req) // #nosec G704 -- upstream is this host's Vector, from the configuration, never the request
	if err != nil {
		h.f.upstreamDown(h.input, err)
		reply(w, http.StatusServiceUnavailable, "Server is busy", 9)
		return
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		reply(w, http.StatusBadGateway, "Server is busy", 9)
		return
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	if own && resp.StatusCode == http.StatusOK {
		io.WriteString(w, success) // best effort: the client's connection
		return
	}
	w.Write(answer) // best effort: likewise
}

// halted answers a request while resource protection holds new events
// back: 503 "Server is busy" (code 9, which senders retry) with
// Retry-After and the reason, before the body is read. The reason names
// the host's filesystems and how full they are, so it goes only to a
// sender whose token was accepted (reason true), not to the health
// endpoint, which anyone who reaches the port may ask.
func (h *handler) halted(w http.ResponseWriter, reason bool) bool {
	if h.f.o.Halt == nil {
		return false
	}
	on, why := h.f.o.Halt()
	if !on {
		return false
	}
	if !reason {
		why = ""
	}
	retry := h.f.o.HaltRetry
	if retry <= 0 {
		retry = 30
	}
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	text := "Server is busy: ingestion is halted"
	if why != "" {
		text += " (" + why + ")"
	}
	reply(w, http.StatusServiceUnavailable, text+"; send again later", 9)
	return true
}

func (h *handler) event(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		reply(w, http.StatusMethodNotAllowed, "Method Not Allowed", 405)
		return
	}
	if !h.admit(w, r) {
		return
	}
	if h.halted(w, true) {
		return
	}
	l := h.f.mem.lease()
	defer l.release()
	body, err := io.ReadAll(l.reader(http.MaxBytesReader(w, r.Body, maxRawBody)))
	if errors.Is(err, errNoRoom) {
		noRoom(w, l)
		return
	}
	if err != nil {
		reply(w, http.StatusRequestEntityTooLarge, "Invalid data format", 6)
		return
	}
	// Each event on its own (carry.go): a batch whose events leave out
	// what an earlier one set goes on rewritten, and uncompressed.
	plain := body
	enc := strings.ToLower(r.Header.Get("Content-Encoding"))
	if enc == "gzip" || enc == "x-gzip" {
		plain = nil
		if gz, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			plain, err = io.ReadAll(l.reader(io.LimitReader(gz, maxRawBody+1)))
			gz.Close() // best effort: read to the end already
			if errors.Is(err, errNoRoom) {
				noRoom(w, l)
				return
			}
			if err != nil || len(plain) > maxRawBody {
				plain = nil
			}
		}
	} else if enc != "" {
		plain = nil
	}
	if plain != nil {
		if out, changed, err := carryFree(plain, time.Now()); err == nil && changed {
			if !l.grow(len(out)) {
				noRoom(w, l)
				return
			}
			r.Header.Del("Content-Encoding")
			h.forward(w, r, "/services/collector/event", r.URL.RawQuery, bytes.NewReader(out), int64(len(out)), "", true)
			return
		}
	}
	h.forward(w, r, "/services/collector/event", r.URL.RawQuery, bytes.NewReader(body), int64(len(body)), "", true)
}

func (h *handler) ack(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		reply(w, http.StatusMethodNotAllowed, "Method Not Allowed", 405)
		return
	}
	h.forward(w, r, "/services/collector/ack", r.URL.RawQuery, http.MaxBytesReader(w, r.Body, maxReply), r.ContentLength, "", false)
}

// rawEvent is one line of a /raw body as an /event object: the query
// parameters as Splunk reads them, on every line.
type rawEvent struct {
	Event      string          `json:"event"`
	Host       string          `json:"host,omitempty"`
	Source     string          `json:"source,omitempty"`
	Sourcetype string          `json:"sourcetype,omitempty"`
	Index      string          `json:"index,omitempty"`
	Time       json.RawMessage `json:"time,omitempty"`
}

// raw turns a /raw request into /event JSON: one event per line, with
// the host, source, sourcetype, index and time query parameters.
func (h *handler) raw(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		reply(w, http.StatusMethodNotAllowed, "Method Not Allowed", 405)
		return
	}
	// The token first: nothing is read or unpacked for a sender Vector
	// would refuse.
	if !h.admit(w, r) {
		return
	}
	if h.halted(w, true) {
		return
	}
	l := h.f.mem.lease()
	defer l.release()
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxRawBody)
	if enc := strings.ToLower(r.Header.Get("Content-Encoding")); enc == "gzip" || enc == "x-gzip" {
		gz, err := gzip.NewReader(body)
		if err != nil {
			reply(w, http.StatusBadRequest, "Invalid data format", 6)
			return
		}
		defer gz.Close()
		// The unpacked body has the same cap as a plain one: a small
		// body that unpacks to gigabytes stops at the cap.
		body = io.LimitReader(gz, maxRawBody+1)
	} else if enc != "" {
		reply(w, http.StatusBadRequest, "Invalid data format", 6)
		return
	}
	// What is held is what is read (the packed body streams through the
	// reader), then the events built from it.
	data, err := io.ReadAll(l.reader(body))
	if errors.Is(err, errNoRoom) {
		noRoom(w, l)
		return
	}
	if err != nil || len(data) > maxRawBody {
		reply(w, http.StatusRequestEntityTooLarge, "Invalid data format", 6)
		return
	}
	q := r.URL.Query()
	proto := rawEvent{Host: q.Get("host"), Source: q.Get("source"), Sourcetype: q.Get("sourcetype"), Index: q.Get("index")}
	if t := q.Get("time"); t != "" {
		if _, err := strconv.ParseFloat(t, 64); err == nil {
			proto.Time = json.RawMessage(t)
		} else {
			reply(w, http.StatusBadRequest, "Invalid timestamp", 12)
			return
		}
	}
	var out bytes.Buffer
	n := 0
	// Line by line over the body as read: only each line's text is
	// copied, never the whole body again.
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		ev := proto
		ev.Event = string(line)
		b, _ := json.Marshal(ev) // cannot fail: strings and a checked number
		if !l.grow(len(b) + 1) {
			noRoom(w, l)
			return
		}
		out.Write(b)
		out.WriteByte('\n')
		n++
	}
	if n == 0 {
		reply(w, http.StatusBadRequest, "No data", 5)
		return
	}
	// The channel travels in the header; the rest of the query was
	// applied to the events and must not reach Vector's /event.
	query := ""
	if c := q.Get("channel"); c != "" && r.Header.Get("X-Splunk-Request-Channel") == "" {
		query = "channel=" + c
	}
	r.Header.Del("Content-Encoding")
	h.forward(w, r, "/services/collector/event", query, &out, int64(out.Len()), "application/json", true)
}

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	if h.halted(w, false) {
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+h.upstream+"/services/collector/health", nil)
	if err != nil {
		reply(w, http.StatusInternalServerError, "Server is busy", 9)
		return
	}
	resp, err := h.f.o.Client.Do(req)
	if err != nil {
		h.f.upstreamDown(h.input, err)
		reply(w, http.StatusServiceUnavailable, "Server is busy", 9)
		return
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply)) // best effort: a short answer is relayed as it came
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	w.Write(answer) // best effort: the client's connection
}

// upstreamDown logs that Vector did not answer, once per input per
// minute, so a client retry loop does not fill the log.
func (f *Front) upstreamDown(input string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := "down:" + input
	now := time.Now().Format(time.RFC3339)
	if last, ok := f.logged[key]; ok {
		if t, perr := time.Parse(time.RFC3339, last); perr == nil && time.Since(t) < time.Minute {
			return
		}
	}
	f.logged[key] = now
	f.o.Logger.Warn("hec front: Vector did not answer; clients get 503", "input", input, "err", err)
}
