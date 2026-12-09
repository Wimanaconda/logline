// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

func TestPipelineCommitsOnAck(t *testing.T) {
	var calls atomic.Int64
	rec := &recorder{fail: func(evs []agent.Event) error {
		if calls.Add(1) <= 2 {
			return &SendError{Status: 503, Kind: "busy", RetryAfter: 0}
		}
		return nil
	}}
	gov := NewGovernor(400, 256)
	p := NewPipeline(quiet, rec, gov, agent.Settings{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)
	c := &commitLog{}
	for i := 0; i < 5; i++ {
		if err := p.Emit(ctx, item{ev: agent.Event{Raw: "e"}, c: c, source: "s", pos: i}); err != nil {
			t.Fatal(err)
		}
	}
	// Two refusals with backoff, then the batch goes and its last
	// position is committed, once.
	waitFor(t, "commit", func() bool { return c.get() != nil })
	if got := c.get(); len(got) != 1 || got[0] != 4 || len(rec.raws()) != 5 {
		t.Errorf("commits %v, sent %d", got, len(rec.raws()))
	}
}

type commitLog struct {
	mu  sync.Mutex
	pos []any
}

func (c *commitLog) Commit(source string, pos any) {
	c.mu.Lock()
	c.pos = append(c.pos, pos)
	c.mu.Unlock()
}

func (c *commitLog) get() []any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]any(nil), c.pos...)
}

func TestPipelineSplitsAndGivesUp(t *testing.T) {
	// The engine refuses any batch with the event "bad": the batch is
	// split until the bad one is alone, which is given up after three
	// tries; the rest goes.
	rec := &recorder{fail: func(evs []agent.Event) error {
		for _, e := range evs {
			if e.Raw == "bad" {
				return &SendError{Status: 400, Kind: "invalid"}
			}
		}
		return nil
	}}
	p := NewPipeline(quiet, rec, NewGovernor(400, 256), agent.Settings{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ok := p.deliver(ctx, []item{{ev: agent.Event{Raw: "a"}}, {ev: agent.Event{Raw: "bad"}}, {ev: agent.Event{Raw: "b"}}, {ev: agent.Event{Raw: "c"}}})
	_, _, _, _, dropped, _ := p.Counters()
	if !ok || strings.Join(sortedCopy(rec.raws()), ",") != "a,b,c" || dropped != 1 {
		t.Errorf("delivered %v, sent %v, dropped %d", ok, rec.raws(), dropped)
	}
}

func TestBucket(t *testing.T) {
	b := NewBucket(100)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 150; i++ {
		if _, err := b.Take(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 400*time.Millisecond || d > 2*time.Second {
		t.Errorf("150 at 100 a second took %s", d)
	}
	// A take larger than the bucket does not wait for ever.
	ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := b.Take(ctx2, 1000); err != nil {
		t.Errorf("a big take: %v", err)
	}
}

// engine is a stub of the deployment server: it enrolls with one key,
// hands out a configuration, takes events, and can revoke the agent.
type engine struct {
	mu       sync.Mutex
	cfg      agent.Config
	events   []agent.Event
	checkins int
	enrolls  int
	revoked  bool
	status   agent.Status
}

func (e *engine) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agent.PathPrefix+"/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req agent.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		e.mu.Lock()
		e.enrolls++
		e.mu.Unlock()
		if req.Key != "key-1" {
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(agent.Error{Error: "bad key", Kind: "invalid"})
			return
		}
		json.NewEncoder(w).Encode(agent.EnrollResponse{ID: "ag1", Secret: "s3cret", Name: req.Facts.Hostname})
	})
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		e.mu.Lock()
		revoked := e.revoked
		e.mu.Unlock()
		if revoked || r.Header.Get("Authorization") != "Bearer ag1.s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(agent.Error{Error: "unknown agent", Kind: "revoked"})
			return false
		}
		return true
	}
	mux.HandleFunc("POST "+agent.PathPrefix+"/checkin", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var req agent.CheckinRequest
		json.NewDecoder(r.Body).Decode(&req)
		e.mu.Lock()
		defer e.mu.Unlock()
		e.checkins++
		e.status = req.Status
		res := agent.CheckinResponse{Name: "renamed", ConfigHash: e.cfg.Hash()}
		if req.ConfigHash != res.ConfigHash {
			c := e.cfg
			res.Config = &c
		}
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST "+agent.PathPrefix+"/events", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sc := bufio.NewScanner(zr)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var got []agent.Event
		for sc.Scan() {
			var ev agent.Event
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				t.Errorf("event line: %v", err)
			}
			got = append(got, ev)
		}
		e.mu.Lock()
		e.events = append(e.events, got...)
		e.mu.Unlock()
		json.NewEncoder(w).Encode(agent.EventsResponse{Accepted: len(got)})
	})
	return mux
}

func (e *engine) raws() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, ev := range e.events {
		out = append(out, ev.Raw)
	}
	return out
}

func TestAgentEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	appendFile(t, logPath, "")
	eng := &engine{cfg: agent.Config{Inputs: []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{logPath}, Sourcetype: "app", Index: "main"}},
		Settings: agent.Settings{CheckinSeconds: 10}}}
	srv := httptest.NewTLSServer(eng.handler(t))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	local := &Local{Servers: []string{srv.URL}, CA: caPEM, EnrollKey: "key-1", StateDir: filepath.Join(dir, "state")}
	if err := local.Validate(); err != nil {
		t.Fatal(err)
	}
	runOnce := func(until func() bool, what string) {
		t.Helper()
		before := len(eng.raws())
		a, err := New(local, "test", quiet)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		waitFor(t, what, until)
		// The engine has the events before the agent has its answer. An
		// agent stopped in between sends the batch again when it next
		// starts, which is right (nothing is lost) but not what this
		// test counts, so it stops the agent once every event the
		// engine holds is one the agent knows was accepted.
		waitFor(t, what+": acknowledged", func() bool { return a.Status().EventsSent >= int64(len(eng.raws())-before) })
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	// Enroll, get the configuration, read, send.
	go func() {
		time.Sleep(1500 * time.Millisecond)
		appendFile(t, logPath, "hello\nworld\n")
	}()
	runOnce(func() bool { return len(eng.raws()) == 2 }, "the first events")
	id, _ := (&State{Dir: local.StateDir}).Identity()
	if id == nil || id.ID != "ag1" || id.Name != "renamed" {
		t.Errorf("identity: %+v", id)
	}
	if fi, err := os.Stat(filepath.Join(local.StateDir, "identity.json")); err != nil || (!isWindows() && fi.Mode().Perm() != 0o600) {
		t.Errorf("identity.json: %v %v", fi, err)
	}
	// Restart: the cached configuration runs, nothing is sent twice.
	appendFile(t, logPath, "again\n")
	runOnce(func() bool { return len(eng.raws()) == 3 }, "after restart")
	if strings.Join(eng.raws(), ",") != "hello,world,again" {
		t.Errorf("events: %v", eng.raws())
	}
	eng.mu.Lock()
	st := eng.status
	eng.mu.Unlock()
	if len(st.Inputs) != 1 || st.Inputs[0].ID != "app" {
		t.Errorf("status: %+v", st)
	}
	// Revoked: the agent stops reading and sends nothing more.
	eng.mu.Lock()
	eng.revoked = true
	eng.mu.Unlock()
	a, _ := New(local, "test", quiet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitFor(t, "revoked", func() bool { return a.revoked.Load() })
	appendFile(t, logPath, "not sent\n")
	time.Sleep(time.Second)
	cancel()
	<-done
	if len(eng.raws()) != 3 {
		t.Errorf("sent after revocation: %v", eng.raws())
	}
	// A bad key is not retried soon, and the agent does not exit (which
	// would have the service manager start it again every few seconds).
	bad := *local
	bad.StateDir, bad.EnrollKey = filepath.Join(dir, "state2"), "wrong"
	b, _ := New(&bad, "test", quiet)
	eng.mu.Lock()
	before := eng.enrolls
	eng.mu.Unlock()
	// The first try comes when the agent starts, which a loaded machine
	// can delay; what matters is that no second try follows soon.
	bctx, bcancel := context.WithCancel(context.Background())
	defer bcancel()
	berr := make(chan error, 1)
	go func() { berr <- b.Run(bctx) }()
	tries := func() int { eng.mu.Lock(); defer eng.mu.Unlock(); return eng.enrolls - before }
	waitFor(t, "the bad key's first try", func() bool { return tries() >= 1 })
	time.Sleep(1500 * time.Millisecond)
	select {
	case err := <-berr:
		t.Errorf("bad key: the agent stopped: %v", err)
	default:
	}
	bcancel()
	if err := <-berr; err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("bad key: %v", err)
	}
	if n := tries(); n != 1 {
		t.Errorf("a refused key was tried %d times", n)
	}
}

// TestFailover: a server without the agents' endpoints (404, an older
// engine) is passed over for the next.
func TestFailover(t *testing.T) {
	eng := &engine{cfg: agent.Config{}}
	srv := httptest.NewTLSServer(eng.handler(t))
	defer srv.Close()
	old := httptest.NewTLSServer(http.NotFoundHandler())
	defer old.Close()
	dir := t.TempDir()
	pemCA := func(s *httptest.Server) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	}
	l := &Local{Servers: []string{old.URL, srv.URL}, CA: pemCA(old) + pemCA(srv), EnrollKey: "key-1", StateDir: filepath.Join(dir, "state")}
	a, err := New(l, "test", quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitFor(t, "enrolled through the second server", func() bool {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		return eng.checkins > 0
	})
	cancel()
	<-done
}
