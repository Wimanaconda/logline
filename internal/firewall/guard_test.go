// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// clock is a settable time.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// failing is a store that fails every call while down.
type failing struct {
	state.Store
	mu   sync.Mutex
	down bool
}

func (f *failing) set(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }
func (f *failing) err() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("store unreachable")
	}
	return nil
}
func (f *failing) Read(n string) ([]byte, string, error) {
	if err := f.err(); err != nil {
		return nil, "", err
	}
	return f.Store.Read(n)
}
func (f *failing) Write(n string, d []byte, e string) (string, error) {
	if err := f.err(); err != nil {
		return "", err
	}
	return f.Store.Write(n, d, e)
}

// resolver answers from a map; a name mapped to nil fails.
type resolver struct {
	mu sync.Mutex
	m  map[string][]netip.Addr
	n  int
}

func (r *resolver) set(name string, addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(a))
	}
	r.m[name] = out
}

func (r *resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	if a := r.m[host]; a != nil {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func files(t *testing.T) state.Store {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func put(t *testing.T, st state.Store, scopes map[string]Scope) {
	t.Helper()
	cur, ver, err := Read(st)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Prepare(cur, Change{Version: cur.Version, Scopes: scopes, By: "test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(st, next, ver); err != nil {
		t.Fatal(err)
	}
}

func TestGuardStoreCacheAndOutage(t *testing.T) {
	dir := t.TempDir()
	st := &failing{Store: files(t)}
	var logs bytes.Buffer
	o := Options{State: st, CacheFile: filepath.Join(dir, CacheFile), Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	g := New(o)
	g.Load(context.Background())
	if v := g.Evaluate("ui", netip.MustParseAddr("203.0.113.7")); v.Action != Allow {
		t.Fatalf("no rules: %+v", v)
	}
	put(t, st, map[string]Scope{"ui": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}}})
	g.Refresh(context.Background())
	if v := g.Evaluate("ui", netip.MustParseAddr("203.0.113.7")); v.Action != Refuse {
		t.Fatalf("rules not read: %+v", v)
	}
	// The store goes away: the last good rules stay in force.
	st.set(true)
	g.Refresh(context.Background())
	if v := g.Evaluate("ui", netip.MustParseAddr("203.0.113.7")); v.Action != Refuse {
		t.Errorf("rules lost in an outage: %+v", v)
	}
	if s := g.Status(); !s.Loaded || s.CacheInUse || !strings.Contains(s.Error, "unreachable") {
		t.Errorf("status in an outage: %+v", s)
	}
	// An engine that starts during the outage enforces the cached copy.
	g2 := New(o)
	g2.Load(context.Background())
	if v := g2.Evaluate("ui", netip.MustParseAddr("203.0.113.7")); v.Action != Refuse {
		t.Errorf("cache not used: %+v", v)
	}
	if s := g2.Status(); !s.CacheInUse || !s.Loaded {
		t.Errorf("status on the cache: %+v", s)
	}
	// With neither, no rules and the status says so.
	g3 := New(Options{State: st, CacheFile: filepath.Join(dir, "none.json"), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	g3.Load(context.Background())
	if s := g3.Status(); s.Loaded || s.Error == "" {
		t.Errorf("status without rules: %+v", s)
	}
	st.set(false)
	g2.Refresh(context.Background())
	if s := g2.Status(); s.CacheInUse || s.Error != "" {
		t.Errorf("status after the outage: %+v", s)
	}
}

func TestGuardNames(t *testing.T) {
	st := files(t)
	res := &resolver{m: map[string][]netip.Addr{}}
	res.set("vpn.example.com", "198.51.100.20")
	var logs bytes.Buffer
	g := New(Options{State: st, Resolver: res, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	put(t, st, map[string]Scope{"ui": {Mode: Enforce, Allow: []Entry{{Match: "vpn.example.com"}, {Match: "never.example.com"}}}})
	g.Load(context.Background())
	if v := g.Evaluate("ui", netip.MustParseAddr("198.51.100.20")); v.Action != Allow || v.Entry.Match != "vpn.example.com" {
		t.Fatalf("name: %+v", v)
	}
	// The name stops resolving: its last good answer stays, the error is kept.
	res.set("vpn.example.com")
	g.refresh(context.Background(), true)
	if v := g.Evaluate("ui", netip.MustParseAddr("198.51.100.20")); v.Action != Allow {
		t.Errorf("last good answer lost: %+v", v)
	}
	ns := g.Status().Names
	if ns["vpn.example.com"].Error == "" || fmt.Sprint(ns["vpn.example.com"].Addresses) != "[198.51.100.20]" || ns["never.example.com"].Error == "" || len(ns["never.example.com"].Addresses) != 0 {
		t.Errorf("names: %+v", ns)
	}
	if !strings.Contains(logs.String(), "did not resolve") {
		t.Errorf("no warning: %s", logs.String())
	}
	// A new answer replaces the old one.
	res.set("vpn.example.com", "198.51.100.21")
	g.refresh(context.Background(), true)
	if v := g.Evaluate("ui", netip.MustParseAddr("198.51.100.20")); v.Action != Refuse {
		t.Errorf("old answer still matches: %+v", v)
	}
	// Between rounds, only names never looked up are looked up.
	n := res.n
	g.Refresh(context.Background())
	if res.n != n {
		t.Errorf("looked up again between rounds: %d -> %d", n, res.n)
	}
}

func TestVersionConcurrency(t *testing.T) {
	st := files(t)
	put(t, st, map[string]Scope{"agents": {Mode: Monitor}})
	cur, ver, err := Read(st)
	if err != nil || cur.Version != 1 {
		t.Fatalf("read: %v %+v", err, cur)
	}
	// Two writers read version 1; the second to write is refused.
	a, _ := Prepare(cur, Change{Version: 1, Scopes: map[string]Scope{"agents": {Mode: Enforce}}}, time.Now())
	b, _ := Prepare(cur, Change{Version: 1, Scopes: map[string]Scope{"agents": {Mode: Off}}}, time.Now())
	if _, err := Write(st, a, ver); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(st, b, ver); !errors.Is(err, ErrStale) {
		t.Errorf("second writer: %v", err)
	}
	cur, _, _ = Read(st)
	if _, err := Prepare(cur, Change{Version: 1, Scopes: nil}, time.Now()); !errors.Is(err, ErrStale) {
		t.Errorf("old version: %v", err)
	}
	// The host's command settles a trial: an expired one goes back first.
	now := time.Now()
	trial := &Document{Version: cur.Version + 1, Scopes: map[string]Scope{"ui": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}}},
		Trial: &Trial{Until: now.Add(-time.Second), Previous: map[string]Scope{"ui": {Mode: Monitor, Allow: []Entry{{Match: "192.168.0.0/16"}}}}}}
	_, ver, _ = Read(st)
	if _, err := Write(st, trial, ver); err != nil {
		t.Fatal(err)
	}
	_, after, err := Update(st, "root", time.Now, func(s map[string]Scope) error {
		if s["ui"].ModeOf() != Monitor || s["ui"].Allow[0].Match != "192.168.0.0/16" {
			t.Errorf("the expired trial was not settled first: %+v", s)
		}
		Disable(s, []string{"ui"}, Disabled{By: "root", At: now})
		return nil
	})
	if err != nil || after.Trial != nil || after.Scopes["ui"].ModeOf() != Off || after.Scopes["ui"].Disabled == nil {
		t.Errorf("update: %v %+v", err, after)
	}
}

// TestClusterTrialAndPeers is the cluster form: two engines on one
// ClickHouse store read one document, an expired trial reverts on both
// without a leader and is written back once, and both peers files reach
// the preview's merge.
func TestClusterTrialAndPeers(t *testing.T) {
	_, client := statetest.Serve(t)
	st1, st2 := statetest.Open(t, client), statetest.Open(t, client)
	clk := &clock{t: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	var audits []string
	audit := func(node string) func(string, map[string]any) {
		return func(ev string, _ map[string]any) { mu.Lock(); audits = append(audits, node+":"+ev); mu.Unlock() }
	}
	g1 := New(Options{State: st1, Node: "n1", Now: clk.Now, Audit: audit("n1"), Logger: slog.New(slog.DiscardHandler)})
	g2 := New(Options{State: st2, Node: "n2", Now: clk.Now, Audit: audit("n2"), Logger: slog.New(slog.DiscardHandler)})
	cur, ver, _ := Read(st1)
	next, err := Prepare(cur, Change{Version: 0, Scopes: map[string]Scope{"ui": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}}}, By: "admin"}, clk.Now())
	if err != nil || next.Trial == nil {
		t.Fatalf("prepare: %v %+v", err, next)
	}
	if _, err := Write(st1, next, ver); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { d, _, _ := Read(st2); return d.Trial != nil })
	g1.Load(context.Background())
	g2.Load(context.Background())
	outside := netip.MustParseAddr("203.0.113.7")
	for _, g := range []*Guard{g1, g2} {
		if v := g.Evaluate("ui", outside); v.Action != Refuse {
			t.Errorf("%s during the trial: %+v", g.Node(), v)
		}
	}
	// Past until both enforce the previous rules at once, before any write.
	clk.Add(TrialLength)
	for _, g := range []*Guard{g1, g2} {
		if v := g.Evaluate("ui", outside); v.Action != Allow {
			t.Errorf("%s after the trial: %+v", g.Node(), v)
		}
	}
	// Both refresh; one writes the document back.
	g1.Refresh(context.Background())
	g2.Refresh(context.Background())
	waitFor(t, func() bool { d, _, _ := Read(st2); return d.Trial == nil })
	g2.Refresh(context.Background())
	d, _, _ := Read(st2)
	if d.Trial != nil || d.Scopes["ui"].ModeOf() != Off || d.UpdatedBy != "system" {
		t.Errorf("written back: %+v", d)
	}
	mu.Lock()
	if len(audits) != 1 || !strings.HasSuffix(audits[0], "firewall.revert") {
		t.Errorf("audits: %v", audits)
	}
	mu.Unlock()
	// Peers from both nodes reach the merge.
	g1.Check("ui", outside, false)
	g2.Check("ui", outside, false)
	g2.Check("ui", netip.MustParseAddr("198.51.100.1"), true)
	if err := g1.FlushPeers(); err != nil {
		t.Fatal(err)
	}
	if err := g2.FlushPeers(); err != nil {
		t.Fatal(err)
	}
	var merged map[string][]MergedPeer
	waitFor(t, func() bool {
		files, err := ReadPeers(st1)
		if err != nil || len(files) != 2 {
			return false
		}
		merged = MergePeers(files, "ui", PeersWindow, clk.Now())
		return true
	})
	if len(merged["ui"]) != 2 || merged["ui"][0].Address != "203.0.113.7" || merged["ui"][0].Count != 2 || fmt.Sprint(merged["ui"][0].Nodes) != "[n1 n2]" || !merged["ui"][1].Forwarded {
		t.Errorf("merged: %+v", merged)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDenyLines(t *testing.T) {
	var logs bytes.Buffer
	clk := &clock{t: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)}
	g := New(Options{Now: clk.Now, Logger: slog.New(slog.NewTextHandler(&logs, nil)), Node: "n1"})
	g.Apply(&Document{Scopes: map[string]Scope{"ui": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}}, "agents": {Mode: Monitor, Allow: []Entry{{Match: "10.0.0.0/8"}}}}}, "v")
	a := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 5; i++ {
		g.Check("ui", a, false)
	}
	if n := strings.Count(logs.String(), "firewall: refused"); n != 1 {
		t.Errorf("one line a minute per address: %d\n%s", n, logs.String())
	}
	g.Check("agents", a, false)
	if !strings.Contains(logs.String(), `msg="firewall: would refuse" scope=agents address=203.0.113.7 count=1 node=n1`) {
		t.Errorf("monitor line: %s", logs.String())
	}
	// The next minute: the count carries the four refusals since.
	clk.Add(time.Minute)
	g.Check("ui", a, false)
	if !strings.Contains(logs.String(), "scope=ui address=203.0.113.7 count=5 node=n1") {
		t.Errorf("count since the last line: %s", logs.String())
	}
	// A scan: 100 lines, then one line about the rest at the minute's end.
	clk.Add(time.Minute)
	logs.Reset()
	for i := 0; i < 250; i++ {
		g.Check("ui", netip.AddrFrom4([4]byte{198, 51, byte(i / 256), byte(i % 256)}), false)
	}
	if n := strings.Count(logs.String(), "msg=\"firewall: refused\""); n != MaxLinesPerMinute {
		t.Errorf("lines in a minute: %d", n)
	}
	clk.Add(time.Minute)
	g.lines.tick(clk.Now())
	if !strings.Contains(logs.String(), "firewall: refused 150 more addresses") {
		t.Errorf("summary line: %s", logs.String()[len(logs.String())-300:])
	}
	if c := g.Counts()["ui"]; c.Refused != 256 {
		t.Errorf("counts: %+v", c)
	}
	if c := g.LastHour()["ui"]; c.Refused != 256 {
		t.Errorf("last hour: %+v", c)
	}
}

func TestPeersBounded(t *testing.T) {
	r := newRecorder()
	now := time.Now()
	for i := 0; i < MaxPeersInMemory+5; i++ {
		r.note("ui", netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), Allow, false, now.Add(time.Duration(i)*time.Millisecond))
	}
	snap := r.snapshot(now.Add(time.Hour), 0)
	if n := len(snap["ui"]); n > MaxPeersInMemory || n < MaxPeersInMemory*8/10 {
		t.Errorf("kept %d", n)
	}
	// The least recently seen went first.
	for _, p := range snap["ui"] {
		if p.Address == "10.0.0.0" {
			t.Error("the oldest is still there")
		}
	}
	if snap := r.snapshot(now.Add(25*time.Hour), 0); len(snap) != 0 {
		t.Errorf("older than a day kept: %d", len(snap["ui"]))
	}
}

type fakeListener struct {
	conns chan net.Conn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *fakeListener) Close() error   { return nil }
func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

type fakeConn struct {
	net.Conn
	remote string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.remote))
}
func (c *fakeConn) Close() error { c.closed = true; return nil }

func TestListener(t *testing.T) {
	g := New(Options{Proxies: func() []string { return []string{"192.0.2.10"} }, Logger: slog.New(slog.DiscardHandler)})
	g.follow()
	g.Apply(&Document{Scopes: map[string]Scope{
		"all":       {Mode: Enforce, Deny: []Entry{{Match: "203.0.113.0/24"}, {Match: "192.0.2.10"}}},
		"ui":        {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}},
		"input:hec": {Mode: Enforce, MaxConnections: 2},
	}}, "v")
	fl := &fakeListener{conns: make(chan net.Conn, 10)}
	denied := &fakeConn{remote: "203.0.113.7:4000"}
	proxy := &fakeConn{remote: "192.0.2.10:4000"}
	notAllowed := &fakeConn{remote: "198.51.100.7:4000"}
	fl.conns <- denied
	fl.conns <- proxy
	fl.conns <- notAllowed
	ln := g.Listener(fl, "")
	c, err := ln.Accept()
	if err != nil || c.RemoteAddr().String() != "192.0.2.10:4000" || !denied.closed {
		t.Fatalf("accept: %v %v closed=%v", c, err, denied.closed)
	}
	// An allow-list miss is let through to get its 403.
	if c, err := ln.Accept(); err != nil || c.RemoteAddr().String() != "198.51.100.7:4000" {
		t.Errorf("allow-list miss closed at accept: %v %v", c, err)
	}
	// The connection limit: past two, busy; a close frees a place.
	hl := g.Listener(fl, "input:hec")
	var held []net.Conn
	for i := 0; i < 3; i++ {
		fl.conns <- &fakeConn{remote: fmt.Sprintf("10.0.0.%d:5000", i+1)}
		c, err := hl.Accept()
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	if Busy(held[0]) || Busy(held[1]) || !Busy(held[2]) {
		t.Errorf("busy: %v %v %v", Busy(held[0]), Busy(held[1]), Busy(held[2]))
	}
	held[0].Close()
	held[0].Close() // twice frees one place
	fl.conns <- &fakeConn{remote: "10.0.0.9:5000"}
	if c, _ := hl.Accept(); Busy(c) {
		t.Error("a closed connection did not free its place")
	}
	if n := hl.(*listener).Open(); n != 2 {
		t.Errorf("open: %d", n)
	}
}

func TestClient(t *testing.T) {
	g := New(Options{Proxies: func() []string { return []string{"10.0.0.0/8"} }, Logger: slog.New(slog.DiscardHandler)})
	g.follow()
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	trusted, untrusted := netip.MustParseAddr("10.1.1.1"), netip.MustParseAddr("198.51.100.1")
	for _, x := range []struct {
		peer   netip.Addr
		h      http.Header
		client string
		fwd    bool
	}{
		{trusted, h("X-Forwarded-For", "203.0.113.9, 10.2.2.2"), "203.0.113.9", true},
		{trusted, h("X-Forwarded-For", "1.2.3.4, 203.0.113.9"), "203.0.113.9", true},
		{trusted, h("X-Forwarded-For", "[2001:db8::9]:443"), "2001:db8::9", true},
		{trusted, h("X-Real-IP", "203.0.113.9"), "203.0.113.9", true},
		{trusted, h(), "10.1.1.1", false},
		{untrusted, h("X-Forwarded-For", "10.9.9.9"), "198.51.100.1", true},
	} {
		c, fwd := g.Client(x.peer, x.h)
		if c.String() != x.client || fwd != x.fwd {
			t.Errorf("%s %v: %s %v, want %s", x.peer, x.h, c, fwd, x.client)
		}
	}
}
