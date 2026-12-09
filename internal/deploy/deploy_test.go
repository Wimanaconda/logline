// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/state"
)

func newRegistry(t *testing.T) *Registry {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return New(st)
}

func TestKeysAndEnroll(t *testing.T) {
	r := newRegistry(t)
	k, value, err := r.CreateKey("fleet", []string{"prod"}, 0, 2, "pat")
	if err != nil || !strings.HasPrefix(value, "lle_") || k.Hash == value || k.Expires.Sub(k.Created) != KeyLifeDefault {
		t.Fatalf("key: %+v %v", k, err)
	}
	if _, _, err := r.CreateKey("fleet", nil, 0, 0, "pat"); err == nil {
		t.Error("a second key of the same name")
	}
	if _, _, err := r.CreateKey("x", []string{"bad tag"}, 0, 0, "pat"); err == nil {
		t.Error("a bad tag")
	}
	req := agent.EnrollRequest{Key: value, Facts: agent.Facts{Hostname: "web 01!", OS: "linux", Tags: []string{"web", "bad tag"}}}
	a, secret, err := r.Enroll(value, req)
	if err != nil || a.Name != "web-01" || len(secret) != 64 || strings.Join(a.Tags, ",") != "prod,web" || a.SecretHash == secret {
		t.Fatalf("enroll: %+v %v", a, err)
	}
	if _, _, err := r.Enroll("lle_wrong", req); !errors.Is(err, ErrBadKey) {
		t.Errorf("a wrong key: %v", err)
	}
	if _, _, err := r.Enroll(value, req); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Enroll(value, req); !errors.Is(err, ErrBadKey) {
		t.Errorf("max uses: %v", err)
	}
	got, err := r.Authenticate(a.ID + "." + secret)
	if err != nil || got.ID != a.ID {
		t.Errorf("authenticate: %v", err)
	}
	for _, bad := range []string{a.ID + ".nope", "nope." + secret, secret, ""} {
		if _, err := r.Authenticate(bad); !errors.Is(err, ErrBadSecret) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// Revoking a key leaves its agents; removing an agent refuses it.
	_, v2, _ := r.CreateKey("short", nil, time.Hour, 0, "pat")
	if err := r.RevokeKey("short"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Enroll(v2, req); !errors.Is(err, ErrBadKey) {
		t.Errorf("a revoked key: %v", err)
	}
	r.Now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	_, v3, _ := r.CreateKey("later", nil, time.Hour, 0, "pat")
	r.Now = func() time.Time { return time.Now().Add(10 * 24 * time.Hour) }
	if _, _, err := r.Enroll(v3, req); !errors.Is(err, ErrBadKey) {
		t.Errorf("an expired key: %v", err)
	}
	if _, err := r.Authenticate(a.ID + "." + secret); err != nil {
		t.Errorf("the agent of a revoked key: %v", err)
	}
	if err := r.RemoveAgent(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Authenticate(a.ID + "." + secret); !errors.Is(err, ErrBadSecret) {
		t.Errorf("a removed agent: %v", err)
	}
}

// TestKeyStore: what the Agents page shows of a key (its state and the
// uses left), and the one-line install's check, which does not use the
// key up.
func TestKeyStore(t *testing.T) {
	r := newRegistry(t)
	k, value, err := r.CreateKey("two", []string{"prod"}, 0, 2, "pat")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if k.State(now) != "valid" || k.UsesLeft() != 2 {
		t.Errorf("new: %s %d", k.State(now), k.UsesLeft())
	}
	for i := 0; i < 5; i++ {
		if got, err := r.CheckKey(value); err != nil || got.Name != "two" {
			t.Fatalf("check: %+v %v", got, err)
		}
	}
	req := agent.EnrollRequest{Facts: agent.Facts{Hostname: "h", OS: "linux"}}
	r.Enroll(value, req)
	keys, _ := r.Keys()
	if keys[0].Uses != 1 || keys[0].UsesLeft() != 1 {
		t.Errorf("checks counted as uses: %+v", keys[0])
	}
	r.Enroll(value, req)
	keys, _ = r.Keys()
	if keys[0].State(now) != "used up" || keys[0].UsesLeft() != 0 {
		t.Errorf("used up: %s %d", keys[0].State(now), keys[0].UsesLeft())
	}
	if _, err := r.CheckKey(value); !errors.Is(err, ErrBadKey) {
		t.Errorf("a used-up key checks: %v", err)
	}
	any, v2, _ := r.CreateKey("any", nil, time.Hour, 0, "pat")
	if any.UsesLeft() != -1 || any.State(now.Add(2*time.Hour)) != "expired" {
		t.Errorf("any: %d %s", any.UsesLeft(), any.State(now.Add(2*time.Hour)))
	}
	r.RevokeKey("any")
	keys, _ = r.Keys()
	for _, k := range keys {
		if k.Name == "any" && k.State(now) != "revoked" {
			t.Errorf("revoked: %s", k.State(now))
		}
	}
	if _, err := r.CheckKey(v2); !errors.Is(err, ErrBadKey) {
		t.Errorf("a revoked key checks: %v", err)
	}
	if _, err := r.CheckKey("lle_" + strings.Repeat("0", 48)); !errors.Is(err, ErrBadKey) {
		t.Errorf("an unknown key checks: %v", err)
	}
}

func TestGroupsAndConfig(t *testing.T) {
	r := newRegistry(t)
	all := Group{Name: "all", Inputs: []agent.Input{{ID: "syslog", Type: agent.InputFile, Paths: []string{"/var/log/syslog"}}},
		Settings: agent.Settings{CheckinSeconds: 30, Indexes: []string{"os"}, DefaultIndex: "os"}}
	if _, err := r.PutGroup(all, "pat"); err != nil {
		t.Fatal(err)
	}
	win := Group{Name: "windows", Match: Match{OS: []string{"windows"}},
		Inputs: []agent.Input{{ID: "sec", Type: agent.InputWinEventLog, Channels: []string{"Security"}}, {ID: "journal", Type: agent.InputJournald}}}
	web := Group{Name: "web", Match: Match{Names: []string{"web-*"}, Tags: []string{"prod"}}, Inputs: []agent.Input{{ID: "nginx", Type: agent.InputFile, Paths: []string{"/var/log/nginx/*.log"}, Sourcetype: "nginx:access"}}}
	for _, g := range []Group{win, web} {
		if _, err := r.PutGroup(g, "pat"); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []Group{
		{Name: "Bad Name"},
		{Name: "x", Inputs: []agent.Input{{ID: "a/b", Type: agent.InputFile, Paths: []string{"/x"}}}},
		{Name: "x", Inputs: []agent.Input{{ID: "a", Type: agent.InputFile}}},
		{Name: "x", Match: Match{OS: []string{"bsd"}}},
		{Name: "x", Settings: agent.Settings{Indexes: []string{"os"}}, Inputs: []agent.Input{{ID: "a", Type: agent.InputFile, Paths: []string{"/x"}, Index: "main"}}},
	} {
		if _, err := r.PutGroup(bad, "pat"); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	linuxWeb := &Agent{Name: "web-01", Facts: agent.Facts{OS: "linux"}, Tags: []string{"prod"}}
	cfg, groups, err := r.ConfigFor(linuxWeb)
	if err != nil || strings.Join(groups, ",") != "all,web" || cfg.Settings.CheckinSeconds != 30 {
		t.Fatalf("config: %+v %v %v", cfg, groups, err)
	}
	var ids []string
	for _, in := range cfg.Inputs {
		ids = append(ids, in.ID)
	}
	if strings.Join(ids, ",") != "all/syslog,web/nginx" {
		t.Errorf("inputs: %v", ids)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("the merged configuration: %v", err)
	}
	// A Windows host: the journald input is left out, the event log in.
	cfg, _, _ = r.ConfigFor(&Agent{Name: "dc01", Facts: agent.Facts{OS: "windows"}})
	ids = nil
	for _, in := range cfg.Inputs {
		ids = append(ids, in.ID)
	}
	if strings.Join(ids, ",") != "all/syslog,windows/sec" {
		t.Errorf("windows inputs: %v", ids)
	}
	// Order: the first matching group's settings win.
	if err := r.OrderGroups([]string{"web", "all"}); err != nil {
		t.Fatal(err)
	}
	cfg, groups, _ = r.ConfigFor(linuxWeb)
	if strings.Join(groups, ",") != "web,all" || cfg.Settings.CheckinSeconds != 0 {
		t.Errorf("after reorder: %v %+v", groups, cfg.Settings)
	}
}

func TestRewrite(t *testing.T) {
	a := &Agent{ID: "ag1", Name: "web-01"}
	s := agent.Settings{Indexes: []string{"os", "web"}, DefaultIndex: "os"}
	now := time.Now()
	h := Rewrite(a, s, agent.Event{Time: 1, Raw: "x", Input: "all/f", Index: "secrets", Source: "/var/log/x", Fields: map[string]string{"agent_id": "forged", "k": "v"}}, now)
	if h.Host != "web-01" || h.Index != "os" || h.Fields["index_denied"] != "secrets" || h.Fields["agent_id"] != "ag1" || h.Fields["k"] != "v" {
		t.Errorf("rewrite: %+v", h)
	}
	if h.Time < float64(now.Add(-time.Minute).Unix()) {
		t.Errorf("a time from 1970 was kept: %v", h.Time)
	}
	h = Rewrite(a, s, agent.Event{Time: float64(now.Add(-time.Hour).Unix()), Raw: "y", Index: "web"}, now)
	if h.Index != "web" || h.Fields["index_denied"] != nil {
		t.Errorf("an allowed index: %+v", h)
	}
	// Nothing set: the pipeline's defaults, sent, so the HEC source does
	// not carry the event before's into it.
	h = Rewrite(a, agent.Settings{}, agent.Event{Raw: "z", Input: "g/i"}, now)
	if h.Index != "main" || h.Sourcetype != "unknown" || h.Source != "agent:g/i" {
		t.Errorf("no index, source or sourcetype set: %+v", h)
	}
	h = Rewrite(a, agent.Settings{Indexes: []string{"os"}}, agent.Event{Raw: "z"}, now)
	if h.Index != "os" {
		t.Errorf("no index, indexes held: %+v", h)
	}
}

// TestRewriteReservedIndexes: without a list an agent may write any
// index but the platform's own (#416); a list naming one allows it; the
// group's default is never judged as if the agent had named it.
func TestRewriteReservedIndexes(t *testing.T) {
	a := &Agent{ID: "ag1", Name: "web-01"}
	now := time.Now()
	for _, x := range []struct {
		s           agent.Settings
		asked, want string
		denied      any
	}{
		{agent.Settings{}, "_audit", "main", "_audit"},
		{agent.Settings{DefaultIndex: "os"}, "_internal", "os", "_internal"},
		{agent.Settings{}, "web", "web", nil},
		{agent.Settings{Indexes: []string{"os", "_internal"}}, "_internal", "_internal", nil},
		{agent.Settings{Indexes: []string{"os"}, DefaultIndex: "os"}, "_audit", "os", "_audit"},
		// An administrator's own default stays theirs.
		{agent.Settings{DefaultIndex: "_internal"}, "", "_internal", nil},
		// An operator's own index starting with "_" is an ordinary one
		// (D416-18).
		{agent.Settings{DefaultIndex: "os"}, "_staging", "_staging", nil},
		{agent.Settings{}, "_metrics", "main", "_metrics"},
	} {
		h := Rewrite(a, x.s, agent.Event{Raw: "x", Index: x.asked}, now)
		if h.Index != x.want || h.Fields["index_denied"] != x.denied {
			t.Errorf("%+v asked %q: index %q denied %v", x.s, x.asked, h.Index, h.Fields["index_denied"])
		}
	}
	if InputID != "logline-agents" {
		t.Fatal("the agents' input id changed")
	}
}

func gz(t *testing.T, s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	io.WriteString(w, s)
	w.Close()
	return b.Bytes()
}

func TestReadBatch(t *testing.T) {
	evs, err := ReadBatch(bytes.NewReader(gz(t, `{"t":1,"r":"a","i":"x"}`+"\n\n"+`{"t":2,"r":"b","i":"x"}`+"\n")), true)
	if err != nil || len(evs) != 2 || evs[1].Raw != "b" {
		t.Fatalf("%v %v", evs, err)
	}
	if _, err := ReadBatch(strings.NewReader("not gzip"), true); err == nil {
		t.Error("not gzip")
	}
	if _, err := ReadBatch(strings.NewReader("{bad\n"), false); err == nil {
		t.Error("bad JSON")
	}
	many := strings.Repeat(`{"r":"x"}`+"\n", MaxBatchEvents+1)
	if _, err := ReadBatch(strings.NewReader(many), false); err == nil {
		t.Error("too many events")
	}
}

// TestForwarder: events go to the HEC source with the token and a
// channel, and the answer waits for the acknowledgement.
func TestForwarder(t *testing.T) {
	var polls atomic.Int64
	var got atomic.Value
	hec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Splunk tok" || r.Header.Get("X-Splunk-Request-Channel") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/services/collector/event":
			zr, _ := gzip.NewReader(r.Body)
			b, _ := io.ReadAll(zr)
			got.Store(string(b))
			io.WriteString(w, `{"text":"Success","code":0,"ackId":7}`)
		case "/services/collector/ack":
			if polls.Add(1) < 3 {
				io.WriteString(w, `{"acks":{"7":false}}`)
				return
			}
			io.WriteString(w, `{"acks":{"7":true}}`)
		}
	}))
	defer hec.Close()
	addr := strings.TrimPrefix(hec.URL, "http://")
	f := NewForwarder(func() (Upstream, error) { return Upstream{Addr: addr, Token: "tok"}, nil })
	ev := Rewrite(&Agent{ID: "ag1", Name: "h"}, agent.Settings{}, agent.Event{Time: float64(time.Now().Unix()), Raw: "hello", Sourcetype: "app"}, time.Now())
	if err := f.Send(context.Background(), []HECEvent{ev}); err != nil {
		t.Fatal(err)
	}
	var sent HECEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(got.Load().(string))), &sent); err != nil || sent.Event != "hello" || sent.Host != "h" || polls.Load() != 3 {
		t.Errorf("sent %+v %v, polls %d", sent, err, polls.Load())
	}
	// Not set up: the forwarder says so.
	nf := NewForwarder(func() (Upstream, error) { return Upstream{}, ErrNotReady })
	if err := nf.Send(context.Background(), []HECEvent{ev}); !errors.Is(err, ErrNotReady) {
		t.Errorf("not ready: %v", err)
	}
	// Vector down: busy, for the agent to retry.
	down := NewForwarder(func() (Upstream, error) { return Upstream{Addr: "127.0.0.1:1", Token: "tok"}, nil })
	if err := down.Send(context.Background(), []HECEvent{ev}); !errors.Is(err, ErrBusy) {
		t.Errorf("down: %v", err)
	}
}

// TestGroupProxy: a group's proxy setting is checked (its modes, a URL
// for manual and no credentials in it, D-PX-17), inherit is stored as no
// setting, an agent that takes it (CapProxy) gets the first group's, an
// older one gets none, and its reach is the agents whose first group it
// is.
func TestGroupProxy(t *testing.T) {
	r := newRegistry(t)
	for _, bad := range []*agent.Proxy{
		{Mode: "pac"},
		{Mode: agent.ProxyManual},
		{Mode: agent.ProxyManual, URL: "http://user:pw@proxy.example:3128"},
		{Mode: agent.ProxyManual, URL: "ftp://proxy.example:21"},
		{Mode: agent.ProxySystem, URL: "http://proxy.example:3128"},
	} {
		if _, err := r.PutGroup(Group{Name: "x", Settings: agent.Settings{Proxy: bad}}, "pat"); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	g, err := r.PutGroup(Group{Name: "inherit", Settings: agent.Settings{Proxy: &agent.Proxy{Mode: agent.ProxyInherit}}}, "pat")
	if err != nil || g.Settings.Proxy != nil {
		t.Fatalf("inherit: %+v %v", g.Settings, err)
	}
	branch := &agent.Proxy{Mode: agent.ProxyManual, URL: "http://proxy.branch.example:3128"}
	if _, err := r.PutGroup(Group{Name: "branch", Match: Match{Tags: []string{"branch"}}, Settings: agent.Settings{Proxy: branch}}, "pat"); err != nil {
		t.Fatal(err)
	}
	if err := r.OrderGroups([]string{"branch", "inherit"}); err != nil {
		t.Fatal(err)
	}
	newer := &Agent{Name: "b1", Tags: []string{"branch"}, Facts: agent.Facts{OS: "linux", Capabilities: []string{agent.CapProxy}}}
	cfg, _, err := r.ConfigFor(newer)
	if err != nil || cfg.Settings.Proxy == nil || *cfg.Settings.Proxy != *branch {
		t.Fatalf("an agent that takes it: %+v %v", cfg.Settings.Proxy, err)
	}
	older := &Agent{Name: "b2", Tags: []string{"branch"}, Facts: agent.Facts{OS: "linux", Version: "1.5.0", Capabilities: []string{agent.CapActions, agent.CapEncoding}}}
	if cfg, _, _ := r.ConfigFor(older); cfg.Settings.Proxy != nil {
		t.Errorf("a 1.5.0 agent (no proxy capability) is sent %+v", cfg.Settings.Proxy)
	}
	if cfg, _, _ := r.ConfigFor(&Agent{Name: "hq", Facts: newer.Facts}); cfg.Settings.Proxy != nil {
		t.Errorf("an agent whose first group inherits: %+v", cfg.Settings.Proxy)
	}
	// Reach: two branch agents, one elsewhere.
	_, value, err := r.CreateKey("k", nil, 0, 0, "pat")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []struct{ host, tag string }{{"b1", "branch"}, {"b2", "branch"}, {"hq", ""}} {
		f := agent.Facts{Hostname: e.host, OS: "linux"}
		if e.tag != "" {
			f.Tags = []string{e.tag}
		}
		if _, _, err := r.Enroll(value, agent.EnrollRequest{Key: value, Facts: f}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := r.SettingsReach("branch"); err != nil || n != 2 {
		t.Errorf("branch reaches %d: %v", n, err)
	}
	if n, _ := r.SettingsReach("inherit"); n != 1 {
		t.Errorf("inherit reaches %d", n)
	}
	// The report a check-in carries is kept with the facts, cut to size.
	a, _ := r.Agents()
	rep := agent.ProxyReport{Using: agent.ProxyUse{Mode: agent.ProxySystem, From: "group", Via: "proxy:8080", Source: "WinHTTP"},
		Wanted: agent.ProxyUse{Mode: agent.ProxyManual, From: "group"}, Error: strings.Repeat("e", 2000)}
	if err := r.UpdateFacts(a[0].ID, agent.Facts{Hostname: "b1", OS: "linux", Proxy: rep}); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Agent(a[0].ID)
	if got.Facts.Proxy.Using != rep.Using || !got.Facts.Proxy.Falling() || len(got.Facts.Proxy.Error) != 500 {
		t.Errorf("kept: %+v", got.Facts.Proxy)
	}
}
