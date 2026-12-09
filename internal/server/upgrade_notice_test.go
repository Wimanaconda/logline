// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/ops"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/signing"
	"github.com/Wimanaconda/logline/internal/state"
)

// fakeSite is logline.cloud's release route with an answer the test
// changes: a signed manifest, a tampered one, or an error.
type fakeSite struct {
	mu     sync.Mutex
	priv   ed25519.PrivateKey
	answer func(w http.ResponseWriter)
	asked  atomic.Int32
	srv    *httptest.Server
}

func newFakeSite(t *testing.T) *fakeSite {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signing.SetKeysForTest(append(signing.PublicKeys(), pub)...))
	f := &fakeSite{priv: priv}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked.Add(1)
		f.mu.Lock()
		a := f.answer
		f.mu.Unlock()
		if a == nil {
			http.NotFound(w, r)
			return
		}
		a(w)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSite) manifest(version string) release.Manifest {
	return release.Sign(release.Manifest{Version: version, Released: "2026-11-20", Signed: time.Now(),
		Files: []release.File{{Name: release.BinaryName(runtime.GOARCH), SHA256: strings.Repeat("b", 64)}}}, f.priv)
}

func (f *fakeSite) serve(m release.Manifest) {
	f.mu.Lock()
	f.answer = func(w http.ResponseWriter) { json.NewEncoder(w).Encode(m) }
	f.mu.Unlock()
}

func (f *fakeSite) fail(code int) {
	f.mu.Lock()
	f.answer = func(w http.ResponseWriter) {
		w.WriteHeader(code)
		w.Write([]byte(`{"message":"down for maintenance"}`))
	}
	f.mu.Unlock()
}

// TestUpdateCheck: the leader alone asks; the signed answer is kept in
// the state store and an administrator who may upgrade sees the newer
// release until they dismiss that version, which another account still
// sees and a newer version brings back; a failure keeps the last good
// answer and waits; an answer whose signature fails is never shown; the
// switch, the environment and the offline license a host ran under
// before 1.9.0 turn it off.
func TestUpdateCheck(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lead := atomic.Bool{}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		c.State, c.Version = st, "1.4.0"
		c.Leader = lead.Load
	})
	site := newFakeSite(t)
	env.server.cfg.ReleaseServer = site.srv.URL + "/api/releases"
	site.serve(site.manifest("1.4.1"))
	if _, err := env.auth.CreateUser("ops", "", auth.RoleAdmin, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ops2 := env.login(t, "ops", testPassword)
	viewer := env.login(t, "viewer", testPassword)
	s := env.server
	now := time.Now().UTC()
	tick := func(start bool, at time.Time) bool {
		s.notices.drop()
		return s.updateTick(context.Background(), start, at)
	}

	// Without a license file the check is on by default.
	_, body := call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	if c := body["check"].(map[string]any); c["on"] != true || c["why"] != "on by default" {
		t.Fatalf("the default without a license file: %v", c)
	}
	// The host ran under an offline license before 1.9.0: off by
	// default, and why.
	writeOldLicense(t, s.paths().License(), 0)
	_, body = call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	if c := body["check"].(map[string]any); c["on"] != false || !strings.Contains(c["why"].(string), "offline license") {
		t.Fatalf("the default on an offline license: %v", c)
	}
	if tick(true, now) {
		t.Fatal("asked while off")
	}
	// Opening the page asked anyway (nobody turned the check off) and
	// kept the answer; start from none.
	if kept, _ := readDoc[updateCheck](st, updateLatestDoc); kept == nil || kept.verified() == nil {
		t.Fatalf("the page's answer is not kept: %+v", kept)
	}
	if err := st.Remove(updateLatestDoc); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/upgrade/check", `{"check":true}`); code != 403 {
		t.Fatalf("a viewer turned the check on: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/upgrade/check", `{"check":true}`); code != 200 || body["on"] != true || !strings.Contains(body["why"].(string), "turned on by admin") {
		t.Fatalf("turning it on: %d %v", code, body)
	}

	// Not the leader: nothing asked. The leader: asked and kept.
	asked := site.asked.Load()
	if tick(true, now) || site.asked.Load() != asked {
		t.Fatal("a follower asked")
	}
	lead.Store(true)
	if !tick(true, now) {
		t.Fatal("the leader did not ask on start")
	}
	kept, _ := readDoc[updateCheck](st, updateLatestDoc)
	if kept == nil || kept.verified() == nil || kept.Manifest.Version != "1.4.1" || kept.Error != "" {
		t.Fatalf("kept: %+v", kept)
	}
	// Asked again neither at once nor on a restart soon after.
	if tick(false, now.Add(time.Hour)) || tick(true, now.Add(5*time.Minute)) {
		t.Fatal("asked again too soon")
	}
	if !tick(true, now.Add(20*time.Minute)) || !tick(false, now.Add(13*time.Hour)) {
		t.Fatal("not asked when due")
	}

	notice := func(c *http.Client) map[string]any {
		s.notices.drop()
		code, body := call(t, c, env.srv, "GET", "/api/upgrade/notice", "")
		if code != 200 {
			t.Fatalf("notice: %d %v", code, body)
		}
		return body
	}
	avail := func(c *http.Client) string {
		if a, ok := notice(c)["available"].(map[string]any); ok {
			return a["version"].(string)
		}
		return ""
	}
	if b := notice(env.admin); b["version"] != "1.4.0" || avail(env.admin) != "1.4.1" {
		t.Fatalf("the admin's notice: %v", b)
	}
	if avail(viewer) != "" {
		t.Fatal("a viewer sees the update")
	}
	// Dismissed per account and per version.
	if code, _ := call(t, viewer, env.srv, "POST", "/api/upgrade/notice/dismiss", `{"version":"1.4.1"}`); code != 403 {
		t.Fatalf("a viewer dismissed: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/upgrade/notice/dismiss", `{"version":"../x"}`); code != 400 {
		t.Fatalf("a path as a version: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/upgrade/notice/dismiss", `{"version":"1.4.1"}`); code != 200 {
		t.Fatalf("dismiss: %d", code)
	}
	if avail(env.admin) != "" || avail(ops2) != "1.4.1" {
		t.Fatal("the dismissal is not the account's alone")
	}
	site.serve(site.manifest("1.4.2"))
	if !tick(false, now.Add(26*time.Hour)) || avail(env.admin) != "1.4.2" {
		t.Fatal("a newer release does not show again")
	}

	// A failure keeps the last good answer, says what to do, and waits
	// an hour, then longer.
	site.fail(http.StatusBadGateway)
	at := now.Add(40 * time.Hour)
	if !tick(false, at) {
		t.Fatal("not asked")
	}
	kept, _ = readDoc[updateCheck](st, updateLatestDoc)
	if kept.Manifest.Version != "1.4.2" || kept.Failures != 1 || !strings.Contains(kept.Error, "had a problem answering") {
		t.Fatalf("after a failure: %+v", kept)
	}
	if avail(env.admin) != "1.4.2" {
		t.Fatal("a failure hides the last good answer")
	}
	if tick(false, at.Add(30*time.Minute)) || !tick(false, at.Add(61*time.Minute)) {
		t.Fatal("the retry does not wait an hour")
	}
	if tick(false, at.Add(61*time.Minute+90*time.Minute)) {
		t.Fatal("the second retry does not wait longer")
	}

	// A tampered answer: refused, never kept, never shown.
	bad := site.manifest("1.5.0")
	bad.Notes = "changed on the way"
	site.serve(bad)
	if !tick(false, at.Add(10*time.Hour)) {
		t.Fatal("not asked")
	}
	kept, _ = readDoc[updateCheck](st, updateLatestDoc)
	if kept.Manifest.Version != "1.4.2" || !strings.Contains(kept.Error, "never used") {
		t.Fatalf("a tampered answer: %+v", kept)
	}
	// One tampered in the store is not shown either.
	kept.Manifest = &bad
	if err := state.Put(st, updateLatestDoc, kept); err != nil {
		t.Fatal(err)
	}
	if avail(env.admin) != "" || avail(ops2) != "" {
		t.Fatal("a tampered manifest in the store is shown")
	}

	// Off on the page: no ask, no notice, and the page does not ask on
	// its own when opened.
	site.serve(site.manifest("1.4.2"))
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/upgrade/check", `{"check":false}`); code != 200 {
		t.Fatal("turning it off")
	}
	asked = site.asked.Load()
	s.latestMu.Lock()
	s.latestAt = time.Time{}
	s.latestMu.Unlock()
	if tick(true, at.Add(100*time.Hour)) || avail(ops2) != "" {
		t.Fatal("asked or shown while off")
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	if site.asked.Load() != asked || body["check"].(map[string]any)["on"] != false {
		t.Fatalf("the page asked while the check is off (%d asks): %v", site.asked.Load()-asked, body["check"])
	}
	call(t, env.admin, env.srv, "GET", "/api/upgrade?refresh=1", "")
	if site.asked.Load() != asked+1 {
		t.Fatal("Ask now did not ask")
	}
	// The environment wins over the page.
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/upgrade/check", `{"check":true}`); code != 200 {
		t.Fatal("turning it on")
	}
	s.cfg.UpdateCheck = "off"
	s.notices.drop()
	if on, why := s.updatePolicy(updateSetting{Check: ptr(true)}); on || !strings.Contains(why, UpdateCheckEnv) {
		t.Fatalf("the environment: %v %q", on, why)
	}
	if tick(true, at.Add(200*time.Hour)) {
		t.Fatal("asked with LOGLINE_UPDATE_CHECK=off")
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	if !strings.Contains(string(audit), `"event":"upgrade.check"`) {
		t.Error("the switch is not audited")
	}
}

func ptr[T any](v T) *T { return &v }

// TestNoticeView: a running notice nobody refreshed is lost, shown to
// an administrator only, and goes; an ended one shows for a while.
func TestNoticeView(t *testing.T) {
	now := time.Now().UTC()
	run := &upgradeNotice{ID: "x", State: "running", Started: now.Add(-time.Minute), Updated: now.Add(-10 * time.Second)}
	if v := run.view(now, false); v == nil || v.State != "running" {
		t.Fatalf("running: %+v", v)
	}
	stale := *run
	stale.Updated = now.Add(-6 * time.Minute)
	if v := stale.view(now, true); v == nil || v.State != "lost" || !strings.Contains(v.Error, "nothing has heard") {
		t.Fatalf("stale, admin: %+v", v)
	}
	if v := stale.view(now, false); v != nil {
		t.Fatalf("stale, user: %+v", v)
	}
	if v := stale.view(now.Add(10*time.Minute), true); v != nil {
		t.Fatalf("stale long ago: %+v", v)
	}
	old := *run
	old.Started = now.Add(-61 * time.Minute)
	if v := old.view(now, true); v == nil || v.State != "lost" {
		t.Fatalf("past its hour: %+v", v)
	}
	ended := now.Add(-time.Minute)
	done := upgradeNotice{ID: "x", State: "failed", Error: "boom", Started: now.Add(-3 * time.Minute), Updated: ended, Ended: &ended}
	if v := done.view(now, false); v == nil || v.State != "failed" {
		t.Fatalf("failed, just now: %+v", v)
	}
	if v := done.view(now.Add(3*time.Minute), false); v != nil {
		t.Fatalf("failed, a while ago: %+v", v)
	}
	if (*upgradeNotice)(nil).view(now, true) != nil {
		t.Fatal("nil")
	}
}

// TestUpgradeNotice: an upgrade started from the page tells every
// session; the engine that follows the job says when it ends, ok or
// failed, or that it is gone; a cluster node's upgrade is followed
// through its status, and a request the node never takes expires.
func TestUpgradeNotice(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var root string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		root, c.State, c.Version = c.Root, st, "1.4.0"
	})
	p := install.Paths{Root: root}
	// The helper, with a runner whose checks pass at once and whose
	// upgrades end when the test says.
	var (
		mu  sync.Mutex
		end = map[string]string{} // job id: "ok" or an error
	)
	runner := &ops.Runner{Paths: p, Launch: func(id, dir string) (string, error) {
		var j ops.Job
		raw, _ := os.ReadFile(filepath.Join(dir, "job.json"))
		_ = json.Unmarshal(raw, &j)
		if err := os.WriteFile(filepath.Join(dir, "output.log"), []byte("==> Verifying the staged release "+j.Params["version"]+"\n"), 0o600); err != nil {
			return "", err
		}
		if j.Op == "upgrade-staged-check" {
			if err := os.WriteFile(filepath.Join(dir, "stdout"), []byte(`{"kind":"upgrade","ok":true,"checks":[]}`), 0o600); err != nil {
				return "", err
			}
			return "", os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"ended":"`+time.Now().UTC().Format(time.RFC3339)+`","exit":0,"ok":true}`), 0o600)
		}
		return "", nil
	}}
	finish := func(id, outcome string) {
		mu.Lock()
		end[id] = outcome
		mu.Unlock()
		res := `{"ended":"` + time.Now().UTC().Format(time.RFC3339) + `","exit":0,"ok":true}`
		if outcome != "ok" {
			res = `{"ended":"` + time.Now().UTC().Format(time.RFC3339) + `","exit":1,"ok":false,"error":"` + outcome + `"}`
		}
		if err := os.WriteFile(filepath.Join(ops.Dir(p), id, "result.json"), []byte(res), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	install.RegisterHelperAction(ops.HelperAction, 0, ops.HelperFunc(runner))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = install.ServeHelper(ctx, p.HelperSocket(), logx.Discard()) }()
	hc := install.HelperClient{SocketPath: p.HelperSocket()}
	deadline := time.Now().Add(5 * time.Second)
	for hc.Ping(context.Background()) != nil {
		if time.Now().After(deadline) {
			t.Skip("the helper socket did not come up here")
		}
		time.Sleep(20 * time.Millisecond)
	}
	viewer := env.login(t, "viewer", testPassword)
	s := env.server
	running := func(c *http.Client) map[string]any {
		s.notices.drop()
		_, body := call(t, c, env.srv, "GET", "/api/upgrade/notice", "")
		r, _ := body["running"].(map[string]any)
		return r
	}
	upgrade := func() string {
		t.Helper()
		if code, body := call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"upgrade-staged-check","params":{"version":"1.4.1"}}`); code != 202 {
			t.Fatalf("the check: %d %v", code, body)
		}
		time.Sleep(50 * time.Millisecond)
		code, body := call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"upgrade","params":{"version":"1.4.1","confirm":"1.4.1"}}`)
		if code != 202 {
			t.Fatalf("the upgrade: %d %v", code, body)
		}
		return body["id"].(string)
	}
	if running(viewer) != nil {
		t.Fatal("a notice before anything started")
	}
	// A check alone tells nobody.
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"upgrade-staged-check","params":{"version":"1.4.1"}}`); code != 202 {
		t.Fatal("the check")
	}
	if running(viewer) != nil {
		t.Fatal("a check made a notice")
	}

	id := upgrade()
	r := running(viewer)
	if r == nil || r["kind"] != "upgrade" || r["version"] != "1.4.1" || r["from"] != "1.4.0" || r["state"] != "running" || r["job"] != id || r["actor"] != "admin" {
		t.Fatalf("every session is told: %v", r)
	}
	// The job runs: the notice stays running; it ends: done.
	if err := s.noticeTick(ctx, time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if r := running(viewer); r["state"] != "running" {
		t.Fatalf("while it runs: %v", r)
	}
	finish(id, "ok")
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if r := running(viewer); r == nil || r["state"] != "done" {
		t.Fatalf("after it ended: %v", r)
	}

	// A failed upgrade: failed, with the job's words.
	id = upgrade()
	finish(id, "the install failed at ClickHouse")
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if r := running(viewer); r == nil || r["state"] != "failed" || !strings.Contains(r["error"].(string), "ClickHouse") {
		t.Fatalf("a failed upgrade: %v", r)
	}

	// A job the helper no longer knows: lost, for an administrator only.
	s.startNotice(upgradeNotice{ID: "gone", Kind: "rollback", Version: "1.3.0", Job: ops.NewRequestID(time.Now()), Actor: "admin"})
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if r := running(env.admin); r == nil || r["state"] != "lost" || !strings.Contains(r["error"].(string), "gone") {
		t.Fatalf("a lost job, admin: %v", r)
	}
	if r := running(viewer); r != nil {
		t.Fatalf("a lost job, viewer: %v", r)
	}

	// Another node's notice is not this engine's to follow.
	s.startNotice(upgradeNotice{ID: "elsewhere", Kind: "upgrade", Version: "1.4.1", Node: "b", Watcher: "b", Job: "nope", Actor: "admin"})
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if r := running(viewer); r == nil || r["state"] != "running" {
		t.Fatalf("another node's notice: %v", r)
	}

	// A cluster node's request, followed through its status.
	s.cfg.Node = "a"
	req := ops.NewRequestID(time.Now())
	s.startNotice(upgradeNotice{ID: req, Kind: "upgrade", Version: "1.4.1", Node: "a", Watcher: "a", Request: req, Actor: "admin"})
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	status := nodeUpgradeStatus{Node: "a", Request: req, Step: stepUpgrade, Version: "1.4.1", State: "running", Jobs: []nodeUpgradeJob{{Op: "upgrade", ID: "20261118T120000Z-abcd", State: "running"}}, Started: time.Now().UTC(), Updated: time.Now().UTC()}
	if err := writeDoc(st, upgradeStatusPrefix+"a.json", status); err != nil {
		t.Fatal(err)
	}
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if r := running(viewer); r["state"] != "running" || r["job"] != "20261118T120000Z-abcd" || r["node"] != "a" {
		t.Fatalf("the node's job: %v", r)
	}
	status.State, status.Error = "failed", "the install failed"
	if err := writeDoc(st, upgradeStatusPrefix+"a.json", status); err != nil {
		t.Fatal(err)
	}
	if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if r := running(viewer); r["state"] != "failed" || r["error"] != "the install failed" {
		t.Fatalf("the node's job failed: %v", r)
	}
	// A request the node never takes.
	req = ops.NewRequestID(time.Now())
	s.startNotice(upgradeNotice{ID: req, Kind: "upgrade", Version: "1.4.1", Node: "a", Watcher: "a", Request: req, Actor: "admin"})
	if err := s.noticeTick(ctx, time.Now().UTC().Add(upgradeRequestTTL+2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if r := running(env.admin); r == nil || r["state"] != "lost" || !strings.Contains(r["error"].(string), "did not take") {
		t.Fatalf("a request never taken: %v", r)
	}
}

// TestClusterUpgradeNotice: a node's upgrade asked from the Cluster page
// writes the notice every engine of the cluster reads, followed by that
// node's engine, or by the asking node's for the witness it relays to.
// TestNodeRole: the banner names a node by what it does (#361): the
// witness, a data node, an ingest node that holds no events.
func TestNodeRole(t *testing.T) {
	for _, c := range []struct {
		roles []cluster.Role
		want  string
	}{
		{[]cluster.Role{cluster.RoleWitness}, "witness"},
		{cluster.FullNode, "data"},
		{[]cluster.Role{cluster.RoleEngine, cluster.RoleIngest}, "ingest"},
		{[]cluster.Role{cluster.RoleEngine}, ""},
	} {
		if got := nodeRole(cluster.Node{Name: "n", Roles: c.roles}); got != c.want {
			t.Errorf("nodeRole(%v) = %q, want %q", c.roles, got, c.want)
		}
	}
}

func TestClusterUpgradeNotice(t *testing.T) {
	cst, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var root string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		root, c.ClusterState, c.State, c.Version, c.Node = c.Root, cst, cst, "1.4.0", "a"
		c.ReleaseServer = "http://127.0.0.1:1/api/releases"
	})
	p := install.Paths{Root: root}
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline", Created: time.Now().UTC()}
	for _, n := range []cluster.Node{{Name: "w", Addr: "192.0.2.3", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3}, {Name: "a", Addr: "127.0.0.1", Roles: cluster.FullNode, KeeperID: 1}, {Name: "b", Addr: "192.0.2.1", Roles: cluster.FullNode, KeeperID: 2}} {
		if err := m.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := (cluster.Local{Membership: m, This: "a"}).Marshal()
	if err := os.MkdirAll(filepath.Dir(p.ClusterState()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b", "w"} {
		if _, err := cluster.WriteNodeVersions(cst, cluster.NodeVersions{Node: n, Engine: "1.4.0", Seen: time.Now().UTC(), Via: "engine"}); err != nil {
			t.Fatal(err)
		}
	}
	// A check tells nobody; the upgrade does.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/b", `{"step":"check","version":"1.4.1","force":true}`); code != 202 {
		t.Fatalf("the check: %d %v", code, body)
	}
	if n, _ := readDoc[upgradeNotice](cst, upgradeNoticeDoc); n != nil {
		t.Fatalf("a check made a notice: %+v", n)
	}
	if err := cst.Remove(upgradeRequestPrefix + "b.json"); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/b", `{"step":"upgrade","version":"1.4.1","confirm":"1.4.1","force":true}`)
	if code != 202 {
		t.Fatalf("the upgrade: %d %v", code, body)
	}
	n, _ := readDoc[upgradeNotice](cst, upgradeNoticeDoc)
	if n == nil || n.Node != "b" || n.Watcher != "b" || n.Request != body["id"] || n.From != "1.4.0" || n.Kind != "upgrade" || n.Witness || n.Role != "data" {
		t.Fatalf("the node's notice: %+v", n)
	}
	viewer := env.login(t, "viewer", testPassword)
	env.server.notices.drop()
	_, nb := call(t, viewer, env.srv, "GET", "/api/upgrade/notice", "")
	if r, _ := nb["running"].(map[string]any); r == nil || r["node"] != "b" || nb["node"] != "a" {
		t.Fatalf("this engine's sessions: %v", nb)
	}
	// The witness: relayed, and so followed, by the asking node.
	if err := cst.Remove(upgradeRequestPrefix + "b.json"); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/w", `{"step":"upgrade","version":"1.4.1","confirm":"1.4.1","force":true}`); code != 202 {
		t.Fatalf("the witness: %d %v", code, body)
	}
	if n, _ = readDoc[upgradeNotice](cst, upgradeNoticeDoc); n == nil || n.Node != "w" || n.Watcher != "a" || !n.Witness || n.Role != "witness" {
		t.Fatalf("the witness's notice: %+v", n)
	}
}

// writeOldLicense writes a license file as logline.cloud issued them
// before 1.9.0: a block of base64url claims and a signature, wrapped at
// 76 characters. The signature is not a real one; nothing checks it.
func writeOldLicense(t *testing.T, file string, leaseDays int) {
	t.Helper()
	claims := fmt.Sprintf(`{"v":1,"kind":"license","id":"LL-TEST-0001","licensee":"Test Licensee","issued":"2026-11-01T00:00:00Z","expires":"2036-11-01T00:00:00Z","lease_days":%d}`, leaseDays)
	if leaseDays == 0 {
		claims = `{"v":1,"kind":"license","id":"LL-TEST-0001","licensee":"Test Licensee","issued":"2026-11-01T00:00:00Z","expires":"2036-11-01T00:00:00Z"}`
	}
	body := base64.RawURLEncoding.EncodeToString([]byte(claims)) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	var b strings.Builder
	b.WriteString("-----BEGIN LOGLINE LICENSE-----\n")
	for len(body) > 76 {
		b.WriteString(body[:76] + "\n")
		body = body[76:]
	}
	b.WriteString(body + "\n-----END LOGLINE LICENSE-----\n")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(b.String()), 0o640); err != nil {
		t.Fatal(err)
	}
}

// TestOfflineLicense: the update check's default reads the claims of the
// license file a host had before 1.9.0, without checking the signature:
// an offline license (lease_days 0) is true; a leased license, a lease,
// garbage, a half block and no file are false.
func TestOfflineLicense(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "logline.license")
	if offlineLicense(file) {
		t.Fatal("no file is an offline license")
	}
	writeOldLicense(t, file, 0)
	if !offlineLicense(file) {
		t.Fatal("an offline license is not seen")
	}
	writeOldLicense(t, file, 14)
	if offlineLicense(file) {
		t.Fatal("a leased license is offline")
	}
	lease := "-----BEGIN LOGLINE LEASE-----\n" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"kind":"lease","id":"LS-1"}`)) + ".c2ln\n-----END LOGLINE LEASE-----\n"
	kindLease := "-----BEGIN LOGLINE LICENSE-----\n" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"kind":"lease","id":"LS-1"}`)) + ".c2ln\n-----END LOGLINE LICENSE-----\n"
	for name, text := range map[string]string{
		"a lease":           lease,
		"a lease's claims":  kindLease,
		"garbage":           "not a license",
		"no end line":       "-----BEGIN LOGLINE LICENSE-----\n" + base64.RawURLEncoding.EncodeToString([]byte(`{"kind":"license"}`)) + ".c2ln\n",
		"no signature part": "-----BEGIN LOGLINE LICENSE-----\n" + base64.RawURLEncoding.EncodeToString([]byte(`{"kind":"license"}`)) + "\n-----END LOGLINE LICENSE-----\n",
		"claims not base64": "-----BEGIN LOGLINE LICENSE-----\n!!!.c2ln\n-----END LOGLINE LICENSE-----\n",
		"claims not JSON":   "-----BEGIN LOGLINE LICENSE-----\n" + base64.RawURLEncoding.EncodeToString([]byte(`nope`)) + ".c2ln\n-----END LOGLINE LICENSE-----\n",
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if offlineLicense(file) {
			t.Errorf("%s reads as an offline license", name)
		}
	}
}
