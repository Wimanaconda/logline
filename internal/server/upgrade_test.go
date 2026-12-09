// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

// releaseFixture is a release signed with a key the test trusts, served
// by a fake release server.
func releaseFixture(t *testing.T, version string, bin []byte) (*httptest.Server, release.Manifest) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	restore := signing.SetKeysForTest(append(signing.PublicKeys(), pub)...)
	t.Cleanup(restore)
	s := sha256.Sum256(bin)
	m := release.Sign(release.Manifest{Version: version, Released: "2026-11-20", Notes: "Added: the upgrade from the page.", Signed: time.Now().UTC(),
		Files: []release.File{{Name: release.BinaryName(runtime.GOARCH), SHA256: hex.EncodeToString(s[:])}, {Name: "SHA256SUMS", SHA256: strings.Repeat("a", 64)}}}, priv)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/releases/latest" || r.URL.Path == "/api/releases/"+version {
			json.NewEncoder(w).Encode(m)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, m
}

// TestUpgradeAPI: the page's state (the version, the newest release
// with its notes, what is staged, the record, the rollback, the
// history), services.control only; an upload is kept and described, a
// file that is no release refused, and a manifest that does not sign it
// refused.
func TestUpgradeAPI(t *testing.T) {
	bin := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("1.4.1"), 1000)...)
	var root string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		root, c.Version = c.Root, "1.4.0"
	})
	// After newTest, whose license fixture sets the trusted keys.
	rs, m := releaseFixture(t, "1.4.1", bin)
	env.server.cfg.ReleaseServer = rs.URL + "/api/releases"
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/upgrade", ""); code != 403 {
		t.Fatalf("a viewer reads the upgrade page: %d", code)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	if code != 200 || body["version"] != "1.4.0" || body["newer"] != true || body["licensed"] != true {
		t.Fatalf("state: %d %v", code, body)
	}
	if l := body["latest"].(map[string]any); l["version"] != "1.4.1" || l["notes"] != "Added: the upgrade from the page." {
		t.Errorf("latest: %v", l)
	}
	if rb := body["rollback"].(map[string]any); rb["possible"] != false || !strings.Contains(rb["why"].(string), "no upgrade") {
		t.Errorf("rollback with no record: %v", rb)
	}

	// A staged release, an upgrade's record, the kept binary, the history.
	p := install.Paths{Root: root}
	if _, err := (release.Staging{Dir: p.Upgrades()}).Put(bytes.NewReader(bin), m, runtime.GOARCH, "logline.cloud", "admin", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.OptBin(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.PreviousEngine(), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	rec := install.UpgradeRecord{At: time.Now().UTC(), FromEngine: "1.3.0", ToEngine: "1.4.0", PreviousBinary: p.PreviousEngine(), Backup: filepath.Join(p.Backups(), "pre-upgrade-20261120T120000Z.tar.gz"), Outcome: "ok"}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(p.UpgradeRecord(), data, 0o644); err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(install.HistoryEntry{UpgradeRecord: rec, Kind: "upgrade", Ended: time.Now().UTC(), Actor: "admin", Via: "ui"})
	if err := os.WriteFile(p.UpgradeHistory(), append(line, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	if st := body["staged"].([]any); len(st) != 1 || st[0].(map[string]any)["manifest"].(map[string]any)["version"] != "1.4.1" {
		t.Errorf("staged: %v", body["staged"])
	}
	if rb := body["rollback"].(map[string]any); rb["possible"] != true || rb["to"] != "1.3.0" || rb["backup"] != "pre-upgrade-20261120T120000Z.tar.gz" || rb["recorded"] != nil {
		t.Errorf("rollback: %v", rb)
	}
	// A record whose label is not what the kept binary reports (a binary
	// replaced by hand before the upgrade): the rollback is labelled by
	// the binary, the record's word kept beside it (#361).
	oldKept := keptVersion
	keptVersion = func(_ context.Context, path string) string {
		if path == p.PreviousEngine() {
			return "1.3.5-dev"
		}
		return ""
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	keptVersion = oldKept
	if rb := body["rollback"].(map[string]any); rb["to"] != "1.3.5-dev" || rb["recorded"] != "1.3.0" {
		t.Errorf("rollback by the kept binary: %v", rb)
	}
	if rec := body["record"].(map[string]any); rec["from_engine"] != "1.3.5-dev" || rec["from_engine_recorded"] != "1.3.0" {
		t.Errorf("record by the kept binary: %v", rec)
	}
	if h := body["history"].([]any); len(h) != 1 || h[0].(map[string]any)["kind"] != "upgrade" || h[0].(map[string]any)["via"] != "ui" {
		t.Errorf("history: %v", body["history"])
	}

	// Uploads.
	if code, _ := call(t, viewer, env.srv, "POST", "/api/upgrade/uploads?name=x", string(bin)); code != 403 {
		t.Fatalf("a viewer uploads: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/upgrade/uploads?name=evil.sh", "#!/bin/sh\necho hi\n")
	if code != 422 || !strings.Contains(body["error"].(string), "neither a Linux binary") {
		t.Fatalf("a script: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/upgrade/uploads?name=../../logline-linux-amd64", string(bin))
	if code != 201 || body["match"] != "1.4.1" {
		t.Fatalf("upload: %d %v", code, body)
	}
	up := body["upload"].(map[string]any)
	id := up["id"].(string)
	if up["name"] != "logline-linux-amd64" || up["kind"] != "binary" || up["size"] != float64(len(bin)) {
		t.Errorf("upload: %v", up)
	}
	if _, err := os.Stat(filepath.Join(p.UpgradeUploads(), id, release.UploadFile)); err != nil {
		t.Errorf("the upload is not kept: %v", err)
	}
	// A manifest that does not list this binary's sum is refused.
	other := m
	other.Notes = "changed"
	od, _ := json.Marshal(other)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/upgrade/uploads/"+id+"/manifest", string(od)); code != 422 || !strings.Contains(body["error"].(string), "signature") {
		t.Errorf("a manifest that does not verify: %d %v", code, body)
	}
	md, _ := json.Marshal(m)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/upgrade/uploads/"+id+"/manifest", string(md)); code != 200 || body["version"] != "1.4.1" {
		t.Errorf("the manifest: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/upgrade/uploads/..%2f..%2fx/manifest", string(md)); code != 404 {
		t.Errorf("a path as an upload: %d", code)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/upgrade", "")
	if u := body["uploads"].([]any); len(u) != 1 || u[0].(map[string]any)["manifest"] != true {
		t.Errorf("uploads: %v", body["uploads"])
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	if !strings.Contains(string(audit), `"event":"upgrade.upload"`) {
		t.Errorf("the upload is not audited:\n%s", audit)
	}
}

// TestClusterUpgradeRequests: the witness is refused with its shell
// steps; a node out of the order is refused unless forced; a request is
// taken by its node's engine, which runs the jobs through its helper and
// writes what they print, and one node runs at a time.
func TestClusterUpgradeRequests(t *testing.T) {
	cst, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var root string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"c\"]\n[\"UInt8\"]\n")
	}, func(c *Config) {
		root, c.ClusterState, c.Version = c.Root, cst, "1.4.0"
		c.LeaseHolder = func() (string, bool, error) { return "b", true, nil }
		c.ReleaseServer = "http://127.0.0.1:1/api/releases"
	})
	p := install.Paths{Root: root}
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline", Created: time.Now().UTC()}
	for i, n := range []cluster.Node{{Name: "w", Addr: "192.0.2.3", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3}, {Name: "a", Addr: "127.0.0.1", Roles: cluster.FullNode, KeeperID: 1}, {Name: "b", Addr: "192.0.2.1", Roles: cluster.FullNode, KeeperID: 2}} {
		_ = i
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
	for _, n := range []string{"a", "b"} {
		if _, err := cluster.WriteNodeVersions(cst, cluster.NodeVersions{Node: n, Engine: "1.4.0", Seen: time.Now().UTC(), Via: "engine"}); err != nil {
			t.Fatal(err)
		}
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/w", `{"step":"check","version":"1.4.1"}`)
	if code != 409 || body["kind"] != "witness" || !strings.Contains(body["error"].(string), "sudo ./logline upgrade") {
		t.Fatalf("the witness: %d %v", code, body)
	}
	// The witness has no record: it goes first.
	code, body = call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/a", `{"step":"check","version":"1.4.1"}`)
	if code != 409 || body["kind"] != "order" || body["next"] != "w" {
		t.Fatalf("out of order: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/a", `{"step":"upgrade","version":"1.4.1","confirm":"1.4.0"}`); code != 400 || !strings.Contains(body["error"].(string), "type the version") {
		t.Fatalf("an upgrade without the version typed: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/a", `{"step":"check","version":"../x","force":true}`); code != 400 {
		t.Fatalf("a path as a version: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/a", `{"step":"check","version":"1.4.1","force":true}`)
	if code != 202 || body["node"] != "a" || body["from"] != "a" || body["actor"] != "admin" {
		t.Fatalf("a forced check: %d %v", code, body)
	}
	reqID := body["id"].(string)
	// Another request while that one waits is refused: one at a time.
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/b", `{"step":"check","version":"1.4.1","force":true}`); code != 409 {
		t.Fatalf("a second request: %d", code)
	}

	// The node's engine takes it: the helper with a runner whose jobs
	// print what the command would and end at once.
	runner := &ops.Runner{Paths: p, Launch: func(id, dir string) (string, error) {
		var j ops.Job
		raw, _ := os.ReadFile(filepath.Join(dir, "job.json"))
		_ = json.Unmarshal(raw, &j)
		out := "==> [1/3] The release's manifest\n"
		if j.Op == "upgrade-staged-check" || j.Op == "cluster-witness-upgrade" {
			out = "==> Verifying the staged release 1.4.1\n"
			if err := os.WriteFile(filepath.Join(dir, "stdout"), []byte(`{"kind":"upgrade","ok":true,"checks":[]}`), 0o600); err != nil {
				return "", err
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "output.log"), []byte(out), 0o600); err != nil {
			return "", err
		}
		return "", os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"ended":"`+time.Now().UTC().Format(time.RFC3339)+`","exit":0,"ok":true}`), 0o600)
	}}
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
	var st *nodeUpgradeStatus
	for i := 0; i < 10; i++ {
		if err := env.server.clusterUpgradeTick(context.Background(), cst, "a"); err != nil {
			t.Fatal(err)
		}
		if st, _ = readDoc[nodeUpgradeStatus](cst, upgradeStatusPrefix+"a.json"); st != nil && st.State != "running" {
			break
		}
	}
	if st == nil || st.State != "done" || st.Request != reqID || len(st.Jobs) != 2 || st.Jobs[0].Op != "upgrade-fetch" || st.Jobs[1].Op != "upgrade-staged-check" ||
		!strings.Contains(st.Output, "logline upgrade --staged=1.4.1 --check --json --force") || !strings.Contains(st.Stdout, `"ok":true`) || st.Engine != "1.4.0" {
		t.Fatalf("status: %+v", st)
	}
	// Another tick does nothing more; the page reads it.
	if err := env.server.clusterUpgradeTick(context.Background(), cst, "a"); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/cluster/upgrades", "")
	if code != 200 || len(body["nodes"].([]any)) != 3 {
		t.Fatalf("upgrades: %d %v", code, body)
	}
	jobs, _ := runner.List()
	if len(jobs) != 2 || jobs[0].Actor != "admin (from a)" || jobs[0].Via != "cluster" {
		t.Errorf("the jobs: %+v", jobs)
	}

	// A request older than its time is not run.
	old := nodeUpgradeRequest{ID: ops.NewRequestID(time.Now()), Node: "a", Step: stepUpgrade, Version: "1.4.1", Actor: "admin", From: "b", At: time.Now().Add(-time.Hour)}
	if err := writeDoc(cst, upgradeRequestPrefix+"a.json", old); err != nil {
		t.Fatal(err)
	}
	if err := env.server.clusterUpgradeTick(context.Background(), cst, "a"); err != nil {
		t.Fatal(err)
	}
	if st, _ = readDoc[nodeUpgradeStatus](cst, upgradeStatusPrefix+"a.json"); st.State != "expired" || st.Request != old.ID {
		t.Errorf("an old request: %+v", st)
	}

	// The witness (#330): on 1.3.0 it takes no request from the page; on
	// 1.4.0 the node whose page asked runs the jobs, relaying through
	// Keeper: the release fetched here first, then the relay.
	if _, err := cluster.WriteNodeVersions(cst, cluster.NodeVersions{Node: "w", Engine: "1.3.0", Seen: time.Now().UTC(), Via: "keeper"}); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/w", `{"step":"check","version":"1.4.1"}`); code != 409 || !strings.Contains(body["error"].(string), "1.4.0 and later") {
		t.Fatalf("a 1.3.0 witness: %d %v", code, body)
	}
	if _, err := cluster.WriteNodeVersions(cst, cluster.NodeVersions{Node: "w", Engine: "1.4.0", Seen: time.Now().UTC(), Via: "keeper"}); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/cluster/upgrades/w", `{"step":"check","version":"1.4.1","force":true}`)
	if code != 202 || body["node"] != "w" || body["from"] != "a" {
		t.Fatalf("the witness's check: %d %v", code, body)
	}
	// Another node's engine leaves it alone; this one relays it.
	if err := env.server.witnessUpgradeTick(context.Background(), cst, "b", "w"); err != nil {
		t.Fatal(err)
	}
	if st, _ = readDoc[nodeUpgradeStatus](cst, upgradeStatusPrefix+"w.json"); st != nil {
		t.Fatalf("b took a's relay: %+v", st)
	}
	for i := 0; i < 10; i++ {
		if err := env.server.witnessUpgradeTick(context.Background(), cst, "a", "w"); err != nil {
			t.Fatal(err)
		}
		if st, _ = readDoc[nodeUpgradeStatus](cst, upgradeStatusPrefix+"w.json"); st != nil && st.State != "running" {
			break
		}
	}
	if st == nil || st.State != "done" || len(st.Jobs) != 2 || st.Jobs[0].Op != "upgrade-fetch" || st.Jobs[1].Op != "cluster-witness-upgrade" ||
		!strings.Contains(st.Output, "logline cluster witness-upgrade --node=w --step=check --request=") || !strings.Contains(st.Output, "--force") || !strings.Contains(st.Stdout, `"ok":true`) {
		t.Fatalf("the witness's status: %+v", st)
	}
}
