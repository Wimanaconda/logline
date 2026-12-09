// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/agent"
)

// upgradeRig is an installed agent (the swap layout, which works on every
// system) and an engine that serves builds.
type upgradeRig struct {
	t       *testing.T
	srv     *httptest.Server
	builds  map[string]string // path -> content
	program string
	local   *Local
	exits   []int
}

func newUpgradeRig(t *testing.T) *upgradeRig {
	r := &upgradeRig{t: t, builds: map[string]string{}}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer ag1.s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, ok := r.builds[req.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(b))
	}))
	t.Cleanup(r.srv.Close)
	dir := t.TempDir()
	r.program = filepath.Join(dir, "bin", "logline-agent")
	os.MkdirAll(filepath.Dir(r.program), 0o755)
	os.WriteFile(r.program, []byte("build 1.0.0"), 0o755)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.srv.Certificate().Raw}))
	r.local = &Local{Servers: []string{r.srv.URL}, CA: ca, StateDir: filepath.Join(dir, "state")}
	// The trial reads the new file: the version must be in it.
	old := trialBuild
	trialBuild = func(_ context.Context, path, version string, _ *Local) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), version) {
			return errors.New("the new build says it is " + string(b))
		}
		return nil
	}
	t.Cleanup(func() { trialBuild = old })
	return r
}

// agentAt is the agent at a version, as the service would start it.
func (r *upgradeRig) agentAt(version string) *Agent {
	a, err := New(r.local, version, quiet)
	if err != nil {
		r.t.Fatal(err)
	}
	a.client.SetIdentity(&Identity{ID: "ag1", Secret: "s3cret"})
	a.Layout = &Layout{Program: r.program}
	a.Exit = func(code int) { r.exits = append(r.exits, code) }
	return a
}

func (r *upgradeRig) offer(version, content string) *agent.Upgrade {
	path := agent.PathPrefix + "/builds/test/" + version
	r.builds[path] = content
	sum := sha256.Sum256([]byte(content))
	return &agent.Upgrade{Version: version, Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))}
}

func (r *upgradeRig) running() string {
	b, _ := os.ReadFile(r.program)
	return string(b)
}

func TestUpgrade(t *testing.T) {
	r := newUpgradeRig(t)
	ctx := context.Background()

	// A build whose sum is not the announced one is not switched to.
	bad := r.offer("2.0.0", "build 2.0.0")
	bad.SHA256 = strings.Repeat("0", 64)
	a := r.agentAt("1.0.0")
	if err := a.doUpgrade(ctx, bad); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a wrong sum: %v", err)
	}
	if r.running() != "build 1.0.0" || len(r.exits) != 0 {
		t.Fatalf("switched after a wrong sum: %q %v", r.running(), r.exits)
	}
	// One that says another version fails its trial.
	liar := r.offer("2.0.0", "build 9.9.9")
	if err := a.doUpgrade(ctx, liar); err == nil {
		t.Fatal("a build of another version was switched to")
	}

	// The upgrade: downloaded, checked, switched, the agent exits.
	u := r.offer("2.0.0", "build 2.0.0")
	if err := a.doUpgrade(ctx, u); err != nil {
		t.Fatal(err)
	}
	if r.running() != "build 2.0.0" || len(r.exits) != 1 || r.exits[0] != upgradeExitCode {
		t.Fatalf("after the switch: %q %v", r.running(), r.exits)
	}
	if b, _ := os.ReadFile(r.program + ".old"); string(b) != "build 1.0.0" {
		t.Errorf("the old build kept: %q", b)
	}
	// The new build starts and confirms at its first check-in.
	n := r.agentAt("2.0.0")
	if n.checkUpgrade() {
		t.Fatal("the new build switched back at its first start")
	}
	n.upgradeCheckedIn(true)
	if _, err := os.Stat(filepath.Join(r.local.StateDir, upgradeMarkerFile)); !os.IsNotExist(err) {
		t.Errorf("upgrade.json left after the confirmation: %v", err)
	}
	if st, _ := n.upgradeState.Load().(string); !strings.HasPrefix(st, "upgraded from 1.0.0") {
		t.Errorf("state: %q", st)
	}

	// A build that does not get as far as a check-in is switched back
	// after three starts, and the old one records it as failed.
	u3 := r.offer("3.0.0", "build 3.0.0")
	if err := n.doUpgrade(ctx, u3); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= upgradeMaxStarts; i++ {
		if r.agentAt("3.0.0").checkUpgrade() {
			t.Fatalf("switched back at start %d", i)
		}
	}
	if !r.agentAt("3.0.0").checkUpgrade() {
		t.Fatal("not switched back after too many starts")
	}
	if r.running() != "build 2.0.0" {
		t.Fatalf("after the switch back: %q", r.running())
	}
	old := r.agentAt("2.0.0")
	if old.checkUpgrade() {
		t.Fatal("the old build switched again")
	}
	if !old.failedRecently("3.0.0") {
		t.Error("3.0.0 not recorded as failed")
	}
	if st, _ := old.upgradeState.Load().(string); !strings.Contains(st, "was undone") {
		t.Errorf("state: %q", st)
	}
	// It is not offered again soon.
	before := len(r.exits)
	old.upgrade(ctx, u3)
	if old.upgrading.Load() || len(r.exits) != before {
		t.Error("a failed version was tried again")
	}

	// An agent not run as an installed service says so.
	plain := r.agentAt("2.0.0")
	plain.Layout = nil
	plain.upgrade(ctx, r.offer("4.0.0", "build 4.0.0"))
	if st, _ := plain.upgradeState.Load().(string); !strings.Contains(st, "not run as an installed service") {
		t.Errorf("state: %q", st)
	}
}

// TestUpgradeLinked: the Linux layout, a link to a version's directory.
func TestUpgradeLinked(t *testing.T) {
	r := newUpgradeRig(t)
	home := t.TempDir()
	v1 := filepath.Join(home, "versions", "1.0.0")
	os.MkdirAll(v1, 0o755)
	os.WriteFile(filepath.Join(v1, "logline-agent"), []byte("build 1.0.0"), 0o755)
	cur := filepath.Join(home, "current")
	if err := os.Symlink(filepath.Join("versions", "1.0.0"), cur); err != nil {
		t.Skip("symbolic links are not available here: ", err)
	}
	layout := &Layout{Versions: filepath.Join(home, "versions"), Current: cur}
	a := r.agentAt("1.0.0")
	a.Layout = layout
	if err := a.doUpgrade(context.Background(), r.offer("2.0.0", "build 2.0.0")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(cur, "logline-agent")); string(b) != "build 2.0.0" {
		t.Fatalf("current runs %q", b)
	}
	n := r.agentAt("2.0.0")
	n.Layout = layout
	n.checkUpgrade()
	n.upgradeCheckedIn(true)
	// Two builds kept: the running one and the one before.
	os.MkdirAll(filepath.Join(home, "versions", "0.9.0"), 0o755)
	n.pruneBuilds(&upgradeMarker{To: "2.0.0", Prev: filepath.Join("versions", "1.0.0")})
	ents, _ := os.ReadDir(filepath.Join(home, "versions"))
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "1.0.0,2.0.0" {
		t.Errorf("versions kept: %v", names)
	}
}

// TestRollbackKeepsProxyReadable: with a proxy setting in agent.json, a
// rollback to a build before 1.6 (1.5.0 was released without proxy
// support, and refuses the file) is refused and
// says why; one to a build that reads it goes ahead.
func TestRollbackKeepsProxyReadable(t *testing.T) {
	r := newUpgradeRig(t)
	r.local.Proxy = &agent.Proxy{Mode: agent.ProxySystem}
	os.WriteFile(r.program+".old", []byte("the build before"), 0o755)
	old := buildVersion
	t.Cleanup(func() { buildVersion = old })
	for _, c := range []struct {
		prev string
		ok   bool
	}{{"1.4.0", false}, {"1.5.0", false}, {"1.5.1", false}, {"", false}, {"1.6.0", true}} {
		buildVersion = func(string) string { return c.prev }
		a := r.agentAt("1.6.1")
		err := a.rollbackUpgrade(context.Background(), "a test")
		if (err == nil) != c.ok {
			t.Errorf("back to %q: %v", c.prev, err)
		}
		if !c.ok && !strings.Contains(a.Status().UpgradeState, "proxy set environment") {
			t.Errorf("back to %q: the state says %q", c.prev, a.Status().UpgradeState)
		}
		if c.ok {
			waitFor(t, "the switch", func() bool { return r.running() == "the build before" })
		}
	}
}

func TestNewProblems(t *testing.T) {
	known := []string{"input lab/journal: journalctl is not on this host"}
	out := "problem: input lab/journal: journalctl is missing\nlogline-agent: 1 problems\n"
	if got := newProblems(out, known); len(got) != 0 {
		t.Errorf("a known input's problem in other words: %v", got)
	}
	out = "problem: input lab/journal: x\nproblem: client: bad CA\n"
	if got := newProblems(out, known); len(got) != 1 || got[0] != "client: bad CA" {
		t.Errorf("a new problem: %v", got)
	}
	if got := newProblems("panic: boom", known); len(got) != 1 {
		t.Errorf("a crash: %v", got)
	}
}
