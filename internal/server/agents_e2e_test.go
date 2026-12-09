// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agentbuilds"
)

// buildAgent builds the real agent at a version.
func buildAgent(t *testing.T, dir, version string) string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool to build the agent with")
	}
	out := filepath.Join(dir, "logline-agent-"+version)
	cmd := exec.Command(gobin, "build", "-o", out, "-ldflags", "-X main.version="+version, "./cmd/logline-agent")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the agent %s: %v\n%s", version, err, b)
	}
	return out
}

// agentBuildsOf is a builds directory holding one program for this
// platform, as mkagents writes it.
func agentBuildsOf(t *testing.T, program, version string) *agentbuilds.Set {
	t.Helper()
	raw, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(raw)
	zw.Close()
	name := "logline-agent-linux-" + runtime.GOARCH + ".gz"
	if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	m := agentbuilds.Manifest{Version: version, Builds: []agentbuilds.Build{{OS: "linux", Arch: runtime.GOARCH, Version: version, File: name,
		Size: int64(b.Len()), RawSize: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])}}}
	data, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, agentbuilds.ManifestFile), data, 0o644)
	set, err := agentbuilds.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// TestRealAgentLifecycle runs the real agent binary, installed in the
// Linux layout under a supervisor that starts it again whenever it
// exits (as systemd does), against the engine: a restart from the page,
// a configuration whose input fails on the host gone back from by the
// agent and the rollout halted, an upgrade to the engine's build and a
// rollback to the build before.
func TestRealAgentLifecycle(t *testing.T) {
	work := t.TempDir()
	oldV, newV := "1.6.1-e2e.1", "1.6.1-e2e.2" // above 1.6, the first agent that reads trust_unsigned_builds
	oldBin := buildAgent(t, work, oldV)
	newBin := buildAgent(t, work, newV)
	e := newAgentsEnv(t, func(c *Config) { c.AgentBuilds = agentBuildsOf(t, newBin, newV) })

	// The install: /opt/logline-agent's layout under a temporary home.
	home := filepath.Join(work, "home")
	vdir := filepath.Join(home, "versions", oldV)
	os.MkdirAll(vdir, 0o755)
	raw, _ := os.ReadFile(oldBin)
	if err := os.WriteFile(filepath.Join(vdir, "logline-agent"), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("versions", oldV), filepath.Join(home, "current")); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(work, "app.log")
	os.WriteFile(logPath, []byte("first\n"), 0o644)
	code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-groups/all", `{"inputs":[{"id":"app","type":"file","paths":[`+strconv.Quote(logPath)+`],"start_at":"beginning"}],"settings":{"checkin_s":10}}`)
	if code != 200 {
		t.Fatalf("group: %d %v", code, body)
	}
	_, body = call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"e2e"}`)
	state := filepath.Join(work, "state")
	cfg, _ := json.Marshal(map[string]any{"servers": []string{e.tls.URL}, "ca": e.caPEM, "enroll_key": body["value"], "state_dir": state, "name": "e2e-01",
		// The test builds its agents without the release key, as an
		// operator with mkagents does; a build that carries the key takes
		// them only so (D-SEC-5). The refusal is internal/agentd's test.
		"trust_unsigned_builds": true})
	agentJSON := filepath.Join(work, "agent.json")
	os.WriteFile(agentJSON, cfg, 0o600)

	// The supervisor. PATH holds no journalctl, so a journal input
	// cannot run on this "host".
	ctx, cancel := context.WithCancel(context.Background())
	var starts atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			cmd := exec.CommandContext(ctx, filepath.Join(home, "current", "logline-agent"), "run", "--config", agentJSON)
			cmd.Env = []string{"LOGLINE_AGENT_HOME=" + home, "PATH=" + work, "HOME=" + work}
			starts.Add(1)
			cmd.Run() // the exit is the restart's cue
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}()
	defer func() {
		cancel()
		<-done
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(state, "agent.log")); err == nil {
				t.Logf("agent.log:\n%s", b)
			}
		}
	}()

	var id string
	agentRow := func() map[string]any {
		_, b := call(t, e.admin, e.srv, "GET", "/api/agent-fleet?q=name:e2e-01", "")
		rows, _ := b["agents"].([]any)
		if len(rows) == 0 {
			return nil
		}
		return rows[0].(map[string]any)
	}
	waitUntil2(t, 60*time.Second, func() bool {
		r := agentRow()
		if r == nil || r["version"] != oldV || r["actions"] != true {
			return false
		}
		id = r["id"].(string)
		_, d := call(t, e.admin, e.srv, "GET", "/api/agents/"+id, "")
		return d["config"].(map[string]any)["current"] == true && d["config"].(map[string]any)["reported"] != ""
	})
	job := func(action, args string) string {
		code, body := call(t, e.admin, e.srv, "POST", "/api/agent-actions", `{"action":"`+action+`","ids":["`+id+`"]`+args+`}`)
		if code != 201 {
			t.Fatalf("%s: %d %v", action, code, body)
		}
		return body["job"].(map[string]any)["id"].(string)
	}
	jobDone := func(jid string, d time.Duration) map[string]any {
		var a map[string]any
		waitUntil2(t, d, func() bool {
			_, b := call(t, e.admin, e.srv, "GET", "/api/agent-actions/"+jid, "")
			j := b["job"].(map[string]any)
			a = j["agents"].([]any)[0].(map[string]any)
			return j["state"] == "done"
		})
		return a
	}

	// A restart: the agent exits, the supervisor starts it again, and its
	// first check-in says so.
	before := starts.Load()
	a := jobDone(job("restart", ""), 60*time.Second)
	if a["state"] != "done" || !strings.HasPrefix(a["message"].(string), "restarted") || starts.Load() <= before {
		t.Fatalf("restart: %v, %d starts", a, starts.Load())
	}

	// A configuration whose journal input cannot run here: the agent goes
	// back from it within its trial, and the rollout halts.
	if code, b := call(t, e.admin, e.srv, "PUT", "/api/agent-configs/journal", `{"inputs":[{"id":"sys","type":"journald"}]}`); code != 200 {
		t.Fatalf("config: %d %v", code, b)
	}
	if code, b := call(t, e.admin, e.srv, "POST", "/api/agent-groups/all/configs/journal", `{"version":1,"health_s":10}`); code != 201 {
		t.Fatalf("deploy: %d %v", code, b)
	}
	waitUntil2(t, 90*time.Second, func() bool {
		_, b := call(t, e.admin, e.srv, "GET", "/api/agent-config-rollouts", "")
		ro := b["rollouts"].([]any)[0].(map[string]any)
		return ro["state"] == "halted" && strings.Contains(ro["why"].(string), "went back")
	})
	waitUntil2(t, 60*time.Second, func() bool {
		_, d := call(t, e.admin, e.srv, "GET", "/api/agents/"+id, "")
		c := d["config"].(map[string]any)
		ins, _ := d["inputs"].([]any)
		return c["current"] == true && len(ins) == 1 && c["rolled_back"] != ""
	})
	_, b := call(t, e.admin, e.srv, "GET", "/api/agents/"+id+"/history", "")
	if !strings.Contains(fmt.Sprint(b["entries"]), "configuration rolled back") {
		t.Errorf("history: %v", b["entries"])
	}

	// An upgrade to the engine's build, then a rollback to the one
	// before.
	a = jobDone(job("upgrade", ""), 120*time.Second)
	if a["state"] != "done" || agentRow()["version"] != newV {
		t.Fatalf("upgrade: %v, row %v", a, agentRow())
	}
	if link, _ := os.Readlink(filepath.Join(home, "current")); !strings.HasSuffix(link, newV) {
		t.Errorf("current is %s", link)
	}
	a = jobDone(job("rollback", ""), 120*time.Second)
	if a["state"] != "done" || agentRow()["version"] != oldV {
		t.Fatalf("rollback: %v, row %v", a, agentRow())
	}
	t.Logf("restart, a configuration gone back from, an upgrade and a rollback; the agent started %d times", starts.Load())
}
