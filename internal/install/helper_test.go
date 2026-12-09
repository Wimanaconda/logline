// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/logx"
)

func TestHelperProtocol(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets in a temp dir are unreliable on Windows")
	}
	sock := filepath.Join(t.TempDir(), "h.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The test runs as neither root nor the engine: the peer reads as root.
	old := helperPeer
	helperPeer = func(net.Conn) (int, int, error) { return 0, 1, nil }
	defer func() { helperPeer = old }()
	go func() { _ = ServeHelper(ctx, sock, logx.Discard()) }()
	c := HelperClient{SocketPath: sock}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := c.Ping(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper did not come up")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := c.Restart(ctx, "nope"); err == nil || err.Error() != `unknown service "nope"` {
		t.Fatalf("allowlist: %v", err)
	}
	if resp, err := c.Do(ctx, HelperRequest{Action: "shutdown"}); err != nil || resp.OK {
		t.Fatalf("unknown action accepted: %+v %v", resp, err)
	}
}

// TestHelperPeerCheck: the helper answers root and the engine's user and
// refuses anyone else before reading what they ask, with the line that
// tells them to use sudo; a peer whose credentials cannot be read is
// refused too.
func TestHelperPeerCheck(t *testing.T) {
	const engineUID = 990
	old := helperPeer
	defer func() { helperPeer = old }()
	ask := func(uid int, peerErr error) HelperResponse {
		t.Helper()
		helperPeer = func(net.Conn) (int, int, error) { return uid, 4321, peerErr }
		srv, cli := net.Pipe()
		done := make(chan struct{})
		go func() { handleHelperConn(srv, engineUID, logx.Discard()); close(done) }()
		_ = cli.SetDeadline(time.Now().Add(5 * time.Second)) // best effort: a pipe takes deadlines
		if _, err := cli.Write([]byte(`{"action":"ping"}` + "\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(cli).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		cli.Close()
		<-done
		var resp HelperResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, uid := range []int{0, engineUID} {
		if resp := ask(uid, nil); !resp.OK || resp.Output != "pong" {
			t.Errorf("uid %d: %+v", uid, resp)
		}
	}
	for _, uid := range []int{1000, 65534, engineUID + 1} {
		if resp := ask(uid, nil); resp.OK || resp.Error != HelperRefusal {
			t.Errorf("uid %d answered: %+v", uid, resp)
		}
	}
	if resp := ask(0, errors.New("no credentials")); resp.OK || resp.Error != HelperRefusal {
		t.Errorf("unreadable peer answered: %+v", resp)
	}
	// Without an engine user the helper answers root alone.
	if !helperPeerAllowed(0, -1) || helperPeerAllowed(-1, -1) || helperPeerAllowed(0+engineUID, -1) {
		t.Error("helperPeerAllowed without an engine user")
	}
}

// TestHelperPeerReachesActions: a registered action learns who asked from
// the kernel's credentials, whatever the request says.
func TestHelperPeerReachesActions(t *testing.T) {
	RegisterHelperAction("peer-test", 0, func(ctx context.Context, data string, _ *slog.Logger) (string, error) {
		return strconv.Itoa(HelperPeerUID(ctx)), nil
	})
	defer delete(registeredActions, "peer-test")
	old := helperPeer
	helperPeer = func(net.Conn) (int, int, error) { return 990, 1, nil }
	defer func() { helperPeer = old }()
	srv, cli := net.Pipe()
	go handleHelperConn(srv, 990, logx.Discard())
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second)) // best effort: a pipe takes deadlines
	if _, err := cli.Write([]byte(`{"action":"peer-test","peer":0}` + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(cli).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	cli.Close()
	var resp HelperResponse
	if err := json.Unmarshal(line, &resp); err != nil || resp.Output != "990" {
		t.Errorf("the action saw peer %q (%v)", resp.Output, err)
	}
	if HelperPeerUID(context.Background()) != -1 {
		t.Error("a context outside the helper has a peer")
	}
}

// TestHelperLogCheck: the helper's log on doctor and the Health page:
// nothing yet is ok, a destructive step in the last day warns with what
// it was and who asked, older ones are listed as ok, ten at most.
func TestHelperLogCheck(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	check := func() health.Check {
		c := &checker{p: p, sys: &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}}
		c.helperLog(now)
		if len(c.r) != 1 {
			t.Fatalf("checks: %+v", c.r)
		}
		return c.r[0]
	}
	if got := check(); got.Status != health.OK || !strings.Contains(got.Message, "no restore") {
		t.Errorf("no log: %+v", got)
	}
	for i := 0; i < 12; i++ {
		e := HelperLogEntry{Time: now.Add(-time.Duration(60-i) * time.Hour), Step: "cluster-remove", Command: fmt.Sprintf("logline cluster remove n%d --yes", i), Actor: "alice", Via: "ui", PeerUID: 990}
		if err := AppendHelperLog(p, e, true); err != nil {
			t.Fatal(err)
		}
	}
	if got := check(); got.Status != health.OK || !strings.Contains(got.Message, "the last 10") || strings.Contains(got.Message, "n1 ") || !strings.Contains(got.Message, "first: 2026-11-18 11:00 UTC cluster-remove by alice (ui): logline cluster remove n11") {
		t.Errorf("old steps: %+v", got)
	}
	if err := AppendHelperLog(p, HelperLogEntry{Time: now.Add(-time.Hour), Step: "restore", Command: "logline restore --yes logline-20261120T023000Z", Actor: "mallory", Via: "ui"}, true); err != nil {
		t.Fatal(err)
	}
	got := check()
	if got.Status != health.Warn || !strings.HasPrefix(got.Message, "1 in the last 24 hours") || !strings.Contains(got.Message, "restore by mallory (ui)") {
		t.Errorf("a recent restore: %+v", got)
	}
	entries, err := ReadHelperLog(p, 3)
	if err != nil || len(entries) != 3 || entries[0].Step != "restore" {
		t.Errorf("read: %+v %v", entries, err)
	}
}

func TestHelperClientNoSocket(t *testing.T) {
	c := HelperClient{SocketPath: filepath.Join(t.TempDir(), "missing.sock")}
	if err := c.Ping(context.Background()); err != ErrNoHelper {
		t.Fatalf("want ErrNoHelper, got %v", err)
	}
}

// TestLicenseInstallActionIsInert: since 1.9.0 the helper's
// license-install action, which an engine of the previous release may
// still send during an upgrade, answers ok with the note and writes
// nothing.
func TestLicenseInstallActionIsInert(t *testing.T) {
	out, err := runHelperAction(HelperRequest{Action: "license-install", Data: "-----BEGIN LOGLINE LICENSE-----\nx\n-----END LOGLINE LICENSE-----\n"}, logx.Discard())
	if err != nil || out != NoLicenseNote {
		t.Fatalf("license-install: %q %v", out, err)
	}
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }
