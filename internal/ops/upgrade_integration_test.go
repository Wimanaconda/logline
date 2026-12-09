// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package ops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/release"
)

// TestUpgradeBetweenBuilds upgrades a rehearsal host from one build of
// logline to another and back, the way the Upgrade page does: two
// builds that differ in main.version (1.4.0 and 1.4.1), both trusting a
// test key for releases (release.BuildKey); 1.4.0 installed; 1.4.1 and
// its signed manifest uploaded into the engine's directory and staged by
// the helper's step; the check as a job, whose JSON says what moves; the
// upgrade as a job, with its pre-upgrade backup, the swap of the binary
// and the version the installed binary then reports; the rollback's
// check, held to the version it goes back to; the rollback, after which
// the installed binary is 1.4.0 again; and the history of both.
func TestUpgradeBetweenBuilds(t *testing.T) {
	if testing.Short() {
		t.Skip("builds logline twice")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the rehearsal runs the binary it installs, a Linux one")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)
	bins := t.TempDir()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	build := func(v string) string {
		out := filepath.Join(bins, "logline-"+v+exe)
		cmd := exec.Command("go", "build", "-o", out, "-ldflags", "-X main.version="+v+" -X github.com/Wimanaconda/logline/internal/release.BuildKey="+keyHex, "../../cmd/logline")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", v, err, b)
		}
		return out
	}
	oldBin, newBin := build("1.4.0"), build("1.4.1")
	root := t.TempDir()
	p := install.Paths{Root: root}
	run := func(bin string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = strings.NewReader("")
		b, err := cmd.CombinedOutput()
		return string(b), err
	}

	// 1.4.0, installed in the rehearsal root.
	if out, err := run(oldBin, "install", "--root", root, "--yes", "--accept-license", "--name", "logs.example.test", "--profile", "small"); err != nil {
		t.Fatalf("install 1.4.0: %v\n%s", err, out)
	}
	version := func() string {
		out, err := run(p.Engine(), "version")
		if err != nil {
			t.Fatalf("%s version: %v\n%s", p.Engine(), err, out)
		}
		return strings.TrimSpace(out)
	}
	if v := version(); v != "1.4.0" {
		t.Fatalf("installed %s, want 1.4.0", v)
	}

	// The jobs run as the helper runs them, with the rehearsal's root
	// added to the arguments the allowlist built, and the installed
	// binary as the job's command, as `logline ops-run` has it.
	var wg sync.WaitGroup
	runner := &Runner{Paths: p, Alive: func(string) bool { return true }, Launch: func(id, dir string) (string, error) {
		var j Job
		if err := readJSON(filepath.Join(dir, "job.json"), &j); err != nil {
			return "", err
		}
		j.Args = append(j.Args, "--root="+root)
		if err := writeJSON(filepath.Join(dir, "job.json"), &j); err != nil {
			return "", err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = RunJob(context.Background(), p, dir, p.Engine(), nil) // the result is the job's
		}()
		return "logline-op-" + id, nil
	}}
	job := func(op string, params Params) *Job {
		t.Helper()
		j, err := runner.Start(Request{Op: op, Params: params, Actor: "admin"})
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		wg.Wait()
		got, err := runner.Status(j.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// The upload, as the engine keeps it: 1.4.1's binary and its manifest.
	newBytes, err := os.ReadFile(newBin)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(newBytes)
	m := release.Sign(release.Manifest{Version: "1.4.1", Released: "2026-11-20", Notes: "Added: a test release.", Signed: time.Now().UTC(),
		Files: []release.File{{Name: release.BinaryName(runtime.GOARCH), SHA256: hex.EncodeToString(s[:])}}}, priv)
	upload := func(id string, data []byte, withManifest bool) {
		dir := filepath.Join(p.UpgradeUploads(), id)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, release.UploadFile), data, 0o640); err != nil {
			t.Fatal(err)
		}
		meta, _ := json.Marshal(release.UploadMeta{ID: id, Name: release.BinaryName(runtime.GOARCH), Size: int64(len(data)), Kind: "binary", At: time.Now().UTC()})
		if err := os.WriteFile(filepath.Join(dir, release.UploadMetaFile), meta, 0o640); err != nil {
			t.Fatal(err)
		}
		if withManifest {
			md, _ := json.Marshal(m)
			if err := os.WriteFile(filepath.Join(dir, release.UploadManifestFile), md, 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A file that is not the signed binary is not staged.
	upload("20261120T120000Z-aaaaaa", append([]byte{0x7f, 'E', 'L', 'F'}, []byte("something else")...), true)
	if j := job("upgrade-stage", Params{"upload": "20261120T120000Z-aaaaaa"}); j.State != "failed" || !strings.Contains(j.Output, "the signed manifest says") {
		t.Fatalf("a file that is not the release was staged: %+v", j)
	}
	upload("20261120T120001Z-bbbbbb", newBytes, true)
	if j := job("upgrade-stage", Params{"upload": "20261120T120001Z-bbbbbb", "version": "1.4.1"}); j.State != "done" || !strings.Contains(j.Output, "staged at") {
		t.Fatalf("stage: %+v", j)
	}
	if _, err := os.Stat(filepath.Join(p.UpgradeUploads(), "20261120T120001Z-bbbbbb")); !os.IsNotExist(err) {
		t.Errorf("the staged upload was left in the engine's directory: %v", err)
	}

	// The check, then the upgrade, as jobs.
	if _, err := runner.Start(Request{Op: "upgrade", Params: Params{"version": "1.4.1", "confirm": "1.4.1"}, Actor: "admin"}); err == nil {
		t.Fatal("the upgrade started before its check")
	}
	j := job("upgrade-staged-check", Params{"version": "1.4.1"})
	var rep struct {
		OK     bool                  `json:"ok"`
		Binary string                `json:"binary"`
		Record install.UpgradeRecord `json:"record"`
		Checks []struct{ Name, Status string }
	}
	if err := json.Unmarshal([]byte(j.Stdout), &rep); err != nil || j.State != "done" {
		t.Fatalf("check: %v %+v", err, j)
	}
	if !rep.OK || rep.Binary != "1.4.1" || rep.Record.FromEngine != "1.4.0" || rep.Record.ToEngine != "1.4.1" || !strings.Contains(j.Output, "==> Verifying the staged release 1.4.1") {
		t.Fatalf("the check's report: %+v\n%s", rep, j.Output)
	}
	j = job("upgrade", Params{"version": "1.4.1", "confirm": "1.4.1"})
	if j.State != "done" {
		t.Fatalf("upgrade: %+v\n%s", j, j.Output)
	}
	for _, want := range []string{"==> Verifying the staged release 1.4.1", "==> Compatibility", "==> Pre-upgrade backup", "==> Keeping the engine binary that is replaced", "==> Doctor", "Upgraded: engine 1.4.0 -> 1.4.1"} {
		if !strings.Contains(j.Output, want) {
			t.Errorf("the upgrade's output lacks %q", want)
		}
	}
	if v := version(); v != "1.4.1" {
		t.Fatalf("after the upgrade the installed binary is %s", v)
	}
	rec, err := install.ReadUpgradeRecord(p)
	if err != nil || rec.Outcome != "ok" || rec.Backup == "" {
		t.Fatalf("record: %+v %v", rec, err)
	}
	if _, err := os.Stat(rec.Backup); err != nil {
		t.Errorf("the pre-upgrade backup: %v", err)
	}
	if prev, err := os.ReadFile(p.PreviousEngine()); err != nil || !bytes.Equal(prev, mustRead(t, oldBin)) {
		t.Errorf("the kept binary is not 1.4.0's: %v", err)
	}

	// The rollback: its check is held to the version it goes back to.
	if j := job("upgrade-rollback-check", Params{"version": "1.3.9"}); j.State != "failed" || !strings.Contains(j.Stdout, "goes back to 1.4.0, not 1.3.9") {
		t.Fatalf("a rollback check to another version: %+v", j)
	}
	if j := job("upgrade-rollback-check", Params{"version": "1.4.0"}); j.State != "done" || !strings.Contains(j.Stdout, `"ok": true`) {
		t.Fatalf("rollback check: %+v", j)
	}
	j = job("upgrade-rollback", Params{"version": "1.4.0", "confirm": "1.4.0"})
	if j.State != "done" || !strings.Contains(j.Output, "Rolled back to engine 1.4.0") {
		t.Fatalf("rollback: %+v\n%s", j, j.Output)
	}
	if v := version(); v != "1.4.0" {
		t.Fatalf("after the rollback the installed binary is %s", v)
	}
	hist, err := install.ReadUpgradeHistory(p, 0)
	if err != nil || len(hist) != 2 || hist[0].Kind != "rollback" || hist[1].Kind != "upgrade" || hist[1].Actor != "admin" || hist[1].Via != "ui" {
		t.Fatalf("history: %+v %v", hist, err)
	}

	// A staged binary that changed is refused before it runs.
	if err := os.WriteFile(release.Staging{Dir: p.Upgrades()}.Binary("1.4.1"), []byte("\x7fELF changed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if j := job("upgrade-staged-check", Params{"version": "1.4.1"}); j.State != "failed" || !strings.Contains(j.Output, "changed since it was staged") {
		t.Fatalf("a changed staged binary: %+v", j)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
