// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// A check of the backup target inside the nightly backup's sandbox
// (docs/BACKUP.md, "The nightly backup's sandbox"). `logline backup
// target test`, `target set` for a directory on this host, a manual
// backup to one, doctor, and the engine twice a day through the root
// helper run `logline backup target test --here --json` in a transient
// unit with the nightly unit's properties and the target's drop-in
// (backupSandboxProps), and record what it said in backup-check.json,
// which the Health page and the Backups page read.

// ProbeResult is what `backup target test --here --json` prints: the
// probe's outcome where it ran, and for a directory on this host the
// space of its file system.
type ProbeResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Free  int64  `json:"free,omitempty"`
	Total int64  `json:"total,omitempty"`
}

// BackupCheck is backup-check.json: the last check of the target as
// the nightly backup sees it. Root writes it, the engine's group reads
// it; no secrets.
type BackupCheck struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Location string    `json:"location"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	// Sandboxed says the probe ran inside the nightly backup's sandbox;
	// false where systemd could not run one (it then ran as root here).
	Sandboxed bool `json:"sandboxed"`
	// Via is who checked: cli, backup (after a manual backup's copy),
	// doctor or engine (the twice-daily check through the helper).
	Via   string `json:"via"`
	Free  int64  `json:"free,omitempty"`
	Total int64  `json:"total,omitempty"`
}

// BackupCheckFile is the record's path, beside the backup status.
func (p Paths) BackupCheckFile() string { return filepath.Join(p.Data(), "backup-check.json") }

// ReadBackupCheck reads the last check; os.ErrNotExist before the first.
func ReadBackupCheck(p Paths) (BackupCheck, error) {
	var c BackupCheck
	err := readJSON(p.BackupCheckFile(), &c)
	return c, err
}

// WriteBackupCheck records a check, 0640 for the engine's group.
func WriteBackupCheck(p Paths, sys *Sys, c BackupCheck) error {
	if c.Time.IsZero() {
		c.Time = time.Now().UTC()
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	quiet := &Sys{Log: &Log{}, Rehearsal: sys.Rehearsal}
	return quiet.WriteFile(p.BackupCheckFile(), append(data, '\n'), 0o640, "", EngineUser)
}

// SandboxAvailable says whether a check can run in the nightly backup's
// sandbox here: root on a Linux host that runs systemd.
func SandboxAvailable(sys *Sys) bool {
	if sys.Rehearsal || runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return false
	}
	st, err := os.Stat("/run/systemd/system")
	return err == nil && st.IsDir()
}

// InBackupUnit says whether this process runs in the nightly backup's
// sandbox (the nightly unit, or a check's transient unit with its
// properties: BackupSandboxEnv is set in both), where a sandbox check
// of its own is neither possible nor needed.
func InBackupUnit() bool { return os.Getenv(BackupSandboxEnv) == "1" }

// BackupSandboxEnv is set in the nightly unit and so in every check run
// in its sandbox.
const BackupSandboxEnv = "LOGLINE_BACKUP_SANDBOX"

// sandboxCommand is the systemd-run command line that runs the
// installed logline with args in a transient unit with the nightly
// backup's sandbox for target t (a candidate not yet stored, or the
// host's). The binary is the one the nightly unit runs; ProtectHome
// would hide one under a home directory anyway.
func sandboxCommand(p Paths, t *BackupTarget, args ...string) []string {
	var rnd [4]byte
	_, _ = rand.Read(rnd[:]) // cannot fail: crypto/rand never returns an error on the supported systems
	out := []string{"--wait", "--pipe", "--collect", "--quiet",
		"--unit", "logline-backup-check-" + hex.EncodeToString(rnd[:]),
		"--description", "Logline backup target check in the nightly backup's sandbox"}
	for _, prop := range backupSandboxProps(p, t) {
		out = append(out, "--property="+prop)
	}
	return append(append(out, "--", p.Host(p.Engine())), args...)
}

// RunInBackupSandbox runs `logline <args>` in the nightly backup's
// sandbox and returns its standard output; an error carries its
// standard error. No shell: systemd-run gets the arguments as a list.
func RunInBackupSandbox(ctx context.Context, p Paths, t *BackupTarget, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "systemd-run", sandboxCommand(p, t, args...)...) // #nosec G204 -- systemd-run with properties rendered from the unit's own text, the installed binary and fixed arguments after "--", no shell
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), errors.New(lastLines(msg, 3))
	}
	return stdout.Bytes(), nil
}

// lastLines keeps the last n lines of a command's error output.
func lastLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}

// SandboxProbe runs the probe of target t inside the nightly backup's
// sandbox: the host's stored target when candidate is false, else the
// directory t names, not stored yet (only a path target is checked as
// a candidate: the sandbox changes nothing for a bucket or another
// host, whose credentials the check would otherwise have to carry).
func SandboxProbe(ctx context.Context, p Paths, t *BackupTarget, candidate bool) ProbeResult {
	args := []string{"backup", "target", "test", "--here", "--json"}
	if candidate {
		args = append(args, "--path="+t.Path)
	}
	out, err := RunInBackupSandbox(ctx, p, t, args...)
	var res ProbeResult
	if jerr := json.Unmarshal(bytes.TrimSpace(lastJSONLine(out)), &res); jerr != nil {
		if err == nil {
			err = fmt.Errorf("the check printed no result: %s", strings.TrimSpace(string(out)))
		}
		return ProbeResult{Error: "the check in the nightly backup's sandbox did not run: " + err.Error()}
	}
	return res
}

// lastJSONLine is the last line of out that starts with "{".
func lastJSONLine(out []byte) []byte {
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if l := bytes.TrimSpace(lines[i]); bytes.HasPrefix(l, []byte("{")) {
			return l
		}
	}
	return nil
}

// ProbeHere is the probe where this process runs, with the file
// system's space for a directory on this host: what `--here` prints.
func ProbeHere(ctx context.Context, t *BackupTarget) ProbeResult {
	if err := t.Probe(ctx); err != nil {
		return ProbeResult{Error: err.Error()}
	}
	res := ProbeResult{OK: true}
	if t.Type == TargetPath {
		res.Free, res.Total, _ = DiskFree(t.Path) // best effort: the space is shown when known
	}
	return res
}

// CheckBackupTarget checks the host's stored target as the nightly
// backup would, records the outcome under via and returns it: in the
// sandbox when one can run here, else as this process. The drop-in is
// brought to the target first, so a check also repairs it.
func CheckBackupTarget(ctx context.Context, p Paths, sys *Sys, via string) (BackupCheck, error) {
	t, err := ReadBackupTarget(p, MasterKey(p))
	if err != nil {
		return BackupCheck{}, err
	}
	if t == nil {
		return BackupCheck{}, errors.New("no backup target is set")
	}
	if err := ApplyBackupTargetDropIn(ctx, p, sys); err != nil {
		sys.Log.Warnf("the nightly backup's drop-in (%s): %v", p.Host(p.BackupTargetDropIn()), err)
	}
	c := BackupCheck{Kind: t.Type, Location: t.Location(), Via: via}
	var res ProbeResult
	if SandboxAvailable(sys) && !InBackupUnit() {
		res, c.Sandboxed = SandboxProbe(ctx, p, t, false), true
	} else {
		res = ProbeHere(ctx, t)
	}
	c.OK, c.Error, c.Free, c.Total = res.OK, res.Error, res.Free, res.Total
	if err := WriteBackupCheck(p, sys, c); err != nil {
		sys.Log.Warnf("cannot write %s: %v", p.Host(p.BackupCheckFile()), err)
	}
	return c, nil
}

// BackupCheckAction is the root helper's action the engine asks twice a
// day (and the Backups page's state reads): the stored target checked in
// the nightly backup's sandbox and recorded. Its data is ignored.
const BackupCheckAction = "backup-check"

// BackupCheckTimeout bounds the helper's check: a probe over the
// network, plus the transient unit's start.
const BackupCheckTimeout = 3 * time.Minute

// BackupCheckHelper is the helper's backup-check action.
func BackupCheckHelper(p Paths) HelperActionFunc {
	return func(ctx context.Context, _ string, log *slog.Logger) (string, error) {
		sys := &Sys{Log: &Log{Out: io.Discard}}
		c, err := CheckBackupTarget(ctx, p, sys, "engine")
		if err != nil {
			return "", err
		}
		if !c.OK {
			log.Warn("the backup target failed its check in the nightly backup's sandbox", "target", c.Location, "err", c.Error)
		}
		data, err := json.Marshal(c)
		return string(data), err
	}
}

// CheckBackupTarget asks the helper for the backup-check action.
func (c HelperClient) CheckBackupTarget(ctx context.Context) (BackupCheck, error) {
	resp, err := c.Do(ctx, HelperRequest{Action: BackupCheckAction})
	if err != nil {
		return BackupCheck{}, err
	}
	if !resp.OK {
		return BackupCheck{}, errors.New(resp.Error)
	}
	var out BackupCheck
	if err := json.Unmarshal([]byte(resp.Output), &out); err != nil {
		return BackupCheck{}, fmt.Errorf("helper: bad reply to %s: %w", BackupCheckAction, err)
	}
	return out, nil
}
