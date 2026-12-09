// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/release"
)

// A job is a directory under Dir: job.json (the step, who asked, the
// command), output.log (what the command printed, standard output and
// standard error as they came), stdout (standard output alone, for a
// step that prints JSON), result.json once it ended, and while it runs
// the secret files. Everything is root's, mode 0600 in a 0700
// directory: the engine reads a job through the helper, never the files.

// Dir is where the jobs are kept: beside the backups, outside the
// engine's data directory, which a restore replaces under a running job.
func Dir(p install.Paths) string { return filepath.Join(p.Data(), "ops") }

// Keep is how many finished jobs are kept; older ones are removed as a
// new one starts.
const Keep = 50

// MaxOutput bounds one answer's share of a job's output.
const MaxOutput = 256 << 10

// maxStdout bounds the JSON a step's standard output carries.
const maxStdout = 1 << 20

// Job is a step's run, as the page sees it.
type Job struct {
	ID        string    `json:"id"`
	Op        string    `json:"op"`
	Title     string    `json:"title"`
	Command   string    `json:"command"` // as shown: a secret's file as <secret file>
	Params    Params    `json:"params"`  // without the secrets
	Changes   bool      `json:"changes"`
	Actor     string    `json:"actor"`
	Via       string    `json:"via,omitempty"`
	RequestID string    `json:"request_id,omitempty"`
	Started   time.Time `json:"started"`
	Unit      string    `json:"unit,omitempty"`
	// Args are the arguments the runner passes, the secrets' files
	// among them; kept in job.json, never answered.
	Args []string `json:"args,omitempty"`

	State  string     `json:"state"` // running, done, failed
	Ended  *time.Time `json:"ended,omitempty"`
	Exit   int        `json:"exit"`
	Error  string     `json:"error,omitempty"`
	Output string     `json:"output,omitempty"`
	Offset int64      `json:"offset"`           // where the next read of the output starts
	Stdout string     `json:"stdout,omitempty"` // a JSON step's standard output, once it ended
}

// result is result.json.
type result struct {
	Ended time.Time `json:"ended"`
	Exit  int       `json:"exit"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// Request is what the engine asks the helper to start.
type Request struct {
	Op        string `json:"op"`
	Params    Params `json:"params"`
	Actor     string `json:"actor"`
	Via       string `json:"via,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	// Env is the engine's own values of PassEnv, for a step that reaches
	// the release server (Op.Release); the helper's own values win.
	Env map[string]string `json:"env,omitempty"`
	// Peer is who asked the helper (install.HelperPeerUID), set by the
	// helper itself, never taken from the request.
	Peer int `json:"-"`
}

// PassEnv is the environment a release step's job is given: the release
// server (a test server; a manifest is trusted for its signature and a
// file for its sum, never for where they came from) and the proxies the
// host reaches the internet through. A job runs in a transient unit of
// its own, which inherits neither the helper's environment nor the
// engine's (#361).
var PassEnv = []string{release.ServerEnv, "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"}

// envFile is the job's PassEnv values, read by the runner when the job
// starts and removed with the secrets when it ends (proxy addresses may
// carry a password).
const envFile = "secret-env"

// ReleaseEnv is this process's values of PassEnv, for a request.
func ReleaseEnv() map[string]string {
	out := map[string]string{}
	for _, k := range PassEnv {
		if v := os.Getenv(k); v != "" {
			out[k] = v
		}
	}
	return out
}

// jobEnv is a release step's environment: each PassEnv name the helper
// has (getenv), else the engine's value in the request; other names in
// the request are ignored, as are values with a line break.
func jobEnv(getenv func(string) string, asked map[string]string) []string {
	var out []string
	for _, k := range PassEnv {
		v := getenv(k)
		if v == "" {
			v = asked[k]
		}
		if v == "" || strings.ContainsAny(v, "\r\n\x00") {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

// Launcher starts the runner for the job in dir, in the unit the job
// names (logline-op-<id>), and returns that unit. The helper's launches
// a systemd unit; a test's runs it in the process.
type Launcher func(id, dir string) (string, error)

// Alive reports whether a job's unit still runs.
type Alive func(unit string) bool

// Runner keeps the jobs of one host.
type Runner struct {
	Paths  install.Paths
	Launch Launcher
	Alive  Alive
	Now    func() time.Time
	// Getenv reads the helper's environment for a release step's job;
	// nil is os.Getenv.
	Getenv func(string) string
	mu     sync.Mutex // one start at a time, so two changes cannot both pass the check
}

// targetOf is the target the backup-target-set fields name, without its
// secrets, for the helper's check that a target off the host has a
// passphrase first (install.CheckNewTarget).
func targetOf(p Params) install.BackupTarget {
	port, _ := strconv.Atoi(p["port"]) // best effort: targetSet refused a port that is not a number
	return install.BackupTarget{Type: p["type"], Endpoint: p["endpoint"], Region: p["region"], Bucket: p["bucket"], Prefix: strings.Trim(p["prefix"], "/"),
		Host: p["host"], Port: port, User: p["user"], Path: p["path"]}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func newID(now time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:]) // cannot fail: crypto/rand never returns an error on the supported systems
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

var idRE = func(id string) bool {
	if len(id) != 23 || id[8] != 'T' || id[15] != 'Z' || id[16] != '-' {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 15 || i == 16 {
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// NewRequestID makes an id the way the jobs' are made, for a request
// that is not a job itself (the Cluster page's request to a node).
func NewRequestID(now time.Time) string { return newID(now) }

// ValidID says whether id names a job the way newID makes them.
func ValidID(id string) bool { return idRE(id) }

// Start checks the request, records the job and launches it.
func (r *Runner) Start(req Request) (*Job, error) {
	op, ok := Lookup(req.Op)
	if !ok {
		return nil, fmt.Errorf("unknown step %q", req.Op)
	}
	if req.Params == nil {
		req.Params = Params{}
	}
	pl, err := op.build(req.Params)
	if err != nil {
		return nil, err
	}
	if op.Name == "backup-target-set" {
		// D-SEC-7, answered at once rather than by the job: a target off
		// the host needs the passphrase first.
		if err := install.CheckNewTarget(r.Paths, targetOf(req.Params)); err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	jobs, err := r.list()
	if err != nil {
		return nil, err
	}
	if op.Changes {
		for _, j := range jobs {
			if j.Changes && j.State == "running" {
				return nil, fmt.Errorf("another step is running: %s, started by %s at %s; wait for it to end", j.Title, j.Actor, j.Started.UTC().Format("15:04:05 UTC"))
			}
		}
	}
	if op.Name == "restore" {
		// The restore follows its own dry run (the CLI's restore says
		// what it would replace and asks; the page shows the dry run's
		// words and asks for the name instead).
		if !dryRunPassed(jobs, req.Params, r.now()) {
			return nil, fmt.Errorf("run the dry run of %s first: the restore follows a dry run that passed in the last 24 hours", req.Params["name"])
		}
	}
	if op.Preview != "" && !previewPassed(jobs, op.Preview, req.Params, r.now()) {
		if v := req.Params["version"]; v != "" {
			return nil, fmt.Errorf("check it first: %s follows a check of %s%s that passed on this host in the last hour", strings.ToLower(op.Title), v, map[bool]string{true: " with force", false: ""}[req.Params.on("force")])
		}
		return nil, fmt.Errorf("preview it first: %s follows a preview of the same node that passed in the last hour", strings.ToLower(op.Title))
	}
	now := r.now()
	job := &Job{ID: newID(now), Op: op.Name, Title: op.Title, Params: op.Public(req.Params), Changes: op.Changes,
		Actor: req.Actor, Via: req.Via, RequestID: req.RequestID, Started: now.UTC(), State: "running"}
	job.Command = "logline " + strings.Join(pl.shown(), " ")
	if job.Actor == "" {
		job.Actor = "unknown"
	}
	dir := filepath.Join(Dir(r.Paths), job.ID)
	if err := os.MkdirAll(Dir(r.Paths), 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	args := append([]string(nil), pl.Args...)
	for i, s := range pl.Secrets {
		f := filepath.Join(dir, fmt.Sprintf("secret-%d", i))
		if err := os.WriteFile(f, []byte(s.Value), 0o600); err != nil {
			os.RemoveAll(dir) // best effort: a job that never started leaves nothing behind
			return nil, err
		}
		args = append(args, flagArg(s.Flag, f))
	}
	job.Args = args
	if op.Release {
		getenv := r.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		if env := jobEnv(getenv, req.Env); len(env) > 0 {
			if err := os.WriteFile(filepath.Join(dir, envFile), []byte(strings.Join(env, "\n")+"\n"), 0o600); err != nil {
				os.RemoveAll(dir) // best effort: as above
				return nil, err
			}
		}
	}
	job.Unit = "logline-op-" + job.ID
	if err := writeJSON(filepath.Join(dir, "job.json"), job); err != nil {
		os.RemoveAll(dir) // best effort: as above
		return nil, err
	}
	if op.Destructive(req.Params) {
		// Into the helper's own log before it starts, where the engine
		// cannot reach (D-SEC-7): a step that cannot be recorded does
		// not run; root runs it from a shell instead.
		e := install.HelperLogEntry{Time: now.UTC(), Step: op.Name, Title: op.Title, Command: job.Command, Job: job.ID,
			Actor: job.Actor, Via: job.Via, RequestID: job.RequestID, PeerUID: req.Peer}
		if err := install.AppendHelperLog(r.Paths, e, r.Paths.Root != "/"); err != nil {
			os.RemoveAll(dir) // best effort: as above
			return nil, fmt.Errorf("the step was not started: the helper cannot record it in %s: %w", r.Paths.Host(r.Paths.HelperLog()), err)
		}
	}
	// The job runs from here on; job.json is not written again (the
	// runner reads it now).
	if _, err := r.Launch(job.ID, dir); err != nil {
		removeSecrets(dir)
		_ = writeJSON(filepath.Join(dir, "result.json"), result{Ended: r.now().UTC(), Exit: -1, Error: "the step did not start: " + err.Error()}) // best effort: the error is answered either way
		return nil, fmt.Errorf("the step did not start: %w", err)
	}
	r.prune(jobs)
	job.Args = nil
	return job, nil
}

// dryRunPassed says whether a dry run of the same restore passed within
// a day.
func dryRunPassed(jobs []*Job, p Params, now time.Time) bool {
	for _, j := range jobs {
		if j.Op == "restore-check" && j.State == "done" && j.Params["name"] == p["name"] &&
			j.Params.on("from_remote") == p.on("from_remote") && j.Params.on("files_only") == p.on("files_only") &&
			now.Sub(j.Started) < 24*time.Hour {
			return true
		}
	}
	return false
}

// previewPassed says whether the preview step passed (planned the change
// without a refusal) for the same node and address, or the same release
// version with or without force, within PreviewFor. The change plans
// again when it starts and refuses what the cluster refuses then; the
// preview is asked for so its words are read first.
func previewPassed(jobs []*Job, preview string, p Params, now time.Time) bool {
	for _, j := range jobs {
		if j.Op == preview && j.State == "done" && j.Params["node"] == p["node"] && strings.TrimSpace(j.Params["addr"]) == strings.TrimSpace(p["addr"]) &&
			j.Params["version"] == p["version"] && j.Params.on("force") == p.on("force") && now.Sub(j.Started) < PreviewFor {
			return true
		}
	}
	return false
}

// Status is one job with its output from offset on.
func (r *Runner) Status(id string, offset int64) (*Job, error) {
	if !ValidID(id) {
		return nil, errors.New("no such job")
	}
	j, err := r.read(id)
	if err != nil {
		return nil, err
	}
	j.Args = nil
	f, err := os.Open(filepath.Join(Dir(r.Paths), id, "output.log")) // #nosec G304 -- a job's own file, under a checked job id
	if err == nil {
		defer f.Close()
		if fi, err := f.Stat(); err == nil {
			if offset < 0 || offset > fi.Size() {
				offset = 0
			}
			if _, err := f.Seek(offset, io.SeekStart); err == nil {
				buf, _ := io.ReadAll(io.LimitReader(f, MaxOutput)) // best effort: a short read is answered as far as it got
				j.Output = string(buf)
				j.Offset = offset + int64(len(buf))
			}
		}
	}
	if j.State != "running" {
		if op, ok := Lookup(j.Op); ok && op.JSON {
			if data, err := os.ReadFile(filepath.Join(Dir(r.Paths), id, "stdout")); err == nil && len(data) <= maxStdout { // #nosec G304 -- a job's own file, under a checked job id
				j.Stdout = string(data)
			}
		}
	}
	return j, nil
}

// List is the jobs, newest first, without their output.
func (r *Runner) List() ([]*Job, error) {
	jobs, err := r.list()
	for _, j := range jobs {
		j.Args = nil
	}
	return jobs, err
}

func (r *Runner) list() ([]*Job, error) {
	entries, err := os.ReadDir(Dir(r.Paths))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Job
	for _, e := range entries {
		if !e.IsDir() || !ValidID(e.Name()) {
			continue
		}
		j, err := r.read(e.Name())
		if err != nil {
			continue
		}
		out = append(out, j)
	}
	sort.Slice(out, func(a, b int) bool {
		if !out[a].Started.Equal(out[b].Started) {
			return out[a].Started.After(out[b].Started)
		}
		return out[a].ID > out[b].ID
	})
	return out, nil
}

// read loads a job and its result; a job with no result whose unit has
// stopped gets one that says so.
func (r *Runner) read(id string) (*Job, error) {
	dir := filepath.Join(Dir(r.Paths), id)
	var j Job
	if err := readJSON(filepath.Join(dir, "job.json"), &j); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("no such job")
		}
		return nil, err
	}
	j.State = "running"
	var res result
	err := readJSON(filepath.Join(dir, "result.json"), &res)
	if errors.Is(err, os.ErrNotExist) && r.Alive != nil && r.now().Sub(j.Started) > 10*time.Second && !r.Alive(j.Unit) {
		res = result{Ended: r.now().UTC(), Exit: -1, Error: "the step's unit ended without a result; journalctl -u " + j.Unit + " says why"}
		if err = writeJSON(filepath.Join(dir, "result.json"), res); err == nil {
			removeSecrets(dir)
		}
	}
	if err == nil {
		ended := res.Ended
		j.Ended, j.Exit, j.Error = &ended, res.Exit, res.Error
		j.State = "failed"
		if res.OK {
			j.State = "done"
		}
	}
	return &j, nil
}

// prune removes the oldest finished jobs past Keep.
func (r *Runner) prune(jobs []*Job) {
	kept := 0
	for _, j := range jobs {
		if j.State == "running" {
			continue
		}
		kept++
		if kept >= Keep {
			os.RemoveAll(filepath.Join(Dir(r.Paths), j.ID)) // best effort: an old job left behind is pruned at the next start
		}
	}
}

func removeSecrets(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, "secret-*")) // cannot fail: the pattern is well formed
	for _, m := range matches {
		os.Remove(m) // best effort: the directory is root's, mode 0700, and pruned with the job
	}
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path) // #nosec G304 -- a job's record in the jobs directory
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// SystemdLauncher runs the job in a transient unit of its own
// (logline-op-<id>), so the engine, the helper or ClickHouse may restart
// under it, as a restore or a tune makes them, and the job goes on.
func SystemdLauncher(exe string) Launcher {
	return func(id, dir string) (string, error) {
		unit := "logline-op-" + id
		out, err := exec.Command("systemd-run", "--unit", unit, "--collect", "--quiet", // #nosec G204 -- systemd-run with this binary, a unit name and a directory the runner makes, without a shell
			"--property=KillMode=mixed", "--", exe, "ops-run", dir).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return unit, nil
	}
}

// SystemdAlive asks systemd whether the unit is active.
func SystemdAlive(unit string) bool {
	if unit == "" {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil // #nosec G204 -- systemctl is-active with the unit name the runner made
}
