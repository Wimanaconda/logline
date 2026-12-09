// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
)

// TestMain lets the test binary stand in for logline: with
// LOGLINE_OPS_FAKE=1 it prints its arguments and answers as the CLI
// would for the few commands the tests run.
func TestMain(m *testing.M) {
	if os.Getenv("LOGLINE_OPS_FAKE") == "1" {
		os.Exit(fakeCLI(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeCLI(args []string) int {
	fmt.Fprintf(os.Stderr, "actor %s\n", os.Getenv("LOGLINE_ACTOR"))
	for _, k := range []string{"LOGLINE_RELEASE_SERVER", "HTTPS_PROXY", "NOT_PASSED"} {
		if v := os.Getenv(k); v != "" {
			fmt.Fprintf(os.Stderr, "env %s=%s\n", k, v)
		}
	}
	for _, a := range args {
		if f, ok := strings.CutPrefix(a, "--secret-key-file="); ok {
			data, err := os.ReadFile(f)
			fmt.Printf("secret of %d bytes (%v)\n", len(data), err)
		}
	}
	joined := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(joined, "restore --keep-system-config --dry-run"):
		fmt.Printf("%s verifies; nothing was changed\n", args[len(args)-1])
	case strings.Contains(joined, "--json"):
		fmt.Println(`[{"name":"logline-20261116T030000Z"}]`)
	case strings.HasPrefix(joined, "backup --full"):
		fmt.Fprintln(os.Stderr, "error: backup failed: no space left on device")
		return 1
	default:
		fmt.Println("ran " + joined)
	}
	return 0
}

// TestBuild: each step's fields become the CLI's arguments, every value
// as --flag=value; the secrets go to files, never the arguments; what is
// wrong is refused in the CLI's terms.
func TestBuild(t *testing.T) {
	cases := []struct {
		op     string
		params Params
		want   string
	}{
		{"backup", Params{}, "logline backup"},
		{"backup", Params{"files_only": "true", "local_only": "true"}, "logline backup --no-clickhouse --local-only"},
		{"restore-check", Params{"name": "logline-20261116T030000Z", "from_remote": "true"}, "logline restore --keep-system-config --dry-run --from-remote logline-20261116T030000Z"},
		{"restore", Params{"name": "logline-20261116T030000Z", "confirm": "logline-20261116T030000Z", "files_only": "true"}, "logline restore --keep-system-config --yes --no-clickhouse logline-20261116T030000Z"},
		{"backup-target-set", Params{"type": "s3", "bucket": "logs-b", "access_key": "AKIA1", "secret_key": "s3cr3t", "region": "eu-west-1"}, "logline backup target set --type=s3 --bucket=logs-b --region=eu-west-1 --access-key=AKIA1 --secret-key-file=<secret file>"},
		{"backup-target-set", Params{"type": "path", "path": "/mnt/backups/"}, "logline backup target set --type=path --path=/mnt/backups/"},
		{"backup-target-set", Params{"type": "sftp", "host": "bk.example.net", "user": "logline", "path": "/srv/b", "password": "pw", "host_key": "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}, "logline backup target set --type=sftp --host=bk.example.net --user=logline --path=/srv/b --host-key=SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG --password-file=<secret file>"},
		{"backup-passphrase-set", Params{"passphrase": "correct horse", "replace": "true"}, "logline backup passphrase set --replace --from=<secret file>"},
		{"backup-target-set", Params{"type": "path", "path": "/mnt/my backups"}, "logline backup target set --type=path --path='/mnt/my backups'"},
		{"backup-target-try", Params{"type": "path", "path": "/mnt/my backups"}, "logline backup target set --type=path --path='/mnt/my backups' --test"},
		{"backup-target-try", Params{"type": "s3", "bucket": "logs-b", "access_key": "AKIA1", "secret_key": "s3cr3t"}, "logline backup target set --type=s3 --bucket=logs-b --access-key=AKIA1 --test --secret-key-file=<secret file>"},
		{"backup-seal", Params{}, "logline backup seal"},
		{"backup-seal", Params{"name": "logline-20261116T030000Z"}, "logline backup seal logline-20261116T030000Z"},
		{"backup-verify", Params{"name": "logline-20261116T030000Z"}, "logline backup verify logline-20261116T030000Z"},
		{"backup-verify", Params{"name": "logline-20261116T030000Z", "remote": "true"}, "logline backup verify --remote logline-20261116T030000Z"},
		{"backup-schedule", Params{"at": " 23:15 "}, "logline backup schedule 23:15"},
		{"backup-keep", Params{"keep": "14"}, "logline backup keep 14"},
		{"tune-plan", Params{"profile": "medium"}, "logline tune --dry-run --json --profile=medium"},
		{"tune", Params{}, "logline tune --yes"},
		{"cluster-bundle", Params{"for": "10.0.0.12", "kind": "new-shard"}, "logline cluster bundle --for=10.0.0.12 --out=/root/join-10-0-0-12.json --new-shard"},
		{"cluster-bundle", Params{"for": "10.0.0.13", "shard": "2"}, "logline cluster bundle --for=10.0.0.13 --out=/root/join-10-0-0-13.json --shard=2"},
		{"rebalance", Params{"host": "web-01"}, "logline cluster rebalance --host=web-01"},
		{"rebalance-check", Params{}, "logline cluster rebalance --dry-run"},
		{"upgrade-check", Params{}, "logline upgrade --check"},
		{"cluster-remove-check", Params{"node": "node-b"}, "logline cluster remove node-b --dry-run --json"},
		{"cluster-remove", Params{"node": "node-b", "confirm": "node-b"}, "logline cluster remove node-b --yes"},
		{"cluster-drain", Params{"node": "c", "confirm": "c"}, "logline cluster drain c --yes"},
		{"cluster-undrain-check", Params{"node": "c"}, "logline cluster undrain c --dry-run --json"},
		{"cluster-set-address-check", Params{"node": "i", "addr": " 10.0.0.25 "}, "logline cluster set-address i 10.0.0.25 --dry-run --json"},
		{"cluster-set-address", Params{"node": "i", "addr": "10.0.0.25", "confirm": "i"}, "logline cluster set-address i 10.0.0.25 --yes"},
		{"cluster-tls-status", Params{}, "logline cluster tls status --json"},
		{"cluster-tls-enable-check", Params{}, "logline cluster tls enable --dry-run --json"},
		{"cluster-tls-enable", Params{"step": "keeper", "confirm": "keeper"}, "logline cluster tls enable --step=keeper --yes"},
		{"cluster-tls-disable", Params{"step": "strict-off", "confirm": "strict-off"}, "logline cluster tls disable --step=strict-off --yes"},
		{"cluster-tls-rotate", Params{}, "logline cluster tls rotate --yes"},
		{"cluster-tls-bundle", Params{"node": "wit"}, "logline cluster tls bundle --for=wit"},
	}
	for _, c := range cases {
		op, ok := Lookup(c.op)
		if !ok {
			t.Fatalf("no step %s", c.op)
		}
		got, err := op.Command(c.params)
		if err != nil || got != c.want {
			t.Errorf("%s %v:\n got %q %v\nwant %q", c.op, c.params, got, err, c.want)
		}
	}
	bad := []struct {
		op     string
		params Params
		says   string
	}{
		{"restore-check", Params{"name": "--yes"}, "is not a backup's name"},
		{"restore-check", Params{"name": "../etc/passwd"}, "is not a backup's name"},
		{"restore", Params{"name": "logline-20261116T030000Z", "confirm": "yes"}, "type the backup's name"},
		{"backup-target-set", Params{"type": "s3", "bucket": "b-b", "access_key": "a"}, "the secret key is missing"},
		{"backup-target-set", Params{"type": "s3", "bucket": "-x", "access_key": "a", "secret_key": "s"}, "the bucket"},
		{"backup-target-set", Params{"type": "s3", "bucket": "bb", "access_key": "a", "secret_key": "s", "endpoint": "ftp://x"}, "the endpoint"},
		{"backup-target-set", Params{"type": "path", "path": "relative/dir"}, "absolute path"},
		{"backup-target-set", Params{"type": "path", "path": "/mnt/../etc"}, "absolute path"},
		{"backup-target-set", Params{"type": "sftp", "host": "h", "user": "u", "path": "/b"}, "how to sign in"},
		{"backup-target-set", Params{"type": "sftp", "host": "-oProxyCommand=x", "user": "u", "path": "/b", "password": "p"}, "the host"},
		{"backup-target-set", Params{"type": "ftp"}, "s3, path or sftp"},
		{"backup-passphrase-set", Params{"passphrase": "  "}, "empty"},
		{"backup-keep", Params{"keep": "0"}, "keep 1 to 365"},
		{"backup-target-try", Params{"type": "path", "path": "relative"}, "absolute path"},
		{"backup-seal", Params{"name": "--allow-unsealed"}, "is not a backup's name"},
		{"backup-verify", Params{}, "is not a backup's name"},
		{"backup-verify", Params{"name": "../x"}, "is not a backup's name"},
		{"backup-schedule", Params{"at": "25:00"}, "HH:MM"},
		{"backup-schedule", Params{"at": "--yes"}, "HH:MM"},
		{"tune", Params{"profile": "huge"}, "small, medium, large or auto"},
		{"cluster-bundle", Params{"for": "host.example"}, "IP address"},
		{"cluster-bundle", Params{"for": "10.0.0.1", "kind": "boss"}, "a replica"},
		{"rebalance", Params{"host": "--dry-run"}, "host name"},
		{"cluster-remove", Params{"node": "node-b", "confirm": "node-c"}, "type the node's name, node-b"},
		{"cluster-remove-check", Params{"node": "--yes"}, "the node"},
		{"cluster-drain-check", Params{"node": "B; rm"}, "the node"},
		{"cluster-set-address-check", Params{"node": "i", "addr": "host.example"}, "an IP address"},
		{"cluster-tls-enable", Params{"step": "keeper", "confirm": "certs"}, "type the step's name, keeper"},
		{"cluster-tls-enable", Params{"step": "strict-off", "confirm": "strict-off"}, "the step is one of"},
		{"cluster-tls-disable", Params{"step": "--all", "confirm": "--all"}, "the step is one of"},
		{"cluster-tls-bundle", Params{"node": "--out=/etc/passwd"}, "the witness"},
	}
	for _, c := range bad {
		op, _ := Lookup(c.op)
		if err := op.Check(c.params); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s %v: %v, want %q", c.op, c.params, err, c.says)
		}
	}
	op, _ := Lookup("backup-target-set")
	pub := op.Public(Params{"type": "s3", "secret_key": "s3cr3t", "bucket": "b"})
	if pub["secret_key"] != "(set)" || pub["bucket"] != "b" {
		t.Errorf("public: %v", pub)
	}
	op, _ = Lookup("restore")
	if _, ok := op.Public(Params{"name": "n", "confirm": "n"})["confirm"]; ok {
		t.Error("the confirmation is kept")
	}
}

// TestDestructiveNeedsTheHelperLog: a destructive step that the helper
// cannot record in its log does not start; the others do.
func TestDestructiveNeedsTheHelperLog(t *testing.T) {
	for _, name := range []string{"cluster-tls-enable", "cluster-tls-disable"} {
		if op, _ := Lookup(name); !op.Destructive(Params{}) {
			t.Errorf("%s is not recorded in the helper's log", name)
		}
	}
	r, wg := fakeHost(t)
	if err := os.MkdirAll(r.Paths.HelperLog(), 0o755); err != nil { // a directory where the log goes
		t.Fatal(err)
	}
	op, _ := Lookup("backup-passphrase-generate")
	if !op.Destructive(Params{"replace": "true"}) || op.Destructive(Params{}) {
		t.Error("a passphrase replacement is destructive, a first passphrase is not")
	}
	if _, err := r.Start(Request{Op: "backup-passphrase-generate", Actor: "mallory", Params: Params{"replace": "true"}}); err == nil || !strings.Contains(err.Error(), "cannot record it") {
		t.Errorf("an unrecorded replacement started: %v", err)
	}
	j, err := r.Start(Request{Op: "backup-passphrase-status", Actor: "alice"})
	if err != nil {
		t.Fatalf("a step that is not destructive: %v", err)
	}
	waitJob(t, r, j.ID)
	wg.Wait()
}

// fakeHost is a rehearsal root whose launcher runs the job in this
// process with the test binary as logline.
func fakeHost(t *testing.T) (*Runner, *sync.WaitGroup) {
	t.Helper()
	p := install.Paths{Root: t.TempDir()}
	if err := os.MkdirAll(p.AuditDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	r := &Runner{Paths: p}
	r.Launch = func(id, dir string) (string, error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := RunJob(context.Background(), p, dir, exe, []string{"LOGLINE_OPS_FAKE=1"}); err != nil {
				t.Errorf("run %s: %v", id, err)
			}
		}()
		return "", nil
	}
	return r, &wg
}

func waitJob(t *testing.T, r *Runner, id string) *Job {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		j, err := r.Status(id, 0)
		if err != nil {
			t.Fatal(err)
		}
		if j.State != "running" {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s still running", id)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestJobs: a step runs as a job with the account named, its output
// kept as it came, its result and its end in the audit log; a secret is
// a file only while the command runs; a JSON step's standard output is
// kept apart; a failure keeps the CLI's error line; a restore waits for
// its dry run.
func TestJobs(t *testing.T) {
	r, wg := fakeHost(t)
	// A target off the host needs the backup passphrase first (D-SEC-7):
	// refused by the helper before any job starts.
	target := Params{"type": "s3", "bucket": "logs-b", "access_key": "AKIA1", "secret_key": "s3cr3t"}
	if _, err := r.Start(Request{Op: "backup-target-set", Actor: "alice", Params: target}); !errors.Is(err, install.ErrRemoteNeedsPassphrase) {
		t.Fatalf("a new s3 target without a passphrase: %v", err)
	}
	if err := os.MkdirAll(r.Paths.Etc(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.Paths.BackupPassphrase(), []byte("abcd-efgh-jkmn-pqrs-tuvw-xyz2-3456-789a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := r.Start(Request{Op: "backup-target-set", Actor: "alice", Params: target})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(j.Command, "s3cr3t") || j.Params["secret_key"] != "(set)" || j.Args != nil {
		t.Fatalf("the job shows its secret: %+v", j)
	}
	done := waitJob(t, r, j.ID)
	if done.State != "done" || !strings.Contains(done.Output, "actor alice") || !strings.Contains(done.Output, "secret of 6 bytes (<nil>)") {
		t.Fatalf("job: %+v", done)
	}
	dir := filepath.Join(Dir(r.Paths), j.ID)
	if m, _ := filepath.Glob(filepath.Join(dir, "secret-*")); len(m) != 0 {
		t.Errorf("secrets left: %v", m)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "job.json"))
	if strings.Contains(string(data), "s3cr3t") {
		t.Error("job.json holds the secret")
	}
	// The output from an offset on.
	part, err := r.Status(j.ID, 6)
	if err != nil || part.Output != done.Output[6:] || part.Offset != done.Offset {
		t.Errorf("from offset 6: %q %d, want %q %d", part.Output, part.Offset, done.Output[6:], done.Offset)
	}

	// A JSON step keeps its standard output apart.
	j, err = r.Start(Request{Op: "backup-list-remote", Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitJob(t, r, j.ID); got.Stdout != "[{\"name\":\"logline-20261116T030000Z\"}]\n" {
		t.Errorf("stdout: %q", got.Stdout)
	}

	// A failure: the exit status and the CLI's error line.
	j, err = r.Start(Request{Op: "backup", Actor: "bob", Params: Params{"full": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitJob(t, r, j.ID); got.State != "failed" || got.Exit != 1 || got.Error != "backup failed: no space left on device" {
		t.Errorf("failed backup: %+v", got)
	}

	// The restore follows its dry run, with the same options.
	name := "logline-20261116T030000Z"
	if _, err := r.Start(Request{Op: "restore", Actor: "alice", Params: Params{"name": name, "confirm": name}}); err == nil || !strings.Contains(err.Error(), "run the dry run") {
		t.Fatalf("a restore without its dry run: %v", err)
	}
	j, err = r.Start(Request{Op: "restore-check", Actor: "alice", Params: Params{"name": name}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitJob(t, r, j.ID); got.State != "done" || !strings.Contains(got.Output, "verifies; nothing was changed") {
		t.Fatalf("dry run: %+v", got)
	}
	if _, err := r.Start(Request{Op: "restore", Actor: "alice", Params: Params{"name": name, "confirm": name, "files_only": "true"}}); err == nil {
		t.Error("a files-only restore went on a full dry run")
	}
	j, err = r.Start(Request{Op: "restore", Actor: "alice", Params: Params{"name": name, "confirm": name}})
	if err != nil {
		t.Fatalf("restore after the dry run: %v", err)
	}
	waitJob(t, r, j.ID)
	wg.Wait()

	// A change to a node follows its preview, for the same node, that
	// passed.
	if _, err := r.Start(Request{Op: "cluster-remove", Actor: "alice", Params: Params{"node": "b", "confirm": "b"}}); err == nil || !strings.Contains(err.Error(), "preview it first") {
		t.Fatalf("a removal without its preview: %v", err)
	}
	j, err = r.Start(Request{Op: "cluster-remove-check", Actor: "alice", Params: Params{"node": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitJob(t, r, j.ID); got.State != "done" || got.Stdout == "" {
		t.Fatalf("preview: %+v", got)
	}
	if _, err := r.Start(Request{Op: "cluster-remove", Actor: "alice", Params: Params{"node": "c", "confirm": "c"}}); err == nil {
		t.Error("a removal of c went on b's preview")
	}
	j, err = r.Start(Request{Op: "cluster-remove", Actor: "alice", Params: Params{"node": "b", "confirm": "b"}})
	if err != nil {
		t.Fatalf("removal after its preview: %v", err)
	}
	waitJob(t, r, j.ID)
	wg.Wait()

	jobs, err := r.List()
	if err != nil || len(jobs) != 7 || jobs[0].Op != "cluster-remove" {
		t.Fatalf("list: %d %v", len(jobs), err)
	}
	// The helper's own log has the restore and the removal, and nothing
	// else: the destructive steps, newest first, with who asked.
	logged, err := install.ReadHelperLog(r.Paths, 10)
	if err != nil || len(logged) != 2 || logged[0].Step != "cluster-remove" || logged[1].Step != "restore" ||
		logged[1].Actor != "alice" || !strings.Contains(logged[1].Command, "restore --keep-system-config --yes "+name) {
		t.Fatalf("helper log: %+v %v", logged, err)
	}
	audit, _ := os.ReadFile(r.Paths.AuditFile())
	for _, want := range []string{`"event":"ops.backup-target-set"`, `"event":"ops.backup","actor":"bob","via":"ui"`, `"ok":false`, `"event":"ops.restore"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit lacks %s:\n%s", want, audit)
		}
	}
	if strings.Contains(string(audit), "s3cr3t") {
		t.Error("the audit log holds the secret")
	}
}

// TestReleaseEnv: a step that reaches the release server runs with the
// release server and the proxies, the helper's own values first, else
// the engine's from the request; nothing else the request names, and
// nothing for another step; the file is gone once the job ended (#361).
func TestReleaseEnv(t *testing.T) {
	r, wg := fakeHost(t)
	r.Getenv = func(k string) string {
		if k == "HTTPS_PROXY" {
			return "http://helper-proxy.test:3128"
		}
		return ""
	}
	asked := map[string]string{"LOGLINE_RELEASE_SERVER": "https://releases.test/api/releases", "HTTPS_PROXY": "http://engine-proxy.test:3128", "NOT_PASSED": "x"}
	j, err := r.Start(Request{Op: "upgrade-fetch", Actor: "alice", Params: Params{"version": "1.4.1"}, Env: asked})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(Dir(r.Paths), j.ID)
	got := waitJob(t, r, j.ID)
	wg.Wait()
	for _, want := range []string{"env LOGLINE_RELEASE_SERVER=https://releases.test/api/releases", "env HTTPS_PROXY=http://helper-proxy.test:3128"} {
		if !strings.Contains(got.Output, want) {
			t.Errorf("output lacks %q:\n%s", want, got.Output)
		}
	}
	if strings.Contains(got.Output, "engine-proxy") || strings.Contains(got.Output, "NOT_PASSED") {
		t.Errorf("passed what it should not:\n%s", got.Output)
	}
	if _, err := os.Stat(filepath.Join(dir, envFile)); !os.IsNotExist(err) {
		t.Errorf("the environment file outlived the job: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "job.json"))
	if strings.Contains(string(data), "proxy.test") || strings.Contains(string(data), "releases.test") {
		t.Errorf("job.json holds the environment: %s", data)
	}

	// Another step is not given it.
	j, err = r.Start(Request{Op: "backup-list-remote", Actor: "alice", Env: asked})
	if err != nil {
		t.Fatal(err)
	}
	got = waitJob(t, r, j.ID)
	wg.Wait()
	if strings.Contains(got.Output, "releases.test") || strings.Contains(got.Output, "proxy.test") {
		t.Errorf("a backup step was given the release environment:\n%s", got.Output)
	}

	if env := jobEnv(func(string) string { return "" }, map[string]string{"HTTP_PROXY": "http://a\nB=c"}); len(env) != 0 {
		t.Errorf("a value with a line break: %v", env)
	}
}

// TestOneChangeAtATime: a step that changes the host waits for the one
// running; a read-only one does not; a job whose unit stopped without a
// result gets one.
func TestOneChangeAtATime(t *testing.T) {
	p := install.Paths{Root: t.TempDir()}
	alive := true
	now := time.Now()
	r := &Runner{Paths: p, Launch: func(id, dir string) (string, error) { return "logline-op-" + id, nil }, Alive: func(string) bool { return alive }, Now: func() time.Time { return now }}
	j, err := r.Start(Request{Op: "backup", Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(Request{Op: "tune", Actor: "bob"}); err == nil || !strings.Contains(err.Error(), "another step is running: Back up now, started by alice") {
		t.Fatalf("a second change: %v", err)
	}
	if _, err := r.Start(Request{Op: "upgrade-check", Actor: "bob"}); err != nil {
		t.Fatalf("a read-only step beside it: %v", err)
	}
	alive = false
	now = now.Add(time.Minute)
	got, err := r.Status(j.ID, 0)
	if err != nil || got.State != "failed" || !strings.Contains(got.Error, "ended without a result") {
		t.Fatalf("a lost job: %+v %v", got, err)
	}
	if _, err := r.Start(Request{Op: "tune", Actor: "bob"}); err != nil {
		t.Fatalf("after the lost job: %v", err)
	}
	if _, err := r.Status("../../etc", 0); err == nil {
		t.Error("a path as a job id")
	}
	if _, err := r.Start(Request{Op: "rm"}); err == nil {
		t.Error("an unknown step started")
	}
}

// TestPrune keeps the newest finished jobs.
func TestPrune(t *testing.T) {
	p := install.Paths{Root: t.TempDir()}
	now := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	r := &Runner{Paths: p, Now: func() time.Time { now = now.Add(time.Second); return now }}
	r.Launch = func(id, dir string) (string, error) {
		return "", writeJSON(filepath.Join(dir, "result.json"), result{Ended: now, OK: true})
	}
	for i := 0; i < Keep+5; i++ {
		if _, err := r.Start(Request{Op: "upgrade-check", Actor: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	jobs, _ := r.List()
	if len(jobs) != Keep {
		t.Errorf("%d jobs kept, want %d", len(jobs), Keep)
	}
}
