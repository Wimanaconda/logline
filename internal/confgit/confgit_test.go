// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"errors"
	"github.com/Wimanaconda/logline/internal/state"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// seed writes stores with the fields the exporter must leave out.
func seed(t *testing.T, dir string) {
	t.Helper()
	write(t, dir, "inputs.json", `[{"id":"hec","type":"hec","enabled":true,"port":8088,"token":"old-secret","tokens":[{"name":"app","enabled":true,"secret":"enc:v1:abc","index":"web"}]},{"id":"syslog","type":"syslog","enabled":true,"port":5514}]`)
	write(t, dir, "sourcetypes.json", `[{"name":"nginx:access","description":"nginx","vrl":"."}]`)
	write(t, dir, "dashboards.json", `[{"id":"ops","title":"Ops","panels":[],"updated_at":"2026-01-01T00:00:00Z","updated_by":"jdoe"}]`)
	write(t, dir, "users.json", `[{"name":"admin","role":"admin","password_hash":"$argon2id$v=19$m=65536$x","must_change_password":false,"last_login":"2026-01-01T00:00:00Z","enabled":true}]`)
	write(t, dir, "roles.json", `{"roles":[{"name":"ops","capabilities":["search"],"indexes":["*"],"updated_at":"2026-01-01T00:00:00Z","updated_by":"admin"}],"sso":{"groups":{"eng":["ops"]},"updated_at":"2026-01-01T00:00:00Z"}}`)
	write(t, dir, "sso.json", `{"providers":[{"id":"okta","type":"oidc","client_id":"abc","client_secret":"hunter2","bind_password":"x"}],"public_url":"https://logs.example.com","trusted_proxies":["10.0.0.0/8"]}`)
	write(t, dir, "sessions.json", `[{"token":"ll_notexported"}]`)
}

// filesOf is the files backend on dir, as the engine opens it on one
// host.
func filesOf(t *testing.T, dir string) state.Store {
	t.Helper()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestExport(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"README.md", "dashboards/ops.json", "inputs/hec.json", "inputs/syslog.json", "roles/ops.json", "sourcetypes/nginx%3Aaccess.json", "sso.json", "users/admin.json"}
	if got := strings.Join(tree.Paths(), " "); got != strings.Join(want, " ") {
		t.Errorf("paths = %s", got)
	}
	hec := string(tree["inputs/hec.json"])
	for _, bad := range []string{"old-secret", "enc:v1", `"token"`, `"secret"`} {
		if strings.Contains(hec, bad) {
			t.Errorf("inputs/hec.json holds %s:\n%s", bad, hec)
		}
	}
	if !strings.Contains(hec, `"index": "web"`) || !strings.Contains(hec, `"port": 8088`) {
		t.Errorf("inputs/hec.json lost fields:\n%s", hec)
	}
	if hec != "{\n  \"enabled\": true,\n  \"id\": \"hec\",\n  \"port\": 8088,\n  \"tokens\": [\n    {\n      \"enabled\": true,\n      \"index\": \"web\",\n      \"name\": \"app\"\n    }\n  ],\n  \"type\": \"hec\"\n}\n" {
		t.Errorf("not normalized:\n%q", hec)
	}
	user := string(tree["users/admin.json"])
	for _, bad := range []string{"argon2", "must_change_password", "last_login"} {
		if strings.Contains(user, bad) {
			t.Errorf("users/admin.json holds %s", bad)
		}
	}
	if d := string(tree["dashboards/ops.json"]); strings.Contains(d, "updated_") {
		t.Errorf("dashboards/ops.json holds updated_*:\n%s", d)
	}
	if r := string(tree["roles/ops.json"]); strings.Contains(r, "updated_") || !strings.Contains(r, `"ops"`) {
		t.Errorf("roles/ops.json:\n%s", r)
	}
	sso := string(tree["sso.json"])
	for _, bad := range []string{"hunter2", "bind_password", "updated_at"} {
		if strings.Contains(sso, bad) {
			t.Errorf("sso.json holds %s:\n%s", bad, sso)
		}
	}
	for _, good := range []string{`"client_id": "abc"`, `"eng"`, `"public_url"`, `"trusted_proxies"`, `"10.0.0.0/8"`} {
		if !strings.Contains(sso, good) {
			t.Errorf("sso.json lacks %s:\n%s", good, sso)
		}
	}
	if err := Scan(tree); err != nil {
		t.Errorf("the export trips the secret check: %v", err)
	}
	for in, out := range map[string]string{"nginx:access": "nginx%3Aaccess", "WinEventLog:Security": "%57in%45vent%4Cog%3A%53ecurity", "a b": "a%20b", "ok.name_1-x": "ok.name_1-x", ".": "%2E", "..": "%2E."} {
		if got := EncodeName(in); got != out {
			t.Errorf("EncodeName(%q) = %q, want %q", in, got, out)
		}
		if back, err := DecodeName(EncodeName(in)); err != nil || back != in {
			t.Errorf("DecodeName(%q) = %q, %v", EncodeName(in), back, err)
		}
	}
	// An empty data directory exports the README alone.
	empty, err := Export(filesOf(t, t.TempDir()))
	if err != nil || len(empty) != 1 {
		t.Errorf("empty export: %v %v", empty.Paths(), err)
	}
}

func TestScan(t *testing.T) {
	for _, c := range []struct{ content, rule string }{
		{`{"description":"token ll_abcdefghijklmnopqrstuvwxyz"}`, "an API token"},
		{`{"h":"$argon2id$v=19$m=65536"}`, "a password hash"},
		{`{"k":"-----BEGIN RSA PRIVATE KEY-----"}`, "a private key"},
		{`{"k":"AKIAABCDEFGHIJKLMNOP"}`, "an AWS access key"},
		{`{"v":"enc:v1:abcdef"}`, "a sealed secret"},
		{`{"api_key":"123e4567-e89b-12d3-a456-426614174000"}`, "under api_key"},
		{`{"nested":[{"client_secret":"123e4567-e89b-12d3-a456-426614174000"}]}`, "under client_secret"},
	} {
		err := Scan(Tree{"x.json": []byte(c.content)})
		var se *SecretError
		if !errors.As(err, &se) || !strings.Contains(err.Error(), c.rule) || se.Path != "x.json" {
			t.Errorf("%s: %v", c.content, err)
		}
	}
	for _, ok := range []string{`{"id":"123e4567-e89b-12d3-a456-426614174000"}`, `{"monkey":"123e4567-e89b-12d3-a456-426614174000"}`, `{"token_name":"app"}`, `{"description":"the ll_ prefix"}`} {
		if err := Scan(Tree{"x.json": []byte(ok)}); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

func open(t *testing.T, dir string) *Repo {
	t.Helper()
	r, err := Open(context.Background(), Options{DataDir: dir, Hostname: "box"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
	return r
}

func TestCommitLogDiff(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	seed(t, dir)
	r := open(t, dir)
	log, err := r.Log(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 1 || log[0].Subject != "config.import box" || log[0].Author != "logline" || log[0].Via != "import" || len(log[0].Files) != 8 || log[0].Files[0].Status != "A" {
		t.Fatalf("first commit: %+v", log)
	}
	st, err := ReadStatus(dir)
	if err != nil || !st.OK || st.Commits != 1 || st.Head != log[0].SHA || st.Pending != 0 {
		t.Errorf("status after import: %+v %v", st, err)
	}

	// The same configuration again: nothing to commit, and the change
	// is done with.
	if err := r.CommitNow(ctx, Change{Event: "user.password.reset", Target: "admin", Actor: "admin", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	if log, _ = r.Log(ctx, 0, ""); len(log) != 1 {
		t.Fatalf("a no-op change made a commit: %+v", log)
	}

	// A real change: one commit, attributed.
	write(t, dir, "inputs.json", `[{"id":"hec","type":"hec","enabled":false,"port":8088,"tokens":[]},{"id":"syslog","type":"syslog","enabled":true,"port":5514}]`)
	if err := r.CommitNow(ctx, Change{Event: "input.update", Target: "hec", Actor: "jdoe", Via: "session", RequestID: "7f2669a685156651"}); err != nil {
		t.Fatal(err)
	}
	log, _ = r.Log(ctx, 0, "")
	if len(log) != 2 || log[0].Subject != "input.update hec" || log[0].Author != "jdoe" || log[0].RequestID != "7f2669a685156651" || log[0].Via != "session" {
		t.Fatalf("second commit: %+v", log[0])
	}
	if len(log[0].Files) != 1 || log[0].Files[0] != (FileChange{"M", "inputs/hec.json"}) {
		t.Errorf("files = %+v", log[0].Files)
	}
	if filtered, _ := r.Log(ctx, 0, "dashboards/"); len(filtered) != 1 || filtered[0].Subject != "config.import box" {
		t.Errorf("log of dashboards/ = %+v", filtered)
	}
	if filtered, _ := r.Log(ctx, 0, "inputs/hec.json"); len(filtered) != 2 {
		t.Errorf("log of inputs/hec.json = %d entries", len(filtered))
	}
	diff, err := r.Diff(ctx, log[0].Short, "", "")
	if err != nil || !strings.Contains(diff, "-  \"enabled\": true") || !strings.Contains(diff, "+  \"enabled\": false") || strings.Contains(diff, "README") {
		t.Errorf("diff of one commit: %v\n%s", err, diff)
	}
	diff, err = r.Diff(ctx, log[1].SHA, log[0].SHA, "inputs/")
	if err != nil || !strings.Contains(diff, "inputs/hec.json") || !strings.Contains(diff, `-      "index": "web"`) {
		t.Errorf("diff between two: %v\n%s", err, diff)
	}
	if _, err := r.Diff(ctx, "HEAD~1", "HEAD", ""); err != nil {
		t.Errorf("HEAD~1..HEAD: %v", err)
	}
	for _, bad := range []string{"", "-n", "nope", "HEAD~9", "a b"} {
		if _, err := r.Diff(ctx, bad, "", ""); err == nil {
			t.Errorf("Diff(%q) succeeded", bad)
		}
	}
	for _, bad := range []string{"../x", "-x", "/etc", "a b"} {
		if _, err := r.Log(ctx, 0, bad); err == nil {
			t.Errorf("Log(path %q) succeeded", bad)
		}
	}

	// Authors with characters git reserves.
	a := authorOf("Jane <Doe>\nx")
	if a.name != "Jane Doex" || a.email != "JaneDoex@logline" {
		t.Errorf("authorOf = %+v", a)
	}
	if a := authorOf(""); a != engineAuthor {
		t.Errorf("authorOf(\"\") = %+v", a)
	}
	if a := authorOf("日本"); a.email != "actor@logline" {
		t.Errorf("authorOf(non-ascii) = %+v", a)
	}

	// Reopening finds the history and commits on top of it.
	r2 := open(t, dir)
	write(t, dir, "dashboards.json", `[]`)
	if err := r2.CommitNow(ctx, Change{Event: "dashboard.delete", Target: "ops", Actor: "jdoe", Via: "token"}); err != nil {
		t.Fatal(err)
	}
	log, _ = r2.Log(ctx, 1, "")
	if len(log) != 1 || log[0].Subject != "dashboard.delete ops" || len(log[0].Files) != 1 || log[0].Files[0].Status != "D" {
		t.Errorf("after reopen: %+v", log)
	}
	if st, _ := ReadStatus(dir); st.Commits != 3 || st.Head != log[0].SHA || st.LastCommit.IsZero() {
		t.Errorf("status: %+v", st)
	}
	// The first handle has not seen r2's commit; its next flush finds
	// nothing of its own to commit and takes git's head, count and time.
	if err := r.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.Commits != 3 || st.Head != log[0].SHA || !st.LastCommit.Equal(log[0].At) {
		t.Errorf("status after another process's commit: %+v (want head %s at %v)", st, log[0].Short, log[0].At)
	}
	// Reopening alone keeps the last commit's time.
	if st := open(t, dir).Status(); st.LastCommit.IsZero() || st.Commits != 3 {
		t.Errorf("status after reopen: %+v", st)
	}
}

func TestSecretRefusedAndSeveralChanges(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	seed(t, dir)
	r := open(t, dir)
	// A token leaks into an exported field: the commit is refused, the
	// change stays pending, the status says why.
	write(t, dir, "dashboards.json", `[{"id":"ops","title":"ll_abcdefghijklmnopqrstuvwxyz0123","panels":[]}]`)
	err := r.CommitNow(ctx, Change{Event: "dashboard.update", Target: "ops", Actor: "jdoe", Via: "session", RequestID: "r1"})
	var se *SecretError
	if !errors.As(err, &se) || se.Path != "dashboards/ops.json" {
		t.Fatalf("err = %v", err)
	}
	st, _ := ReadStatus(dir)
	if st.OK || !strings.Contains(st.Error, "dashboards/ops.json") || strings.Contains(st.Error, "ll_abc") || st.Pending != 1 {
		t.Errorf("status: %+v", st)
	}
	if log, _ := r.Log(ctx, 0, ""); len(log) != 1 {
		t.Errorf("a refused commit was written: %+v", log)
	}
	// Fixed, with a second change: one commit listing both.
	write(t, dir, "dashboards.json", `[{"id":"ops","title":"Ops fixed","panels":[]}]`)
	if err := r.CommitNow(ctx, Change{Event: "dashboard.update", Target: "ops", Actor: "jdoe", Via: "session", RequestID: "r2"}); err != nil {
		t.Fatal(err)
	}
	log, _ := r.Log(ctx, 1, "")
	if len(log) != 1 || log[0].Subject != "several changes (2)" || log[0].Author != "logline" || !strings.Contains(log[0].Body, "Request-Id: r1") || !strings.Contains(log[0].Body, "Request-Id: r2") || !strings.Contains(log[0].Body, "by jdoe") {
		t.Errorf("several changes: %+v", log)
	}
	if st, _ := ReadStatus(dir); !st.OK || st.Pending != 0 || st.Error != "" {
		t.Errorf("status after recovery: %+v", st)
	}
}

func TestRunPicksUpHandEdits(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	seed(t, dir)
	r := open(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx, 50*time.Millisecond)
	}()
	write(t, dir, "users.json", `[{"name":"admin","role":"admin","password_hash":"$argon2id$x","enabled":true},{"name":"ops","role":"read_only","password_hash":"$argon2id$y","enabled":true}]`)
	deadline := time.Now().Add(5 * time.Second)
	for {
		log, err := r.Log(context.Background(), 1, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(log) == 1 && log[0].Subject == subjectOutside {
			if log[0].Author != "logline" || len(log[0].Files) != 1 || log[0].Files[0] != (FileChange{"A", "users/ops.json"}) {
				t.Errorf("hand edit commit: %+v", log[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no commit for the hand edit: %+v", log)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	// An enqueued change wakes the worker; the ticker is too slow to
	// take the change for a hand edit first.
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx, time.Hour)
	}()
	write(t, dir, "roles.json", `{"roles":[],"sso":{"groups":{}}}`)
	r.Enqueue(Change{Event: "role.delete", Target: "ops", Actor: "admin", Via: "cli"})
	for {
		log, _ := r.Log(context.Background(), 1, "")
		if len(log) == 1 && log[0].Subject == "role.delete ops" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the worker did not commit: %+v", log)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestWithoutGit(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir)
	r, err := Open(context.Background(), Options{DataDir: dir, Git: "no-such-git-binary"})
	if err != nil || r.Err() == nil {
		t.Fatalf("Open = %v, %v", err, r.Err())
	}
	if err := r.CommitNow(context.Background(), Change{Event: "input.create", Target: "x"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("CommitNow = %v", err)
	}
	if _, err := r.Log(context.Background(), 0, ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Log = %v", err)
	}
	st, err := ReadStatus(dir)
	if err != nil || st.OK || !strings.Contains(st.Error, "git is not installed") {
		t.Errorf("status: %+v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(dir, DirName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a repository directory was made without git")
	}
}

func TestGlobalConfig(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	seed(t, dir)
	r := open(t, dir)
	out, err := r.run(context.Background(), nil, nil, "config", "--global", "--get", "safe.directory")
	if err != nil || strings.TrimSpace(out) != "*" {
		t.Errorf("safe.directory from the repository's global config: %q %v", out, err)
	}
	if out, err := r.run(context.Background(), nil, nil, "config", "--global", "--get", "core.hooksPath"); err != nil || !strings.HasSuffix(strings.TrimSpace(out), "/no-hooks") {
		t.Errorf("core.hooksPath: %q %v", out, err)
	}
	// Idempotent: a second open leaves the file alone.
	fi1, _ := os.Stat(filepath.Join(r.gitDir, "git", "config"))
	open(t, dir)
	fi2, _ := os.Stat(filepath.Join(r.gitDir, "git", "config"))
	if fi1 == nil || fi2 == nil || !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Error("the global config was rewritten on reopen")
	}
}

func TestGitError(t *testing.T) {
	for _, c := range []struct{ stderr, want string }{
		{"git@github.com: Permission denied (publickey).\r\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights", "git push: git@github.com: Permission denied (publickey)."},
		{"fatal: detected dubious ownership in repository at '/x'\nTo add an exception for this directory, call:", "git push: fatal: detected dubious ownership in repository at '/x'"},
		{"To /m\n ! [rejected]        main -> main (non-fast-forward)\nerror: failed to push some refs to '/m'\nhint: Updates were rejected", "git push: ! [rejected]        main -> main (non-fast-forward)"},
		{"something odd\nfatal: the real reason", "git push: fatal: the real reason"},
		{"just this", "git push: just this"},
		{"", "git push: exit status 1"},
	} {
		if got := (&gitError{sub: "push", stderr: c.stderr, err: errors.New("exit status 1")}).Error(); got != c.want {
			t.Errorf("gitError(%q) = %q, want %q", c.stderr, got, c.want)
		}
	}
}

func TestIsConfigEvent(t *testing.T) {
	for ev, want := range map[string]bool{"input.create": true, "hec.token.delete": true, "sourcetype.import": true, "dashboard.update": true, "user.update": true, "role.create": true, "sso.mapping.update": true, "sso.public_url.update": true, "config.restore": true, "sso.provider.test": false, "vector.apply": false, "login": false, "search": false, "token.create": false, "job.create": false, "dashboard.export": false, "dashboard.report": false, "dashboard.embed.create": false, "dashboard.embed.delete": false} {
		if got := IsConfigEvent(ev); got != want {
			t.Errorf("IsConfigEvent(%s) = %v", ev, got)
		}
	}
}
