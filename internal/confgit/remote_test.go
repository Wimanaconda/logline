// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRemote mirrors the history into a local bare repository: the
// first push on set, the worker's push after a commit, the stop when
// the mirror diverges, and the removal.
func TestRemote(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	seed(t, dir)
	r := open(t, dir)
	if st := r.Remote(); st.URL != "" || st.PublicKey != "" {
		t.Fatalf("remote before set: %+v", st)
	}
	mirror := filepath.Join(t.TempDir(), "mirror.git")
	if out, err := exec.Command("git", "init", "--bare", "--quiet", "--initial-branch=main", mirror).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	mirrorHead := func() string {
		out, _ := exec.Command("git", "--git-dir="+mirror, "rev-parse", "--verify", "--quiet", "refs/heads/main").Output()
		return strings.TrimSpace(string(out))
	}

	st, err := r.SetRemote(ctx, mirror, "")
	if err != nil {
		t.Fatal(err)
	}
	if st.URL != mirror || !strings.HasPrefix(st.PublicKey, "ssh-ed25519 ") || st.Error != "" || st.LastPush.IsZero() || st.Pushed != r.Status().Head {
		t.Fatalf("after set: %+v", st)
	}
	if mirrorHead() != st.Pushed {
		t.Errorf("mirror head %s, pushed %s", mirrorHead(), st.Pushed)
	}
	if fi, err := os.Stat(r.deployKeyPath()); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.Getenv("OS") != "Windows_NT") {
		t.Errorf("deploy key: %v %v", fi, err)
	}
	if rs, err := ReadRemoteStatus(dir); err != nil || rs.URL != mirror || rs.Pushed != st.Pushed {
		t.Errorf("remote status file: %+v %v", rs, err)
	}
	pub := st.PublicKey

	// A commit is pushed by the worker.
	cancelCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(cancelCtx, time.Hour)
	}()
	write(t, dir, "dashboards.json", `[]`)
	r.Enqueue(Change{Event: "dashboard.delete", Target: "ops", Actor: "admin", Via: "session"})
	deadline := time.Now().Add(10 * time.Second)
	for {
		head := r.Status().Head
		if head != st.Pushed && mirrorHead() == head {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not pushed: head %s mirror %s remote %+v", head, mirrorHead(), r.Remote())
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done

	// Reopening finds the remote from git's configuration.
	r2 := open(t, dir)
	if st := r2.Remote(); st.URL != mirror || st.PublicKey != pub || st.Pushed != r2.Status().Head {
		t.Errorf("remote after reopen: %+v", st)
	}
	// Another process (the CLI) removing and setting the mirror is seen
	// without a restart.
	if err := r.RemoveRemote(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if st := r2.Remote(); st.URL != "" {
		t.Errorf("remote removed by another process still shown: %+v", st)
	}
	if _, err := r.SetRemote(ctx, mirror, ""); err != nil {
		t.Fatal(err)
	}
	if st := r2.Remote(); st.URL != mirror {
		t.Errorf("remote set by another process not seen: %+v", st)
	}

	// Another repository pushes a different history to the mirror: this
	// one's next push is refused and pushing stops, without force.
	other := t.TempDir()
	seed(t, other)
	write(t, other, "users.json", `[{"name":"someone","role":"admin"}]`)
	o := open(t, other)
	if out, err := exec.Command("git", "--git-dir="+mirror, "update-ref", "-d", "refs/heads/main").CombinedOutput(); err != nil {
		t.Fatalf("empty the mirror: %v %s", err, out)
	}
	if _, err := o.SetRemote(ctx, mirror, ""); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "roles.json", `{"roles":[]}`)
	if err := r2.CommitNow(ctx, Change{Event: "role.delete", Target: "ops", Actor: "admin", Via: "cli"}); err != nil {
		t.Fatal(err)
	}
	err = r2.Push(ctx)
	st = r2.Remote()
	if err == nil || !st.Diverged || !strings.Contains(st.Error, "commits this host does not") {
		t.Fatalf("push onto a diverged mirror: err=%v status=%+v", err, st)
	}
	if mirrorHead() != o.Status().Head {
		t.Error("the diverged mirror was overwritten")
	}
	r2.pushDue = true
	r2.pushIfDue(ctx) // stopped: no attempt
	if r2.Remote().LastAttempt != st.LastAttempt {
		t.Error("pushIfDue pushed onto a diverged mirror")
	}

	// Removing the remote keeps the deploy key.
	if err := r2.RemoveRemote(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r2.Remote(); st.URL != "" || st.PublicKey != pub || st.Diverged {
		t.Errorf("after remove: %+v", st)
	}
	if rs, err := ReadRemoteStatus(dir); err != nil || rs.URL != "" {
		t.Errorf("remote status file after remove: %+v %v", rs, err)
	}
	if err := r2.Push(ctx); err == nil || !strings.Contains(err.Error(), "no remote") {
		t.Errorf("push without a remote: %v", err)
	}
	if _, err := r2.SetRemote(ctx, mirror, ""); err != nil || r2.Remote().PublicKey != pub {
		t.Errorf("set again: %v %+v", err, r2.Remote())
	}
}

func TestRemoteURLs(t *testing.T) {
	for raw, want := range map[string]remoteURL{
		"git@github.com:org/repo.git":              {raw: "git@github.com:org/repo.git", ssh: true, host: "github.com", port: 22},
		"ssh://git@gitea.example.com:2222/o/r.git": {raw: "ssh://git@gitea.example.com:2222/o/r.git", ssh: true, host: "gitea.example.com", port: 2222},
		"ssh://host/r.git":                         {raw: "ssh://host/r.git", ssh: true, host: "host", port: 22},
	} {
		got, err := parseRemoteURL(raw)
		if err != nil || got != want {
			t.Errorf("parseRemoteURL(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	if u, err := parseRemoteURL("file:///srv/mirror.git"); err != nil || u.ssh || u.raw != "/srv/mirror.git" {
		t.Errorf("file URL: %+v %v", u, err)
	}
	for _, bad := range []string{"", "https://github.com/org/repo.git", "relative/path", "git@:x", "ssh://host", "ssh://host:notaport/r", "-oProxyCommand=touch /tmp/x:r.git", "git@-oProxyCommand=x:r.git", "ssh://-oProxyCommand=x/r.git"} {
		if _, err := parseRemoteURL(bad); err == nil {
			t.Errorf("parseRemoteURL(%q) accepted", bad)
		}
	}
	if (remoteURL{host: "h", port: 2222}).hostPattern() != "[h]:2222" || (remoteURL{host: "h", port: 22}).hostPattern() != "h" {
		t.Error("hostPattern")
	}
}

func TestKnownHostsParsing(t *testing.T) {
	// A key of this test's own, as ssh-keyscan would print it.
	dir := t.TempDir()
	r := &Repo{dir: dir, gitDir: dir, hostname: "box"}
	pub, err := r.ensureDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPart := strings.Join(strings.Fields(pub)[:2], " ")
	scan := "# comment line\n[git.example.com]:2222 " + keyPart + "\n"
	keys := parseKnownHosts([]byte(scan))
	if len(keys) != 1 || keys[0].host != "[git.example.com]:2222" || keys[0].keyType != "ssh-ed25519" || !strings.HasPrefix(keys[0].fingerprint, "SHA256:") || keys[0].line != "[git.example.com]:2222 "+keyPart {
		t.Fatalf("parseKnownHosts = %+v", keys)
	}
	he := &HostKeyError{Host: "git.example.com", Keys: []HostKey{{keys[0].keyType, keys[0].fingerprint}}}
	if !strings.Contains(he.Error(), keys[0].fingerprint) || !strings.Contains(he.Error(), "--accept-host-key") {
		t.Errorf("HostKeyError = %s", he)
	}
	var target *HostKeyError
	if !errors.As(error(he), &target) {
		t.Error("errors.As")
	}
	// A pinned host is found without a scan.
	os.WriteFile(r.knownHostsPath(), []byte(keys[0].line+"\n"), 0o600)
	fp, err := r.pinHostKey(context.Background(), remoteURL{host: "git.example.com", port: 2222}, "")
	if err != nil || fp != keys[0].fingerprint {
		t.Errorf("pinned host: %q %v", fp, err)
	}
	// The same key as a second deploy key read: the public half is stable.
	if again, _ := r.ensureDeployKey(); again != pub {
		t.Error("ensureDeployKey made a second key")
	}
}
