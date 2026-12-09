// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// TestRestoreEgress: the outbound setting is exported without the
// proxy's password, the secret check refuses a tree that has it, and a
// restore brings the setting back keeping the stored password when the
// proxy and user match.
func TestRestoreEgress(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st := filesOf(t, dir)
	store := egress.OpenStore(st, secrets.Generate())
	pw := "Proxy-Pw-77"
	if _, _, err := store.Set(egress.Change{Settings: egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.corp.example:8080", Username: "svc-logline", NoProxy: []string{".corp.example"}}}, Password: &pw, Version: egress.VersionAbsent}, "admin"); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(st)
	if err != nil {
		t.Fatal(err)
	}
	got := string(tree[egress.File])
	if !strings.Contains(got, `"url": "http://proxy.corp.example:8080"`) || strings.Contains(got, "password") || strings.Contains(got, pw) || strings.Contains(got, secrets.Prefix) || strings.Contains(got, "updated_by") {
		t.Fatalf("egress.json = %s", got)
	}
	if err := Scan(tree); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{`{"proxy": {"mode": "manual", "password": "x"}}`, `{"proxy": {"url": "http://u:p@proxy.example:1"}}`} {
		if err := Scan(Tree{egress.File: []byte(leak)}); err == nil {
			t.Errorf("the secret check let %s through", leak)
		}
	}
	if err := r.CommitNow(ctx, Change{Event: "egress.update", Actor: "admin", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, err := r.Log(ctx, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	base := first[0].SHA
	if _, _, err := store.Set(egress.Change{Settings: egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}}, Version: egress.VersionAny}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "egress.update", Actor: "admin", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	res, err := r.Restore(ctx, Stores{Egress: store}, RestoreOptions{Ref: base, Paths: []string{egress.File}, Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Path != egress.File || !res.Applied {
		t.Fatalf("restore: %+v", res)
	}
	back, _, err := store.Load()
	if err != nil || back.Proxy.Mode != egress.ModeManual || back.Proxy.URL != "http://proxy.corp.example:8080" {
		t.Fatalf("restored: %+v %v", back.Proxy, err)
	}
	// The password set before the switch to off went with it (the user
	// name changed), so the restore says it came back without one.
	if back.Proxy.Password != "" || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "password") {
		t.Fatalf("password %q, warnings %v", back.Proxy.Password, res.Warnings)
	}
	if !IsConfigEvent("egress.update") || IsConfigEvent("egress.test") {
		t.Fatal("egress events")
	}
}
