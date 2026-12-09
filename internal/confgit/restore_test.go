// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/sso"
)

const restoreDash = `{"title":"Web traffic","searches":[{"id":"web","query":"index=web"}],"panels":[{"title":"By status","type":"pie","base":"web","query":"| stats count by status","layout":{"x":0,"y":0,"w":6,"h":4}}]}`

// TestRestore walks a configuration through changes and back: a whole
// restore that leaves the accounts alone, a restore of the accounts, a
// returning account with a generated password, a returning HEC input
// with a new token, a refused restore that changes nothing, and the
// nothing-to-restore case.
func TestRestore(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	inputs, err := ingest.NewStore(dir)
	must(err)
	dash, err := dashboard.Open(dir)
	must(err)
	acc, err := auth.Open(dir)
	must(err)
	ssoSt, err := sso.Open(dir, nil)
	must(err)
	st := Stores{Inputs: inputs, Dashboards: dash, Auth: acc, SSO: ssoSt}

	_, err = acc.CreateUser("admin", "Admin", auth.RoleAdmin, "correct-horse-battery-staple", false)
	must(err)
	_, err = acc.CreateUser("ops", "Ops", auth.RoleUser, "another-long-password-1", false)
	must(err)
	_, err = acc.CreateRole(auth.RoleDef{Name: "auditor", Capabilities: []auth.Capability{auth.CapSearch}, Indexes: []string{"*"}}, "admin")
	must(err)
	must(inputs.AddInput(ingest.Input{ID: "syslog", Type: ingest.InputSyslog, Enabled: true, Port: 5514, Protocol: "udp", Sourcetype: "syslog"}))
	hec := ingest.Input{ID: "hec", Type: ingest.InputHEC, Enabled: true, Port: 8088}
	tok, err := hec.AddToken(ingest.HECToken{Name: ingest.DefaultTokenName})
	must(err)
	secret := tok.Secret
	must(inputs.AddInput(hec))
	must(inputs.SaveSourcetype(ingest.Sourcetype{Name: "app:json", Decoder: "json"}))
	var d dashboard.Dashboard
	must(json.Unmarshal([]byte(restoreDash), &d))
	d.Owner = "admin"
	created, err := dash.Create(d)
	must(err)
	_, err = ssoSt.Put(sso.Provider{ID: "okta", Kind: sso.KindOIDC, Name: "Okta", Enabled: true, Issuer: "https://example.okta.com/oauth2/default", ClientID: "cid", ClientSecret: "s3cret"}, "admin")
	must(err)
	_, err = acc.SetSSO(auth.SSOMapping{Groups: map[string][]auth.Role{"eng": {"auditor"}}}, "admin")
	must(err)
	r := open(t, dir)
	first, err := r.Log(ctx, 1, "")
	must(err)
	base := first[0].SHA

	// Changes of every kind.
	must(dash.Delete(created.ID))
	must(inputs.AddInput(ingest.Input{ID: "extra", Type: ingest.InputTCP, Enabled: true, Port: 15999, Sourcetype: "syslog"}))
	hec2, err := inputs.Input("hec")
	must(err)
	hec2.Port = 9088
	must(inputs.UpdateInput(*hec2))
	must(inputs.RemoveSourcetype("app:json"))
	disabled := true
	_, err = acc.UpdateUser("ops", nil, nil, &disabled)
	must(err)
	_, err = acc.CreateUser("temp", "", auth.RoleReadOnly, "temporary-password-123", false)
	must(err)
	must(ssoSt.SetPublicURL("https://logs.example.com"))
	must(r.CommitNow(ctx, Change{Event: "input.update", Target: "many", Actor: "admin", Via: "session"}))

	// The dry run says what a whole restore would do, accounts aside.
	plan, err := r.Restore(ctx, st, RestoreOptions{Ref: base, DryRun: true})
	must(err)
	var got []string
	for _, c := range plan.Changes {
		got = append(got, c.Status+" "+c.Path)
	}
	want := "A dashboards/web-traffic.json, D inputs/extra.json, M inputs/hec.json, A sourcetypes/app%3Ajson.json, M sso.json"
	if strings.Join(got, ", ") != want || plan.Applied || !plan.ApplyNeeded {
		t.Fatalf("plan = %v applied=%v apply_needed=%v", got, plan.Applied, plan.ApplyNeeded)
	}
	if _, err := dash.Get(created.ID); err == nil {
		t.Fatal("the dry run wrote the dashboard")
	}

	// The whole restore.
	res, err := r.Restore(ctx, st, RestoreOptions{Ref: base, Actor: "admin"})
	must(err)
	if !res.Applied || len(res.Changes) != 5 || len(res.NewTokens) != 0 || len(res.NewPasswords) != 0 {
		t.Errorf("whole restore: %+v", res)
	}
	if _, err := dash.Get(created.ID); err != nil {
		t.Errorf("dashboard not back: %v", err)
	}
	if _, err := inputs.Input("extra"); err == nil {
		t.Error("input extra still there")
	}
	in, err := inputs.Input("hec")
	must(err)
	if in.Port != 8088 || len(in.Tokens) != 1 || in.Tokens[0].Secret != secret {
		t.Errorf("hec after restore: port %d tokens %+v (want the secret kept)", in.Port, in.Tokens)
	}
	if sts, _ := inputs.Sourcetypes(); !hasSourcetype(sts, "app:json") {
		t.Error("sourcetype app:json not back")
	}
	if ssoSt.PublicURL() != "" {
		t.Errorf("public URL = %q", ssoSt.PublicURL())
	}
	if p, err := ssoSt.Provider("okta"); err != nil || p.ClientSecret != "s3cret" || !p.Enabled {
		t.Errorf("provider after restore: %+v %v", p, err)
	}
	if u, _ := acc.User("ops"); !u.Disabled {
		t.Error("a whole restore without --users touched the accounts")
	}
	if _, err := acc.User("temp"); err != nil {
		t.Error("a whole restore without --users removed an account")
	}
	// What is exported now matches the base commit outside users/.
	must(r.CommitNow(ctx, Change{Event: "config.restore", Target: base[:7], Actor: "admin", Via: "session", Note: res.Note()}))
	now, err := Export(filesOf(t, dir))
	must(err)
	at, err := r.TreeAt(ctx, base)
	must(err)
	for p, b := range at {
		if strings.HasPrefix(p, "users/") {
			continue
		}
		if string(now[p]) != string(b) {
			t.Errorf("%s differs from the base commit after the restore:\n%s\n---\n%s", p, now[p], b)
		}
	}
	log, _ := r.Log(ctx, 1, "")
	if log[0].Subject != "config.restore "+base[:7] || !strings.Contains(log[0].Body, "Restored: A dashboards/web-traffic.json") {
		t.Errorf("restore commit: %+v", log[0])
	}

	// The accounts, by path: ops enabled again, temp gone, no new password.
	res, err = r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"users/"}, Actor: "admin"})
	must(err)
	if u, _ := acc.User("ops"); u.Disabled {
		t.Error("ops still disabled")
	}
	if _, err := acc.User("temp"); err == nil {
		t.Error("temp still there")
	}
	if len(res.NewPasswords) != 0 {
		t.Errorf("passwords for accounts that existed: %v", res.NewPasswords)
	}
	if _, err := acc.Authenticate("ops", "another-long-password-1", "127.0.0.1"); err != nil {
		t.Errorf("ops lost its password: %v", err)
	}

	// A returning account: disabled, with a generated password.
	must(acc.DeleteUser("ops"))
	res, err = r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"users/ops.json"}, Actor: "admin"})
	must(err)
	u, err := acc.User("ops")
	must(err)
	if pw := res.NewPasswords["ops"]; pw == "" || !u.Disabled || !u.MustChange || u.DisplayName != "Ops" {
		t.Errorf("returning account: %+v password %q", u, pw)
	}

	// A returning HEC input: a new token, shown once.
	must(inputs.RemoveInput("hec"))
	res, err = r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"inputs/hec.json"}, Actor: "admin"})
	must(err)
	in, err = inputs.Input("hec")
	must(err)
	minted := res.NewTokens["hec"][ingest.DefaultTokenName]
	if minted == "" || minted == secret || len(in.Tokens) != 1 || in.Tokens[0].Secret != minted || !res.ApplyNeeded {
		t.Errorf("returning HEC input: tokens %+v minted %q apply_needed %v", in.Tokens, minted, res.ApplyNeeded)
	}

	// Refused as a whole: an account holds a role the restore would
	// remove, so nothing changes.
	_, err = acc.CreateRole(auth.RoleDef{Name: "newrole", Capabilities: []auth.Capability{auth.CapSearch}, Indexes: []string{"*"}}, "admin")
	must(err)
	_, err = acc.CreateUser("holder", "", "newrole", "holder-password-12345", false)
	must(err)
	must(r.CommitNow(ctx, Change{Event: "role.create", Target: "newrole", Actor: "admin", Via: "session"}))
	_, err = r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"roles/"}, Actor: "admin"})
	if err == nil || !strings.Contains(err.Error(), `holds role "newrole"`) {
		t.Errorf("restore removing a held role: %v", err)
	}
	if !acc.RoleExists("newrole") {
		t.Error("the refused restore removed the role")
	}
	// With the accounts in the same restore it goes through: holder is
	// removed with the role.
	res, err = r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: []string{"roles/", "users/holder.json"}, Actor: "admin"})
	must(err)
	if acc.RoleExists("newrole") {
		t.Error("newrole still there")
	}
	if _, err := acc.User("holder"); err == nil {
		t.Error("holder still there")
	}

	// Nothing to restore, bad refs and bad paths.
	must(r.CommitNow(ctx, Change{Event: "config.restore", Target: base[:7], Actor: "admin", Via: "session"}))
	head, _ := r.Log(ctx, 1, "")
	res, err = r.Restore(ctx, st, RestoreOptions{Ref: head[0].SHA, Users: true, Actor: "admin"})
	if err != nil || len(res.Changes) != 0 || res.Applied || res.ApplyNeeded {
		t.Errorf("restore to the head: %+v %v", res, err)
	}
	if _, err := r.Restore(ctx, st, RestoreOptions{Ref: "nope"}); err == nil {
		t.Error("an unknown ref restored")
	}
	for _, bad := range [][]string{{"../x"}, {"secrets/"}, {"dashboards/x"}, {"inputs/a/b.json"}} {
		if _, err := r.Restore(ctx, st, RestoreOptions{Ref: base, Paths: bad}); err == nil {
			t.Errorf("paths %v accepted", bad)
		}
	}
}

func hasSourcetype(list []ingest.Sourcetype, name string) bool {
	for _, s := range list {
		if s.Name == name {
			return true
		}
	}
	return false
}
