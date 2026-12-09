// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
)

// TestRestoreSaved: saved searches are exported one file each without
// their webhook URLs, the email settings without the password, and a
// restore brings a deleted search back (its webhook dropped and named)
// and the settings back without the password.
func TestRestoreSaved(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	store, err := saved.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	mail, err := notify.OpenMail(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := store.Create(saved.Search{Title: "Web errors", Owner: "pat", Query: "index=web level=error", Schedule: &saved.Schedule{Cron: "*/5 * * * *", Enabled: true},
		Alert: &saved.Alert{Condition: saved.CondResults, Actions: []saved.Action{{Type: saved.ActionWebhook, URL: "https://hooks.example.test/secret"}, {Type: saved.ActionIndex}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := mail.Set(notify.MailSettings{Host: "smtp.example.test", Username: "u", Password: "p", From: "logline@example.test"}, "admin"); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	got := string(tree["searches/web-errors.json"])
	if !strings.Contains(got, `"query": "index=web level=error"`) || strings.Contains(got, "hooks.example.test") || strings.Contains(got, "updated_at") || !strings.Contains(got, `"type": "webhook"`) {
		t.Errorf("searches/web-errors.json = %s", got)
	}
	if _, ok := tree["searches/disk-space.json"]; !ok {
		t.Error("the built-ins are not exported")
	}
	m := string(tree["mail.json"])
	if !strings.Contains(m, `"host": "smtp.example.test"`) || strings.Contains(m, "password") || strings.Contains(m, "updated_by") {
		t.Errorf("mail.json = %s", m)
	}
	if err := Scan(tree); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "savedsearch.create", Target: sv.ID, Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, err := r.Log(ctx, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	base := first[0].SHA
	// Delete the search and turn mail off, commit, then restore the
	// search by path and the mail with everything.
	if err := store.Delete(sv.ID); err != nil {
		t.Fatal(err)
	}
	if err := mail.Set(notify.MailSettings{}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "savedsearch.delete", Target: sv.ID, Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, Stores{}, RestoreOptions{Ref: base, Paths: []string{"searches/"}, Actor: "admin"}); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Errorf("restore without the store: %v", err)
	}
	stores := Stores{Saved: store, Mail: mail}
	res, err := r.Restore(ctx, stores, RestoreOptions{Ref: base, Paths: []string{"searches/web-errors.json"}, Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Status != "A" || !res.Applied {
		t.Errorf("restore by path: %+v", res)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "web-errors") || !strings.Contains(res.Warnings[0], "webhook") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	back, err := store.Get(sv.ID)
	if err != nil || back.Owner != "pat" || len(back.Alert.Actions) != 1 || back.Alert.Actions[0].Type != saved.ActionIndex {
		t.Errorf("restored: %+v %v", back, err)
	}
	if mail.Configured() {
		t.Error("mail came back with a restore by another path")
	}
	res, err = r.Restore(ctx, stores, RestoreOptions{Ref: base, Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if !mail.View().Configured || mail.View().PasswordSet {
		t.Errorf("mail after a whole restore: %+v", mail.View())
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning about the password: %v", res.Warnings)
	}
	for _, ev := range []string{"savedsearch.create", "savedsearch.update", "savedsearch.delete", "savedsearch.seed", "mail.update"} {
		if !IsConfigEvent(ev) {
			t.Errorf("%s is not a configuration event", ev)
		}
	}
	for _, ev := range []string{"savedsearch.run", "mail.test", "alert.fired"} {
		if IsConfigEvent(ev) {
			t.Errorf("%s is a configuration event", ev)
		}
	}
}

// TestRestoreSavedActionSettings: an action's mode, copies, message and
// limits are in the history's file and come back with a restore; the
// send counts, run state, are not in it (D390-10).
func TestRestoreSavedActionSettings(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	store, err := saved.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits := &saved.Limits{MaxPerRun: 40, MaxPerHour: 100, MaxPerDay: 500, AllowedDomains: []string{"example.com"}}
	sv, err := store.Create(saved.Search{Title: "Accounts locked", Owner: "pat", Query: `index=auth action=locked | stats count by user | eval email=user."@example.com"`,
		Schedule: &saved.Schedule{Cron: "*/5 * * * *", Enabled: true},
		Alert: &saved.Alert{Condition: saved.CondResults, Actions: []saved.Action{
			{Type: saved.ActionEmail, To: []string{"$result.email$"}, Cc: []string{"security@example.com"}, Subject: "Locked: $result.user$", Message: "Hi $result.user$", Mode: saved.ModeEachRow, Limits: limits},
			{Type: saved.ActionIndex}}}})
	if err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	got := string(tree["searches/accounts-locked.json"])
	for _, want := range []string{`"mode": "each_row"`, `"cc": [`, `"message": "Hi $result.user$"`, `"max_per_run": 40`, `"max_per_hour": 100`, `"max_per_day": 500`, `"allowed_domains": [`, `"$result.email$"`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in searches/accounts-locked.json:\n%s", want, got)
		}
	}
	for path := range tree {
		if strings.Contains(path, "saved-state") {
			t.Errorf("the run state (and the send counts) went to the history: %s", path)
		}
	}
	if err := r.CommitNow(ctx, Change{Event: "savedsearch.create", Target: sv.ID, Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, err := r.Log(ctx, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(sv.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "savedsearch.delete", Target: sv.ID, Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, Stores{Saved: store}, RestoreOptions{Ref: first[0].SHA, Paths: []string{"searches/accounts-locked.json"}, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	back, err := store.Get(sv.ID)
	if err != nil {
		t.Fatal(err)
	}
	a := back.Alert.Actions[0]
	if a.Mode != saved.ModeEachRow || a.Message != "Hi $result.user$" || len(a.Cc) != 1 || a.Limits == nil || len(a.Limits.AllowedDomains) != 1 || a.Limits.MaxPerRun != 40 || a.Limits.MaxPerDay != 500 {
		t.Errorf("restored: %+v %+v", a, a.Limits)
	}
}
