// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMigrateServicesControl: a roles file and a token from 1.4 that
// hold services.control get operations.run and upgrades.run once; the
// built-ins need nothing; a fresh install has nothing to migrate and
// never does.
func TestMigrateServicesControl(t *testing.T) {
	dir := t.TempDir()
	roles := `{"roles":[{"name":"ops","capabilities":["services.control","health.read"],"indexes":["*"]},{"name":"user","description":"changed","capabilities":[],"indexes":["web"]}],"sso":{"groups":{}}}`
	tokens := `[{"id":"t1","name":"ops script","user":"olga","hash":"x","scope":"full","capabilities":["services.control"]},{"id":"t2","name":"search","user":"olga","hash":"y","scope":"search"}]`
	for name, body := range map[string]string{"roles.json": roles, "tokens.json": tokens} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	done, err := st.MigrateCapabilities("logline")
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 2 || done[0].Kind != "token" || done[0].Name != "t1" || done[1].Kind != "role" || done[1].Name != "ops" {
		t.Fatalf("migrated: %+v", done)
	}
	ops, _ := st.AccessOf("ops", nil)
	if !ops.Can(CapOperationsRun) || !ops.Can(CapUpgradesRun) {
		t.Errorf("ops: %v", ops.Capabilities)
	}
	for _, tok := range st.Tokens("olga") {
		has := slices.Contains(tok.Capabilities, CapOperationsRun) && slices.Contains(tok.Capabilities, CapUpgradesRun)
		if (tok.ID == "t1") != has {
			t.Errorf("token %s: %v", tok.ID, tok.Capabilities)
		}
	}
	// Recorded in the file: a second store, and a second call, change
	// nothing.
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := again.MigrateCapabilities("logline"); err != nil || len(done) != 0 {
		t.Errorf("second run: %+v %v", done, err)
	}

	// A fresh install writes the marker with its first roles file.
	fresh, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if done, err := fresh.MigrateCapabilities("logline"); err != nil || len(done) != 0 {
		t.Errorf("fresh: %+v %v", done, err)
	}
	if _, err := fresh.CreateRole(RoleDef{Name: "logs", Capabilities: []Capability{CapServicesControl}, Indexes: []string{}}, "admin"); err != nil {
		t.Fatal(err)
	}
	if done, err := fresh.MigrateCapabilities("logline"); err != nil || len(done) != 0 {
		t.Errorf("a role made after the split was widened: %+v %v", done, err)
	}
}

// TestMigrateAfterRollback: a rollback to 1.5 rewrites roles.json
// without its migrations. The upgrade back leaves alone the role an
// administrator narrowed on 1.6 and 1.5 did not touch, and widens the
// role and the token made on 1.5 meanwhile, and a role 1.5 rewrote
// (D412-17).
func TestMigrateAfterRollback(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.MigrateCapabilities("logline"); err != nil {
		t.Fatal(err)
	}
	// On 1.6: restarts only, and restarts with backups.
	for _, d := range []RoleDef{
		{Name: "restarts", Capabilities: []Capability{CapServicesControl, CapHealthRead}, Indexes: []string{}},
		{Name: "backups", Capabilities: []Capability{CapServicesControl, CapOperationsRun}, Indexes: []string{}},
		{Name: "edited", Capabilities: []Capability{CapServicesControl}, Indexes: []string{}},
	} {
		if _, err := st.CreateRole(d, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.CreateUser("olga", "", RoleAdmin, "a long enough password", false); err != nil {
		t.Fatal(err)
	}
	_, narrow, err := st.CreateTokenWith("olga", TokenOptions{Name: "narrow", Scope: "full", Capabilities: []Capability{CapServicesControl}})
	if err != nil {
		t.Fatal(err)
	}
	// 1.5 writes roles.json as it knows it: no migrations, "edited" given
	// health.read on its Roles page, a role and a token made there.
	roles := `{"roles":[{"name":"restarts","capabilities":["health.read","services.control"],"indexes":[]},` +
		`{"name":"backups","capabilities":["operations.run","services.control"],"indexes":[]},` +
		`{"name":"edited","capabilities":["health.read","services.control"],"indexes":[]},` +
		`{"name":"made15","capabilities":["services.control"],"indexes":[]}],"sso":{"groups":{}}}`
	if err := os.WriteFile(filepath.Join(dir, "roles.json"), []byte(roles), 0o600); err != nil {
		t.Fatal(err)
	}
	var toks []Token
	b, err := os.ReadFile(filepath.Join(dir, "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &toks); err != nil {
		t.Fatal(err)
	}
	toks = append(toks, Token{ID: "t15", Name: "made on 1.5", User: "olga", Hash: "z", Scope: "full", Capabilities: []Capability{CapServicesControl}})
	b, _ = json.Marshal(toks) // cannot fail: plain data
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	back, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	done, err := back.MigrateCapabilities("logline")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range done {
		got = append(got, m.Kind+" "+m.Name)
	}
	slices.Sort(got)
	if want := []string{"role edited", "role made15", "token t15"}; !slices.Equal(got, want) {
		t.Fatalf("widened %v, want %v", got, want)
	}
	for name, want := range map[Role][]Capability{
		"restarts": {CapHealthRead, CapServicesControl},
		"backups":  {CapOperationsRun, CapServicesControl},
	} {
		d, err := back.RoleDef(name)
		if err != nil || !slices.Equal(d.Capabilities, want) {
			t.Errorf("%s: %v %v, want %v", name, d.Capabilities, err, want)
		}
	}
	for _, tok := range back.Tokens("olga") {
		if tok.ID == narrow.ID && !slices.Equal(tok.Capabilities, []Capability{CapServicesControl}) {
			t.Errorf("the narrowed token: %v", tok.Capabilities)
		}
	}
	// Once more: nothing.
	if done, err := back.MigrateCapabilities("logline"); err != nil || len(done) != 0 {
		t.Fatalf("again: %+v %v", done, err)
	}
}

// TestExpandServicesControl: a list written for 1.5 gets both split
// capabilities; one that names either is taken as written.
func TestExpandServicesControl(t *testing.T) {
	out, added := ExpandServicesControl([]Capability{CapSearch, " services.control"})
	if !slices.Equal(added, []Capability{CapOperationsRun, CapUpgradesRun}) || len(out) != 4 {
		t.Fatalf("1.5 list: %v %v", out, added)
	}
	for _, l := range [][]Capability{{CapServicesControl, CapOperationsRun}, {CapServicesControl, CapUpgradesRun}, {CapSearch}, nil} {
		if out, added := ExpandServicesControl(l); added != nil || !slices.Equal(out, l) {
			t.Errorf("%v: %v %v", l, out, added)
		}
	}
	if n := ServicesControlNote([]Capability{CapOperationsRun}, []Capability{CapUpgradesRun}); !strings.Contains(n, "operations.run added") || !strings.Contains(n, "upgrades.run left out") || !strings.Contains(n, "deprecated") {
		t.Errorf("note: %s", n)
	}
	if ServicesControlNote(nil, nil) != "" {
		t.Error("a note for nothing")
	}
}
