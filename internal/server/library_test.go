// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ingest"
)

func TestLibraryAPI(t *testing.T) {
	dir := t.TempDir()
	store, err := ingest.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) { c.Store = store })
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)

	code, body := call(t, ann, env.srv, "GET", "/api/library", "")
	if code != 200 || len(body["entries"].([]any)) < 15 {
		t.Fatalf("list: %d %v", code, body)
	}
	code, body = call(t, ann, env.srv, "GET", "/api/library/postgresql", "")
	if code != 200 || body["vrl"] == "" || len(body["entry"].(map[string]any)["samples"].([]any)) == 0 {
		t.Fatalf("entry: %d %v", code, body)
	}
	if code, _ := call(t, ann, env.srv, "GET", "/api/library/nope", ""); code != 404 {
		t.Errorf("unknown entry: %d", code)
	}
	// Importing changes the configuration: admins only.
	if code, _ := call(t, ann, env.srv, "POST", "/api/library/postgresql/import", `{}`); code != 403 {
		t.Errorf("user import: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/library/postgresql/import", `{}`); code != 201 || body["apply"] != true {
		t.Fatalf("import: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/library/postgresql/import", `{}`); code != 409 {
		t.Errorf("twice: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/library/mysql:error/import", `{"as":"mysql"}`); code != 201 {
		t.Errorf("import as: %d", code)
	}
	// The sourcetypes list says where each copy stands.
	_, body = call(t, ann, env.srv, "GET", "/api/sourcetypes", "")
	found := false
	for _, x := range body["sourcetypes"].([]any) {
		m := x.(map[string]any)
		if m["name"] == "mysql" {
			lib, _ := m["library"].(map[string]any)
			found = lib != nil && lib["entry"] == "mysql:error" && lib["update"] == false
		}
	}
	if !found {
		t.Errorf("mysql copy not listed with its library state: %v", body)
	}
	if code, _ := call(t, ann, env.srv, "GET", "/api/sourcetypes/mysql/upgrade", ""); code != 409 {
		t.Errorf("up to date: %d", code)
	}
	// An older copy the tenant changed: the diff shows it, keep keeps it,
	// upgrade replaces it.
	st, err := store.Sourcetype("mysql")
	if err != nil {
		t.Fatal(err)
	}
	st.Library.Version, st.Description = 0, "our MySQL"
	if err := store.SaveSourcetype(*st); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, ann, env.srv, "GET", "/api/sourcetypes/mysql/upgrade", "")
	if code != 200 || !strings.Contains(strings.ReplaceAll(stringify(body["diff"]), " ", ""), "our") {
		t.Errorf("pending: %d %v", code, body)
	}
	if code, _ := call(t, ann, env.srv, "POST", "/api/sourcetypes/mysql/upgrade", `{}`); code != 403 {
		t.Errorf("user upgrade: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/sourcetypes/mysql/upgrade", `{"keep":true}`); code != 200 || body["apply"] != false {
		t.Errorf("keep: %d %v", code, body)
	}
	if st, _ := store.Sourcetype("mysql"); st.Description != "our MySQL" || st.Library.Kept == 0 {
		t.Errorf("after keep: %+v", st)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/sourcetypes/mysql/upgrade", `{}`); code != 200 || body["apply"] != true {
		t.Errorf("upgrade: %d %v", code, body)
	}
	if st, _ := store.Sourcetype("mysql"); st.Description == "our MySQL" || st.Library.Version == 0 {
		t.Errorf("after upgrade: %+v", st)
	}
	// Trying is the workbench: power and up; a user is refused.
	if code, _ := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", `{"sourcetype":"json","lines":["x"]}`); code != 403 {
		t.Errorf("user try: %d", code)
	}
	if _, err := env.auth.CreateUser("pat", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann = env.login(t, "pat", testPassword)
	// The trial endpoint refuses what it cannot bound.
	for _, bad := range []string{`{"lines":["x"]}`, `{"library":"postgresql","sourcetype":"json","lines":["x"]}`,
		`{"sourcetype":"json","lines":[]}`, `{"sourcetype":"json","lines":[` + strings.Repeat(`"x",`, 50) + `"x"]}`} {
		if code, body := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", bad); code != 400 {
			t.Errorf("%s: %d %v", bad, code, body)
		}
	}
	if code, _ := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", `{"library":"nope"}`); code != 404 {
		t.Errorf("unknown entry: %d", code)
	}
	// Guessing is the workbench too, bounded the same way, and ranks the
	// host's copy (mysql, imported above) over the entry it came from.
	if code, _ := call(t, env.login(t, "viewer", testPassword), env.srv, "POST", "/api/sourcetypes/guess", `{"lines":["x"]}`); code != 403 {
		t.Errorf("viewer guess: %d", code)
	}
	if code, _ := call(t, ann, env.srv, "POST", "/api/sourcetypes/guess", `{"lines":[]}`); code != 400 {
		t.Errorf("empty guess: %d", code)
	}
	if code, body := call(t, ann, env.srv, "POST", "/api/sourcetypes/guess", `{"lines":["the quick brown fox"]}`); code != 200 || len(body["candidates"].([]any)) != 0 {
		t.Errorf("prose guess: %d %v", code, body)
	}
	mysql := `{"lines":["2026-11-05T14:22:01.123456Z 12 [Warning] [MY-010055] [Server] IP address '203.0.113.9' could not be resolved: Name or service not known"]}`
	code, body = call(t, ann, env.srv, "POST", "/api/sourcetypes/guess", mysql)
	cands, _ := body["candidates"].([]any)
	if code != 200 || len(cands) == 0 {
		t.Fatalf("mysql guess: %d %v", code, body)
	}
	if top := cands[0].(map[string]any); top["name"] != "mysql" || top["library"] != false || top["why"] == "" {
		t.Errorf("top candidate: %v", top)
	}
	// Each candidate carries a first look at the fields it reads (an
	// additive key: older pages ignore it).
	if prev, _ := cands[0].(map[string]any)["preview"].([]any); len(prev) == 0 {
		t.Errorf("top candidate has no preview: %v", cands[0])
	} else if f := prev[0].(map[string]any); f["name"] == "" || f["value"] == nil {
		t.Errorf("preview field: %v", f)
	}
	for _, c := range cands {
		if c.(map[string]any)["name"] == "mysql:error" {
			t.Errorf("the entry the copy came from is listed too: %v", c)
		}
	}
	// The workbench's save and delete: admins only; a definition is
	// validated; saving over an imported copy keeps where it came from;
	// a sourcetype an input uses, or a built-in, cannot be deleted.
	if code, _ := call(t, ann, env.srv, "PUT", "/api/sourcetypes/mine", `{"decoder":"json"}`); code != 403 {
		t.Errorf("power save: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sourcetypes/mine", `{"decoder":"nope"}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("bad decoder: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sourcetypes/mine", `{"name":"other","decoder":"json"}`); code != 400 {
		t.Errorf("name mismatch: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sourcetypes/mine", `{"decoder":"kv","description":"ours","numeric":["bytes"]}`); code != 201 || body["created"] != true {
		t.Errorf("create: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sourcetypes/mine", `{"decoder":"kv","description":"ours, again"}`); code != 200 || body["created"] != false {
		t.Errorf("replace: %d %v", code, body)
	}
	if st, _ := store.Sourcetype("mine"); st.Description != "ours, again" || len(st.Numeric) != 0 {
		t.Errorf("after replace: %+v", st)
	}
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/sourcetypes/mysql", `{"decoder":"regex","regex":"^(?P<msg>.*)$","description":"edited copy"}`); code != 200 {
		t.Errorf("edit the copy: %d", code)
	}
	if st, _ := store.Sourcetype("mysql"); st.Library == nil || st.Library.Name != "mysql:error" || st.Description != "edited copy" {
		t.Errorf("the copy lost its entry: %+v", st)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sourcetypes/syslog", `{"decoder":"syslog","description":"our syslog"}`); code != 201 {
		t.Errorf("override a built-in: %d %v", code, body)
	}
	// Trying a definition that is not saved, with its VRL in the answer;
	// one that does not validate is refused before Vector is asked.
	if code, body := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", `{"definition":{"decoder":"nope"},"lines":["x"]}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("bad definition: %d %v", code, body)
	}
	if code, body := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", `{"definition":{"decoder":"json"},"sourcetype":"json","lines":["x"]}`); code != 400 {
		t.Errorf("definition and name: %d %v", code, body)
	}
	// The search-time half is validated with the rest.
	for _, bad := range []string{`{"extract":["no group"]}`, `{"aliases":{"a":"a"}}`, `{"calculated":{"x":"if("}}`} {
		if code, body := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", `{"definition":{"decoder":"json","search_time":`+bad+`},"lines":["x"]}`); code != 400 || body["kind"] != "invalid" {
			t.Errorf("bad search_time %s: %d %v", bad, code, body)
		}
	}
	// A multiline sourcetype's pasted text must start with a line that
	// starts an event.
	if code, body := call(t, ann, env.srv, "POST", "/api/sourcetypes/try", `{"definition":{"decoder":"none","multiline":"^\\d{4}-"},"lines":["  at Foo.bar()","2026-01-01 x"]}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("multiline first line: %d %v", code, body)
	}
	if code, _ := call(t, ann, env.srv, "DELETE", "/api/sourcetypes/mine", ""); code != 403 {
		t.Errorf("power delete: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/sourcetypes/json", ""); code != 409 {
		t.Errorf("delete a built-in: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/sourcetypes/nope", ""); code != 404 {
		t.Errorf("delete nothing: %d %v", code, body)
	}
	if err := store.SaveInputs([]ingest.Input{{ID: "tcp-mine", Type: ingest.InputTCP, Port: 5150, Enabled: true, Sourcetype: "mine"}}); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/sourcetypes/mine", ""); code != 409 || !strings.Contains(body["error"].(string), "input tcp-mine") {
		t.Errorf("delete one in use: %d %v", code, body)
	}
	if err := store.SaveInputs(nil); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/sourcetypes/mine", ""); code != 200 || body["deleted"] != "mine" {
		t.Errorf("delete: %d %v", code, body)
	}
	if _, err := store.Sourcetype("mine"); err == nil {
		t.Error("still there after the delete")
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	for _, want := range []string{`"event":"sourcetype.import"`, `"event":"sourcetype.upgrade"`, `"keep":true`, `"event":"sourcetype.save"`, `"event":"sourcetype.delete"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func stringify(v any) string {
	var b strings.Builder
	for _, l := range v.([]any) {
		m := l.(map[string]any)
		b.WriteString(m["op"].(string) + m["text"].(string) + "\n")
	}
	return b.String()
}
