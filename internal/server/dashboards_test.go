// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/logx"
)

const sampleDashboard = `{"title":"Web traffic","searches":[{"id":"web","query":"index=web"}],
"panels":[{"title":"By status","type":"pie","base":"web","query":"| stats count by status","layout":{"x":0,"y":0,"w":6,"h":4}},
{"title":"Volume","type":"line","query":"index=web | timechart count","layout":{"x":6,"y":0,"w":6,"h":4}}]}`

func TestDashboards(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = st
	})
	if _, err := env.auth.CreateUser("ann", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	viewer := env.login(t, "viewer", testPassword)

	// A viewer may list and read but not create.
	if code, body := call(t, viewer, env.srv, "POST", "/api/dashboards", sampleDashboard); code != 403 || body["kind"] != "forbidden" {
		t.Fatalf("viewer create: %d %v", code, body)
	}
	// The list holds only the built-ins until someone makes one, and of
	// those a readonly account sees the ones reading an index it may
	// search (Ingest, and the Web access, Authentication and Network
	// traffic dashboards over the ordinary indexes, and Engine health for
	// its _metrics panels); the others read only _audit.
	if code, body := call(t, viewer, env.srv, "GET", "/api/dashboards", ""); code != 200 || len(body["dashboards"].([]any)) != 5 {
		t.Fatalf("viewer list: %d %v", code, body)
	}

	// Ann creates one; the id comes from the title and she owns it.
	code, body := call(t, ann, env.srv, "POST", "/api/dashboards", sampleDashboard)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	d := body["dashboard"].(map[string]any)
	if d["id"] != "web-traffic" || d["owner"] != "ann" || d["earliest"] != "-24h" || body["can_edit"] != true {
		t.Errorf("created: %v", body)
	}
	version := d["updated_at"].(string)

	// Invalid dashboards are refused with what is wrong.
	if code, body := call(t, ann, env.srv, "POST", "/api/dashboards", `{"title":"Bad","panels":[{"type":"pie","query":"index=web | stats count by","layout":{"w":4,"h":2}}]}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("invalid create: %d %v", code, body)
	}

	// Everyone sees it; only Ann and admins may edit.
	code, body = call(t, viewer, env.srv, "GET", "/api/dashboards/web-traffic", "")
	if code != 200 || body["can_edit"] != false {
		t.Errorf("viewer get: %d %v", code, body)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/dashboards", "")
	list := tenantDashboards(body)
	if code != 200 || len(list) != 1 || list[0]["panels"].(float64) != 2 || list[0]["can_edit"] != false {
		t.Errorf("viewer list: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/dashboards", "")
	if code != 200 || tenantDashboards(body)[0]["can_edit"] != true {
		t.Errorf("admin list: %d %v", code, body)
	}

	// Another user cannot change or delete it.
	if _, err := env.auth.CreateUser("bob", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	bob := env.login(t, "bob", testPassword)
	edited, _ := json.Marshal(map[string]any{"title": "Bob's", "updated_at": version, "panels": []any{}, "searches": []any{}})
	if code, body := call(t, bob, env.srv, "PUT", "/api/dashboards/web-traffic", string(edited)); code != 403 {
		t.Errorf("bob update: %d %v", code, body)
	}
	if code, _ := call(t, bob, env.srv, "DELETE", "/api/dashboards/web-traffic", ""); code != 403 {
		t.Errorf("bob delete: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/dashboards/web-traffic", string(edited)); code != 403 {
		t.Errorf("viewer update: %d", code)
	}

	// The owner updates it with the version she loaded; the owner stays.
	d["title"] = "Web"
	d["owner"] = "bob"
	upd, _ := json.Marshal(d)
	code, body = call(t, ann, env.srv, "PUT", "/api/dashboards/web-traffic", string(upd))
	if code != 200 {
		t.Fatalf("update: %d %v", code, body)
	}
	nd := body["dashboard"].(map[string]any)
	if nd["title"] != "Web" || nd["owner"] != "ann" || nd["updated_by"] != "ann" || nd["updated_at"] == version {
		t.Errorf("updated: %v", nd)
	}
	// The same version again is stale: 409.
	if code, body := call(t, ann, env.srv, "PUT", "/api/dashboards/web-traffic", string(upd)); code != 409 || body["kind"] != "conflict" {
		t.Errorf("stale update: %d %v", code, body)
	}
	// An admin may edit without a version, and delete.
	d["updated_at"] = nil
	d["title"] = "Web (admin)"
	upd, _ = json.Marshal(d)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/dashboards/web-traffic", string(upd)); code != 200 || body["dashboard"].(map[string]any)["updated_by"] != "admin" {
		t.Errorf("admin update: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/dashboards/nope", ""); code != 404 {
		t.Errorf("missing: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/dashboards/web-traffic", ""); code != 200 {
		t.Errorf("admin delete: %d", code)
	}
	if code, _ := call(t, ann, env.srv, "GET", "/api/dashboards/web-traffic", ""); code != 404 {
		t.Errorf("after delete: %d", code)
	}
	for _, ev := range []string{"dashboard.create", "dashboard.update", "dashboard.delete"} {
		if len(auditLines(t, env.dir, ev)) == 0 {
			t.Errorf("no %s audit line", ev)
		}
	}
}

// Tags are capped at ten and are lower-case words; the API refuses the
// eleventh and a tag with a space, each with what is wrong.
func TestDashboardTags(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = st
	})
	post := func(tags []string) (int, map[string]any) {
		body, _ := json.Marshal(map[string]any{"title": "Tagged", "tags": tags, "searches": []any{}, "panels": []any{}})
		return call(t, env.admin, env.srv, "POST", "/api/dashboards", string(body))
	}
	var tags []string
	for i := 0; i < dashboard.MaxTags; i++ {
		tags = append(tags, fmt.Sprintf("t%02d", i))
	}
	if code, body := post(tags); code != 201 || len(body["dashboard"].(map[string]any)["tags"].([]any)) != dashboard.MaxTags {
		t.Errorf("ten tags: %d %v", code, body)
	}
	if code, body := post(append(tags, "one-more")); code != 400 || body["kind"] != "invalid" || !strings.Contains(body["error"].(string), "more than 10 tags") {
		t.Errorf("eleven tags: %d %v", code, body)
	}
	if code, body := post([]string{"web", "Not A Word"}); code != 400 || body["kind"] != "invalid" || !strings.Contains(body["error"].(string), `tag "not a word"`) {
		t.Errorf("bad tag: %d %v", code, body)
	}
}

// A favorites file that cannot be read is logged, and the list shows
// without stars rather than failing.
func TestDashboardsWithUnreadableFavorites(t *testing.T) {
	dir := t.TempDir()
	st, err := dashboard.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) { c.Dashboards = st; c.Logger = logx.New(&logBuf, "json") })
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/dashboards/logline-audit/favorite", `{"favorite":true}`); code != 200 {
		t.Fatalf("favorite: %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "dashboard-favorites.json"), []byte("{not json"), 0o640); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/dashboards", "")
	if code != 200 || len(body["dashboards"].([]any)) != len(dashboard.Builtins()) {
		t.Fatalf("list: %d %v", code, body)
	}
	for _, x := range body["dashboards"].([]any) {
		if x.(map[string]any)["favorite"] == true {
			t.Errorf("a star survived the corrupt file: %v", x)
		}
	}
	var logged bool
	for _, l := range logLines(t, &logBuf) {
		if l["msg"] == "dashboard favorites unreadable" && l["user"] == "admin" && strings.Contains(l["err"].(string), "not valid JSON") {
			logged = true
		}
	}
	if !logged {
		t.Errorf("not logged: %s", logBuf.String())
	}
}

// The logline- ids are the built-ins', today's and any to come: a create
// or import with one answers 400 reserved, so the client can drop the id
// and try again, and a title in that namespace gets an id outside it.
func TestReservedDashboardIDs(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = st
	})
	if _, err := env.auth.CreateUser("ann", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	for _, id := range []string{"logline-metrics", "logline-audit"} {
		code, body := call(t, ann, env.srv, "POST", "/api/dashboards", `{"id":"`+id+`","title":"Mine","searches":[],"panels":[]}`)
		if code != 400 || body["kind"] != "reserved" || !strings.Contains(body["error"].(string), "reserved") {
			t.Errorf("create %s: %d %v", id, code, body)
		}
	}
	code, body := call(t, ann, env.srv, "POST", "/api/dashboards", `{"title":"Logline metrics","searches":[],"panels":[]}`)
	if code != 201 || body["dashboard"].(map[string]any)["id"] != "ann-logline-metrics" {
		t.Fatalf("slugged: %d %v", code, body)
	}
	// The one she made is hers to delete; the id she did not get is nobody's.
	if code, _ := call(t, ann, env.srv, "DELETE", "/api/dashboards/ann-logline-metrics", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, ann, env.srv, "PUT", "/api/dashboards/logline-metrics", `{"title":"x"}`); code != 404 {
		t.Errorf("update a reserved id nobody has: %d", code)
	}
}

// tenantDashboards is a list answer without the built-ins.
func tenantDashboards(body map[string]any) []map[string]any {
	var out []map[string]any
	for _, x := range body["dashboards"].([]any) {
		if m := x.(map[string]any); m["builtin"] != true {
			out = append(out, m)
		}
	}
	return out
}

// The built-ins are listed for everyone, read-only for everyone, and
// cloned into a dashboard of the caller's; favorites are per account and
// go with the account.
func TestBuiltinDashboardsAndFavorites(t *testing.T) {
	st, err := dashboard.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) { c.Dashboards = st })
	if _, err := env.auth.CreateUser("ann", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, viewer, env.srv, "GET", "/api/dashboards/logline-audit", "")
	if code != 200 || body["can_edit"] != false || body["dashboard"].(map[string]any)["builtin"] != true {
		t.Fatalf("read a built-in: %d %v", code, body)
	}
	b := body["dashboard"].(map[string]any)
	payload, _ := json.Marshal(b)
	for _, c := range []*http.Client{ann, env.admin} {
		if code, body := call(t, c, env.srv, "PUT", "/api/dashboards/logline-audit", string(payload)); code != 403 {
			t.Errorf("change a built-in: %d %v", code, body)
		}
		if code, body := call(t, c, env.srv, "DELETE", "/api/dashboards/logline-audit", ""); code != 403 {
			t.Errorf("delete a built-in: %d %v", code, body)
		}
	}
	// Clone to edit: the UI posts the built-in under a new title.
	b["title"], b["id"] = "Audit (copy)", ""
	payload, _ = json.Marshal(b)
	code, body = call(t, ann, env.srv, "POST", "/api/dashboards", string(payload))
	if code != 201 || body["dashboard"].(map[string]any)["builtin"] == true || body["dashboard"].(map[string]any)["owner"] != "ann" {
		t.Fatalf("clone: %d %v", code, body)
	}
	// Favorites: the viewer marks the built-in it can see, ann the copy.
	if code, body := call(t, viewer, env.srv, "PUT", "/api/dashboards/logline-ingest/favorite", `{"favorite":true}`); code != 200 {
		t.Errorf("favorite: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/dashboards/nope/favorite", `{"favorite":true}`); code != 404 {
		t.Errorf("favorite unknown: %d", code)
	}
	if code, _ := call(t, ann, env.srv, "PUT", "/api/dashboards/audit-copy/favorite", `{"favorite":true}`); code != 200 {
		t.Errorf("ann favorite: %d", code)
	}
	favorites := func(c *http.Client) []string {
		_, body := call(t, c, env.srv, "GET", "/api/dashboards", "")
		var out []string
		for _, x := range body["dashboards"].([]any) {
			if m := x.(map[string]any); m["favorite"] == true {
				out = append(out, m["id"].(string))
			}
		}
		return out
	}
	if got := favorites(viewer); len(got) != 1 || got[0] != "logline-ingest" {
		t.Errorf("viewer favorites: %v", got)
	}
	if got := favorites(ann); len(got) != 1 || got[0] != "audit-copy" {
		t.Errorf("ann favorites: %v", got)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/users/ann", ""); code != 200 {
		t.Fatal("delete ann")
	}
	if favs, _ := st.Favorites("ann"); len(favs) != 0 {
		t.Errorf("ann's favorites outlived her: %v", favs)
	}
}

// A dashboard is private or shared. Sharing takes dashboards.share: a
// user's new dashboards are private, seen by the owner and admins only
// (404 to everyone else, so the id confirms nothing); a power user
// shares; a dashboard already shared stays so under its owner's edits
// without the capability, and making one private never needs it.
func TestPrivateDashboards(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = st
	})
	for name, role := range map[string]auth.Role{"ann": auth.RoleUser, "pat": auth.RolePower} {
		if _, err := env.auth.CreateUser(name, "", role, testPassword, false); err != nil {
			t.Fatal(err)
		}
	}
	ann := env.login(t, "ann", testPassword)
	pat := env.login(t, "pat", testPassword)
	viewer := env.login(t, "viewer", testPassword)

	// Ann cannot share; the refusal names the capability.
	code, body := call(t, ann, env.srv, "POST", "/api/dashboards", sampleDashboard)
	if code != 403 || body["kind"] != "forbidden" || !strings.Contains(body["error"].(string), "dashboards.share") {
		t.Fatalf("user shares: %d %v", code, body)
	}
	private := strings.Replace(sampleDashboard, `{"title":"Web traffic",`, `{"title":"Web traffic","private":true,`, 1)
	code, body = call(t, ann, env.srv, "POST", "/api/dashboards", private)
	if code != 201 || body["dashboard"].(map[string]any)["private"] != true {
		t.Fatalf("user creates private: %d %v", code, body)
	}
	// Pat shares one.
	code, body = call(t, pat, env.srv, "POST", "/api/dashboards", strings.Replace(sampleDashboard, "Web traffic", "Pats", 1))
	if code != 201 || body["dashboard"].(map[string]any)["private"] == true {
		t.Fatalf("power shares: %d %v", code, body)
	}

	// The viewer and Pat see Pats only; Ann sees both of these; the admin
	// sees everything. Ann's private one is 404 to the others, to read,
	// change, delete and star alike.
	ids := func(c *http.Client) []string {
		_, body := call(t, c, env.srv, "GET", "/api/dashboards", "")
		var out []string
		for _, d := range tenantDashboards(body) {
			out = append(out, d["id"].(string))
		}
		return out
	}
	if got := ids(viewer); fmt.Sprint(got) != "[pats]" {
		t.Errorf("viewer sees %v", got)
	}
	if got := ids(pat); fmt.Sprint(got) != "[pats]" {
		t.Errorf("pat sees %v", got)
	}
	if got := ids(ann); fmt.Sprint(got) != "[pats web-traffic]" {
		t.Errorf("ann sees %v", got)
	}
	if got := ids(env.admin); fmt.Sprint(got) != "[pats web-traffic]" {
		t.Errorf("admin sees %v", got)
	}
	_, mine := call(t, ann, env.srv, "GET", "/api/dashboards", "")
	if d := tenantDashboards(mine)[1]; d["private"] != true || d["can_edit"] != true {
		t.Errorf("ann's list entry: %v", d)
	}
	for _, req := range [][3]string{{"GET", "/api/dashboards/web-traffic", ""}, {"PUT", "/api/dashboards/web-traffic", private}, {"DELETE", "/api/dashboards/web-traffic", ""}, {"PUT", "/api/dashboards/web-traffic/favorite", `{"favorite":true}`}} {
		// The viewer lacks dashboards.write, so the capability refuses
		// the PUT and DELETE first (403); Pat holds it and sees 404.
		clients := []*http.Client{pat}
		if req[0] == "GET" || strings.HasSuffix(req[1], "/favorite") {
			clients = append(clients, viewer)
		}
		for _, c := range clients {
			if code, body := call(t, c, env.srv, req[0], req[1], req[2]); code != 404 {
				t.Errorf("%s %s on another's private dashboard: %d %v", req[0], req[1], code, body)
			}
		}
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/dashboards/web-traffic", "")
	if code != 200 || body["can_edit"] != true {
		t.Errorf("admin reads a private dashboard: %d %v", code, body)
	}

	// Ann cannot make hers shared; the admin can; then Ann may keep it
	// shared or take it private again.
	code, body = call(t, ann, env.srv, "GET", "/api/dashboards/web-traffic", "")
	d := body["dashboard"].(map[string]any)
	d["private"] = false
	d["updated_at"] = nil
	shared, _ := json.Marshal(d)
	if code, body := call(t, ann, env.srv, "PUT", "/api/dashboards/web-traffic", string(shared)); code != 403 || body["kind"] != "forbidden" {
		t.Errorf("user shares on update: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/dashboards/web-traffic", string(shared)); code != 200 || body["dashboard"].(map[string]any)["private"] == true {
		t.Fatalf("admin shares: %d %v", code, body)
	}
	if got := ids(viewer); fmt.Sprint(got) != "[pats web-traffic]" {
		t.Errorf("viewer after sharing sees %v", got)
	}
	if code, body := call(t, ann, env.srv, "PUT", "/api/dashboards/web-traffic", string(shared)); code != 200 {
		t.Errorf("owner keeps it shared: %d %v", code, body)
	}
	d["private"] = true
	back, _ := json.Marshal(d)
	if code, body := call(t, ann, env.srv, "PUT", "/api/dashboards/web-traffic", string(back)); code != 200 || body["dashboard"].(map[string]any)["private"] != true {
		t.Errorf("owner takes it private: %d %v", code, body)
	}
	if got := ids(viewer); fmt.Sprint(got) != "[pats]" {
		t.Errorf("viewer after unsharing sees %v", got)
	}
	// The audit lines carry it.
	lines := auditLines(t, env.dir, "dashboard.update")
	if len(lines) == 0 || lines[len(lines)-1].Details["private"] != true {
		t.Errorf("audit: %+v", lines)
	}
	// dashboards.share is no longer reserved.
	for _, c := range auth.Capabilities {
		if c.Name == auth.CapDashboardsShare && c.Reserved {
			t.Error("dashboards.share still reserved")
		}
	}
}

// TestDashboardSharedWithHomeFolder: a private dashboard shared with an
// account and then a role (D132-4), a home dashboard (D132-5), a folder
// (D132-6) and the first panel's search on the list (D132-7).
func TestDashboardSharedWithHomeFolder(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = st
	})
	for name, role := range map[string]auth.Role{"ann": auth.RoleUser, "pat": auth.RolePower} {
		if _, err := env.auth.CreateUser(name, "", role, testPassword, false); err != nil {
			t.Fatal(err)
		}
	}
	ann := env.login(t, "ann", testPassword)
	pat := env.login(t, "pat", testPassword)
	viewer := env.login(t, "viewer", testPassword)
	entry := func(c *http.Client, id string) map[string]any {
		_, body := call(t, c, env.srv, "GET", "/api/dashboards", "")
		for _, d := range body["dashboards"].([]any) {
			if m := d.(map[string]any); m["id"] == id {
				return m
			}
		}
		return nil
	}

	// Ann cannot share hers with anyone, by name or role.
	shared := strings.Replace(sampleDashboard, `{"title":"Web traffic",`, `{"title":"Anns","private":true,"shared_with":{"users":["viewer"]},`, 1)
	if code, body := call(t, ann, env.srv, "POST", "/api/dashboards", shared); code != 403 || !strings.Contains(body["error"].(string), "dashboards.share") {
		t.Fatalf("user shares by name: %d %v", code, body)
	}
	// Pat shares a private one with the viewer, in a folder.
	pats := strings.Replace(sampleDashboard, `{"title":"Web traffic",`, `{"title":"Pats","private":true,"folder":" Ops / Web/ ","shared_with":{"users":["viewer"," viewer"]},`, 1)
	code, body := call(t, pat, env.srv, "POST", "/api/dashboards", pats)
	if code != 201 {
		t.Fatalf("power shares by name: %d %v", code, body)
	}
	d := body["dashboard"].(map[string]any)
	if d["folder"] != "Ops/Web" || fmt.Sprint(d["shared_with"]) != "map[users:[viewer]]" {
		t.Errorf("stored: folder %v, shared_with %v", d["folder"], d["shared_with"])
	}
	v := entry(viewer, "pats")
	if v == nil || v["shared"] != true || v["shared_with"] != nil || v["can_edit"] != false || v["folder"] != "Ops/Web" {
		t.Fatalf("viewer's entry: %v", v)
	}
	if first, _ := v["first"].(map[string]any); first == nil || first["query"] != "index=web | stats count by status" || first["earliest"] != "-24h" {
		t.Errorf("first search: %v", v["first"])
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/dashboards/pats", ""); code != 200 {
		t.Errorf("viewer reads it: %d", code)
	}
	if entry(ann, "pats") != nil {
		t.Errorf("ann sees pats before the role is added")
	}
	if p := entry(pat, "pats"); fmt.Sprint(p["shared_with"]) != "map[users:[viewer]]" {
		t.Errorf("owner's entry lists the share: %v", p["shared_with"])
	}
	// Shared with the user role, Ann sees it too.
	_, got := call(t, pat, env.srv, "GET", "/api/dashboards/pats", "")
	doc := got["dashboard"].(map[string]any)
	doc["shared_with"] = map[string]any{"users": []string{"viewer"}, "roles": []string{"user"}}
	b, _ := json.Marshal(doc)
	if code, body := call(t, pat, env.srv, "PUT", "/api/dashboards/pats", string(b)); code != 200 {
		t.Fatalf("add a role: %d %v", code, body)
	}
	if e := entry(ann, "pats"); e == nil || e["shared"] != true {
		t.Errorf("ann by role: %v", e)
	}

	// The admin shares Ann's private one with the viewer; Ann may narrow
	// it, not widen it.
	code, body = call(t, ann, env.srv, "POST", "/api/dashboards", strings.Replace(sampleDashboard, `{"title":"Web traffic",`, `{"title":"Anns","private":true,`, 1))
	if code != 201 {
		t.Fatalf("ann creates: %d %v", code, body)
	}
	_, got = call(t, env.admin, env.srv, "GET", "/api/dashboards/anns", "")
	doc = got["dashboard"].(map[string]any)
	doc["shared_with"] = map[string]any{"users": []string{"viewer", "pat"}}
	b, _ = json.Marshal(doc)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/dashboards/anns", string(b)); code != 200 {
		t.Fatalf("admin shares ann's: %d %v", code, body)
	}
	_, got = call(t, ann, env.srv, "GET", "/api/dashboards/anns", "")
	doc = got["dashboard"].(map[string]any)
	doc["shared_with"] = map[string]any{"users": []string{"viewer"}}
	b, _ = json.Marshal(doc)
	if code, body := call(t, ann, env.srv, "PUT", "/api/dashboards/anns", string(b)); code != 200 {
		t.Errorf("ann narrows: %d %v", code, body)
	}
	_, got = call(t, ann, env.srv, "GET", "/api/dashboards/anns", "")
	doc = got["dashboard"].(map[string]any)
	doc["shared_with"] = map[string]any{"users": []string{"viewer"}, "roles": []string{"readonly"}}
	b, _ = json.Marshal(doc)
	if code, _ := call(t, ann, env.srv, "PUT", "/api/dashboards/anns", string(b)); code != 403 {
		t.Errorf("ann widens: %d", code)
	}

	// The viewer's home: set, listed, read back; gone with the dashboard.
	if code, body := call(t, viewer, env.srv, "PUT", "/api/dashboard-home", `{"id":"pats"}`); code != 200 {
		t.Fatalf("set home: %d %v", code, body)
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/dashboard-home", ""); body["id"] != "pats" {
		t.Errorf("home = %v", body)
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/dashboards", ""); body["home"] != "pats" || entry(viewer, "pats")["home"] != true {
		t.Errorf("list home = %v", body["home"])
	}
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/dashboard-home", `{"id":"nope"}`); code != 404 {
		t.Errorf("home of a missing dashboard: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/dashboards/pats", ""); code != 200 {
		t.Fatalf("delete")
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/dashboard-home", ""); body["id"] != "" {
		t.Errorf("home after delete = %v", body)
	}
	// Built-ins sit in the Logline folder.
	if e := entry(env.admin, "logline-ingest"); e == nil || e["folder"] != "Logline" {
		t.Errorf("built-in folder: %v", e)
	}
	// A folder too deep is refused.
	deep := strings.Replace(sampleDashboard, `{"title":"Web traffic",`, `{"title":"Deep","folder":"a/b/c/d",`, 1)
	if code, body := call(t, pat, env.srv, "POST", "/api/dashboards", deep); code != 400 || !strings.Contains(body["error"].(string), "deeper than 3") {
		t.Errorf("deep folder: %d %v", code, body)
	}
}
