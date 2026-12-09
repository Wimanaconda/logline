// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/saved"
)

func lookupEnv(t *testing.T, more func(c *Config)) *testEnv {
	t.Helper()
	return newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
		if more != nil {
			more(c)
		}
	})
}

// TestLookupReplaceIf: a PUT with the hash the editor read replaces the
// lookup whole (new columns included) only while the lookup still has
// that hash; a stale hash is a 409 and changes nothing, a lookup that is
// gone a 404; the kind, description and definition stay.
func TestLookupReplaceIf(t *testing.T) {
	env := lookupEnv(t, nil)
	pat := env.account(t, "pat", auth.RolePower)
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"csv":"host,team\nweb-01,platform\n","description":"who runs what","definition":{"case_insensitive":true}}`)
	if code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	hash := body["lookup"].(map[string]any)["hash"].(string)

	put := func(c *http.Client, body string) (int, map[string]any) {
		return call(t, c, env.srv, "PUT", "/api/lookups/hosts", body)
	}
	if code, body := put(viewer, `{"csv":"host\nx\n","hash":"`+hash+`"}`); code != 403 {
		t.Errorf("viewer: %d %v", code, body)
	}
	if code, body := put(pat, `{"csv":"host\nx\n","hash":"`+hash+`","kind":"kv"}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("hash with a kind: %d %v", code, body)
	}
	// A column added and a row changed, in one replace.
	code, body = put(pat, `{"csv":"host,team,tier\nweb-01,platform,prod\nweb-02,platform,test\n","hash":"`+hash+`"}`)
	if code != 200 {
		t.Fatalf("replace: %d %v", code, body)
	}
	m := body["lookup"].(map[string]any)
	if m["rows"] != float64(2) || fmt.Sprint(m["fields"]) != "[host team tier]" || m["description"] != "who runs what" || m["definition"] == nil || m["updated_by"] != "pat" {
		t.Errorf("replaced: %v", m)
	}
	// The hash read before is stale now: refused, nothing written.
	if code, body := put(pat, `{"csv":"host\nlost\n","hash":"`+hash+`"}`); code != 409 || body["kind"] != "changed" {
		t.Errorf("stale hash: %d %v", code, body)
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/lookups/hosts", ""); body["lookup"].(map[string]any)["rows"] != float64(2) {
		t.Errorf("a refused replace wrote: %v", body)
	}
	// The upload's checks still run.
	newHash := m["hash"].(string)
	if code, body := put(pat, `{"csv":"a b\n1\n","hash":"`+newHash+`"}`); code != 400 {
		t.Errorf("bad header: %d %v", code, body)
	}
	if code, body := put(pat, `{"csv":"zone\nlan\n","hash":"`+newHash+`","definition":{"match_type":{"host":"WILDCARD"}}}`); code != 400 {
		t.Errorf("a definition that does not fit: %d %v", code, body)
	}
	// Gone: 404, nothing made.
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nope", `{"csv":"a\n1\n","hash":"`+newHash+`"}`); code != 404 {
		t.Errorf("gone: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/lookups/nope", ""); code != 404 {
		t.Errorf("a replace of a missing lookup made one: %d", code)
	}
	// A KV store lookup stays one, its rows keyed.
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/watch", `{"kind":"kv","fields":["user"]}`); code != 201 {
		t.Fatalf("kv: %d %v", code, body)
	}
	_, body = call(t, viewer, env.srv, "GET", "/api/lookups/watch", "")
	kvHash := body["lookup"].(map[string]any)["hash"].(string)
	code, body = call(t, pat, env.srv, "PUT", "/api/lookups/watch", `{"csv":"_key,user,why\n,ann,test\n","hash":"`+kvHash+`"}`)
	if code != 200 || body["lookup"].(map[string]any)["kind"] != lookup.KindKV {
		t.Fatalf("kv replace: %d %v", code, body)
	}
	_, body = call(t, viewer, env.srv, "GET", "/api/lookups/watch", "")
	if row := body["rows"].([]any)[0].([]any); len(row[0].(string)) != 24 || row[1] != "ann" {
		t.Errorf("kv row: %v", row)
	}
	audited := false
	for _, e := range readAudit(t, env.dir) {
		if e.Event == "lookup.update" && e.Details["replace"] == "editor" {
			audited = true
		}
	}
	if !audited {
		t.Error("the replace is not audited")
	}
}

// TestLookupTry: the try answers the rows `lookup` gives for a key now,
// with the lookup's definition; a field the lookup lacks and a bad query
// are refused.
func TestLookupTry(t *testing.T) {
	env := lookupEnv(t, nil)
	pat := env.account(t, "pat", auth.RolePower)
	viewer := env.login(t, "viewer", testPassword)
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"csv":"host,team\nweb-01,platform\nWEB-01,other\ndb-01,data\n"}`); code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/nets", `{"csv":"net,zone\n10.0.0.0/8,lan\n10.1.0.0/16,lab\n0.0.0.0/0,internet\n","definition":{"match_type":{"net":"CIDR"},"max_matches":2}}`); code != 201 {
		t.Fatalf("upload nets: %d %v", code, body)
	}
	try := func(name string, kv ...string) (int, map[string]any) {
		q := url.Values{}
		for i := 0; i+1 < len(kv); i += 2 {
			q.Add("field", kv[i])
			q.Add("value", kv[i+1])
		}
		return call(t, viewer, env.srv, "GET", "/api/lookups/"+name+"/try?"+q.Encode(), "")
	}
	rows := func(body map[string]any) [][]string {
		var out [][]string
		for _, r := range body["rows"].([]any) {
			var row []string
			for _, v := range r.([]any) {
				row = append(row, v.(string))
			}
			out = append(out, row)
		}
		return out
	}
	code, body := try("hosts", "host", "web-01")
	if code != 200 || !reflect.DeepEqual(rows(body), [][]string{{"web-01", "platform"}}) || fmt.Sprint(body["fields"]) != "[host team]" || body["definition"] != nil {
		t.Errorf("exact: %d %v", code, body)
	}
	if code, body := try("hosts", "host", "nothing"); code != 200 || len(body["rows"].([]any)) != 0 {
		t.Errorf("no match: %d %v", code, body)
	}
	// The definition applies: CIDR, two matches, in the table's order.
	code, body = try("nets", "net", "10.1.2.3")
	if code != 200 || !reflect.DeepEqual(rows(body), [][]string{{"10.0.0.0/8", "lan"}, {"10.1.0.0/16", "lab"}}) || body["definition"] == nil {
		t.Errorf("cidr: %d %v", code, body)
	}
	// Case-insensitive keys after a definition change.
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"definition":{"case_insensitive":true,"max_matches":5}}`); code != 200 {
		t.Fatalf("define: %d %v", code, body)
	}
	if code, body := try("hosts", "host", "Web-01"); code != 200 || len(rows(body)) != 2 {
		t.Errorf("any case: %d %v", code, body)
	}
	for _, bad := range []string{"", "?field=host", "?field=host&value=a&value=b", "?field=nope&value=x"} {
		if code, body := call(t, viewer, env.srv, "GET", "/api/lookups/hosts/try"+bad, ""); code != 400 || body["kind"] != "invalid" {
			t.Errorf("bad try %q: %d %v", bad, code, body)
		}
	}
	if code, _ := try("missing", "a", "b"); code != 404 {
		t.Errorf("missing lookup: %d", code)
	}
}

// TestLookupUsedBy: the list says which saved searches name each
// lookup, among those the caller sees, and which sourcetypes apply it
// automatically, to those who may read the inputs.
func TestLookupUsedBy(t *testing.T) {
	var stStore *ingest.Store
	env := lookupEnv(t, func(c *Config) {
		ss, err := saved.Open(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Saved = ss
		if stStore, err = ingest.NewStore(c.Root); err != nil {
			t.Fatal(err)
		}
		c.Store = stStore
	})
	viewer := env.login(t, "viewer", testPassword)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/lookups/hosts", `{"csv":"host,team\nweb-01,platform\n"}`); code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/lookups/quiet", `{"csv":"a\n1\n"}`); code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	for _, q := range []string{
		`{"title":"Teams","query":"index=web | stats count by host | lookup hosts host OUTPUT team","earliest":"-1h","latest":"now","shared":true}`,
		`{"title":"Private","query":"index=web [| inputlookup Hosts.csv | fields host]","earliest":"-1h","latest":"now"}`,
	} {
		if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", q); code != 201 {
			t.Fatalf("saved: %d %v", code, body)
		}
	}
	if err := stStore.SaveSourcetype(ingest.Sourcetype{Name: "web:access", Decoder: "none", SearchTime: &ingest.SearchTime{Lookups: []string{"hosts host OUTPUT team"}}}); err != nil {
		t.Fatal(err)
	}
	used := func(c *http.Client) map[string][]string {
		code, body := call(t, c, env.srv, "GET", "/api/lookups", "")
		if code != 200 {
			t.Fatalf("list: %d %v", code, body)
		}
		out := map[string][]string{}
		for _, l := range body["lookups"].([]any) {
			m := l.(map[string]any)
			out[m["name"].(string)] = nil
			uses, _ := m["used_by"].([]any)
			for _, u := range uses {
				x := u.(map[string]any)
				out[m["name"].(string)] = append(out[m["name"].(string)], x["kind"].(string)+":"+x["title"].(string)+":"+x["command"].(string))
			}
		}
		return out
	}
	if got := used(env.admin); !reflect.DeepEqual(got, map[string][]string{"hosts": {"sourcetype:web:access:automatic", "saved:Private:inputlookup", "saved:Teams:lookup"}, "quiet": nil}) {
		t.Errorf("admin: %v", got)
	}
	if got := used(viewer); !reflect.DeepEqual(got, map[string][]string{"hosts": {"saved:Teams:lookup"}, "quiet": nil}) {
		t.Errorf("viewer: %v", got)
	}
}

func TestLookupsInQuery(t *testing.T) {
	for q, want := range map[string]map[string]string{
		"| inputlookup hosts": {"hosts": "inputlookup"},
		"index=x | lookup local=true Hosts.csv host OUTPUT team":       {"hosts": "lookup"},
		"index=x | outputlookup append=true key_field=k watch":         {"watch": "outputlookup"},
		"index=x [| inputlookup a | fields h] | lookup b x | lookup a": {"a": "inputlookup", "b": "lookup"},
		`index=x lookup=foo | eval lookup="y"`:                         {},
		"index=x | LOOKUP nets net":                                    {"nets": "lookup"},
	} {
		if got := lookupsInQuery(q); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", q, got, want)
		}
	}
}
