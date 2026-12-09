// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/vector"
)

// fakeVector is a stand-in for the vector binary: validate succeeds,
// unless the file named by fail exists, when it prints an error and fails.
func fakeVector(t *testing.T) (bin, fail string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in vector is a shell script")
	}
	dir := t.TempDir()
	fail = filepath.Join(dir, "fail")
	bin = filepath.Join(dir, "vector")
	script := "#!/bin/sh\nif [ -e " + fail + " ]; then echo 'error: sources.in_x: bad port' >&2; exit 78; fi\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, fail
}

func TestInputsEditAndApply(t *testing.T) {
	data := t.TempDir()
	store, err := ingest.NewStore(data)
	if err != nil {
		t.Fatal(err)
	}
	bin, fail := fakeVector(t)
	out := filepath.Join(data, "vector")
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(q), "countIf"):
			// Two inputs, by hours back from now: the events and the
			// newest, per input; the last hour, and five hours before.
			if !strings.Contains(string(q), "GROUP BY `__h`") {
				t.Errorf("the state is read by the hour: %s", q)
			}
			io.WriteString(w, "[\"h\",\"a\",\"b\",\"c\",\"d\"]\n[\"Int64\",\"UInt64\",\"DateTime64(3, 'UTC')\",\"UInt64\",\"DateTime64(3, 'UTC')\"]\n"+
				"[\"0\",\"0\",\"1970-01-01 00:00:00.000\",\"42\",\"2026-11-08 01:00:00.000\"]\n"+
				"[\"5\",\"0\",\"1970-01-01 00:00:00.000\",\"8\",\"2026-11-07 20:00:00.000\"]\n")
		case strings.Contains(string(q), "span.component_id"):
			io.WriteString(w, "[\"c\",\"n\",\"m\"]\n[\"String\",\"UInt64\",\"String\"]\n[\"in_syslog_main\",\"3\",\"address already in use\"]\n")
		default:
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
		}
	}, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{Render: ingest.RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123", ClickHouseDatabase: "logline", ClickHouseUser: "default", DataDir: "/var/lib/vector", ConfigDir: out},
			Password: "pw", OutDir: out, Find: func() (*vector.Runner, error) { return &vector.Runner{Binary: bin}, nil }}
	})
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)

	// Changes are for admins, and validate as the CLI does.
	if code, _ := call(t, ann, env.srv, "POST", "/api/inputs", `{"id":"x","type":"tcp","port":5514}`); code != 403 {
		t.Errorf("user create: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"Bad Id","type":"tcp","port":5514}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("bad id: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"syslog-main","type":"syslog","port":5514,"enabled":true,"index":"os","sourcetype":"syslog"}`); code != 201 || body["pending"] != true {
		t.Fatalf("create: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"clash","type":"syslog","port":5514,"enabled":true}`); code != 400 {
		t.Errorf("listener clash: %d %v", code, body)
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"hec","type":"hec","port":8088,"enabled":true,"token":"chosen-by-the-client"}`)
	if code != 201 || body["input"].(map[string]any)["token"] != nil {
		t.Fatalf("hec create: %d %v", code, body)
	}
	// The secret lives in the input's default token since tokens became
	// per input; the legacy Token field is empty once normalized.
	secretOf := func(in *ingest.Input) string {
		for _, tok := range in.Tokens {
			if tok.Name == ingest.DefaultTokenName {
				return tok.Secret
			}
		}
		return in.Token
	}
	hec, _ := store.Input("hec")
	secret := secretOf(hec)
	if secret == "" || secret == "chosen-by-the-client" || body["token"] != secret {
		t.Errorf("the server makes the HEC token and shows it once: %q %v", secret, body["token"])
	}
	// An edit keeps the token, and the list never shows it.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/hec", `{"type":"hec","port":8089,"enabled":true,"index":"app"}`); code != 200 {
		t.Fatalf("update: %d %v", code, body)
	}
	if again, _ := store.Input("hec"); secretOf(again) != secret || again.Port != 8089 {
		t.Errorf("after update: %+v", again)
	}
	code, body = call(t, ann, env.srv, "GET", "/api/inputs?state=1", "")
	if code != 200 || strings.Contains(stringifyJSON(body), secret) {
		t.Fatalf("list: %d (token shown: %v)", code, strings.Contains(stringifyJSON(body), secret))
	}
	var syslog map[string]any
	for _, x := range body["inputs"].([]any) {
		if m := x.(map[string]any); m["id"] == "syslog-main" {
			syslog = m
		}
	}
	if syslog["events_1h"] != float64(42) || syslog["errors_1h"] != float64(3) || syslog["last_error"] != "address already in use" ||
		syslog["counted_by"] != "input_id=syslog-main" || syslog["group"] != "syslog" {
		t.Errorf("state: %v", syslog)
	}
	// The day by the hour, oldest first, for the card's bars.
	if hourly, _ := syslog["hourly"].([]any); syslog["events_24h"] != float64(50) || len(hourly) != 24 || hourly[23] != float64(42) || hourly[18] != float64(8) ||
		syslog["newest"] != "2026-11-08T01:00:00Z" {
		t.Errorf("the day: %v %v %v", syslog["events_24h"], syslog["hourly"], syslog["newest"])
	}
	if vec := body["vector"].(map[string]any); vec["pending"] != true {
		t.Errorf("pending before apply: %v", vec)
	}

	// The diff shows the new inputs; a failing validation applies nothing.
	code, body = call(t, env.admin, env.srv, "GET", "/api/vector/diff", "")
	if code != 200 || !strings.Contains(stringifyJSON(body), "in_syslog_main") || body["secrets_changed"] != true {
		t.Fatalf("diff: %d %v", code, body)
	}
	if strings.Contains(stringifyJSON(body), secret) || strings.Contains(stringifyJSON(body), `"pw"`) {
		t.Error("the diff holds a secret")
	}
	if err := os.WriteFile(fail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vector/apply", `{}`); code != 422 || !strings.Contains(body["error"].(string), "bad port") {
		t.Errorf("failed validation: %d %v", code, body)
	}
	if _, err := os.Stat(filepath.Join(out, "vector.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a config that failed validation was written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, ingest.SecretsFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed validation wrote secrets.json: %v", err)
	}
	os.Remove(fail)
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vector/apply", `{}`); code != 200 || body["ok"] != true {
		t.Fatalf("apply: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/vector/diff", ""); code != 200 || body["pending"] != false {
		t.Errorf("after apply: %d %v", code, body)
	}
	secrets, _ := os.ReadFile(filepath.Join(out, ingest.SecretsFileName))
	if !strings.Contains(string(secrets), secret) {
		t.Error("the HEC token is not in secrets.json")
	}
	// Delete, and the page has a change to apply again.
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/inputs/hec", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/vector/diff", ""); code != 200 || body["pending"] != true {
		t.Errorf("after delete: %d %v", code, body)
	}
	// Trying refuses what it cannot bound, before it runs anything.
	for _, bad := range []string{`{"input":{"type":"tcp","port":0},"lines":["x"]}`, `{"input":{"type":"tcp","port":5600},"lines":[]}`,
		`{"input":{"type":"tcp","port":5600},"sourcetype":"nope","lines":["x"]}`} {
		if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs/try", bad); code != 400 {
			t.Errorf("%s: %d %v", bad, code, body)
		}
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	for _, want := range []string{`"event":"input.create"`, `"event":"input.update"`, `"event":"input.delete"`, `"event":"vector.apply"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if strings.Contains(string(audit), secret) {
		t.Error("the audit log holds the HEC token")
	}
}

// TestInputsDefaults checks what the API fills in as `logline inputs add`
// does. It needs no Vector, so it runs where the stand-in script does not.
func TestInputsDefaults(t *testing.T) {
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(c.Store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
	})
	sourcetypeOf := func(body map[string]any) any { return body["input"].(map[string]any)["sourcetype"] }
	// A syslog or journald input without a sourcetype gets the type's own;
	// the other types stay as sent.
	code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"syslog","type":"syslog","port":5514,"enabled":true}`)
	if code != 201 || sourcetypeOf(body) != "syslog" {
		t.Errorf("syslog: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"journal","type":"journald","enabled":true}`)
	if code != 201 || sourcetypeOf(body) != "journald" {
		t.Errorf("journald: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"secure","type":"syslog","port":5516,"protocol":"tcp","sourcetype":"linux_secure"}`)
	if code != 201 || sourcetypeOf(body) != "linux_secure" {
		t.Errorf("explicit sourcetype: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"app","type":"tcp","port":5515}`)
	if code != 201 || sourcetypeOf(body) != nil {
		t.Errorf("tcp: %d %v", code, body)
	}
	// Clearing the sourcetype on an edit brings the default back.
	code, body = call(t, env.admin, env.srv, "PUT", "/api/inputs/secure", `{"type":"syslog","port":5516,"protocol":"tcp","enabled":true}`)
	if code != 200 || sourcetypeOf(body) != "syslog" {
		t.Errorf("update: %d %v", code, body)
	}
	if in, _ := store.Input("journal"); in.Sourcetype != "journald" {
		t.Errorf("stored journald input: %+v", in)
	}
}

// TestInputsTokenOnTypeChange: an edit that turns an input into a HEC
// input gets a token from the server, answered this once as on creation;
// an edit away from HEC drops it; an ordinary edit answers none.
func TestInputsTokenOnTypeChange(t *testing.T) {
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(c.Store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
	})
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"x","type":"tcp","port":8088,"enabled":true}`); code != 201 || body["token"] != nil {
		t.Fatalf("tcp create: %d %v", code, body)
	}
	code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/x", `{"type":"hec","port":8088,"enabled":true}`)
	in, _ := store.Input("x")
	secretOf := func(in *ingest.Input) string {
		if t := in.FindToken(ingest.DefaultTokenName); t != nil {
			return t.Secret
		}
		return ""
	}
	answered := body["input"].(map[string]any)
	if code != 200 || secretOf(in) == "" || body["token"] != secretOf(in) || answered["token"] != nil || strings.Contains(fmt.Sprint(answered["tokens"]), secretOf(in)) {
		t.Fatalf("to hec: %d %v (stored %q)", code, body, secretOf(in))
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/x", `{"type":"hec","port":8089,"enabled":true}`); code != 200 || body["token"] != nil {
		t.Errorf("hec edit answers the token again: %d %v", code, body)
	}
	if again, _ := store.Input("x"); secretOf(again) != secretOf(in) {
		t.Errorf("hec edit changed the token: %q -> %q", secretOf(in), secretOf(again))
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/x", `{"type":"http","port":8089,"enabled":true}`); code != 200 || body["token"] != nil {
		t.Errorf("to http: %d %v", code, body)
	}
	if again, _ := store.Input("x"); again.Token != "" || len(again.Tokens) != 0 {
		t.Errorf("an input that is no longer HEC keeps a token: %+v", again.Tokens)
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	if secretOf(in) == "" || strings.Contains(string(audit), secretOf(in)) {
		t.Error("the audit log holds the minted token")
	}
}

func stringifyJSON(v any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				b.WriteString(k + "=")
				walk(e)
				b.WriteString(" ")
			}
		case []any:
			for _, e := range x {
				walk(e)
				b.WriteString(" ")
			}
		case string:
			b.WriteString(`"` + x + `"`)
		default:
			b.WriteString("?")
		}
	}
	walk(v)
	return b.String()
}
