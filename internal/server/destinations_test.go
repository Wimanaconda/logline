// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// productFake stands in for Slack, Teams, PagerDuty and a chat service
// at once, on a local port: it records what each path got. No test
// reaches the real services.
type productFake struct {
	srv *httptest.Server
	mu  sync.Mutex
	got map[string][]map[string]any
}

func newProductFake(t *testing.T) *productFake {
	f := &productFake{got: map[string][]map[string]any{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body) // a test reads what it got; a bad body shows as nil
		key := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[0]
		f.mu.Lock()
		f.got[key] = append(f.got[key], body)
		f.mu.Unlock()
		switch key {
		case "pd":
			w.WriteHeader(202)
			io.WriteString(w, `{"status":"success","message":"Event processed"}`)
		case "teams":
			w.WriteHeader(202)
		case "slackapi":
			f.mu.Lock()
			n := len(f.got[key])
			f.mu.Unlock()
			fmt.Fprintf(w, `{"ok":true,"ts":"1700000000.%06d"}`, n)
		default:
			io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *productFake) of(key string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.got[key]...)
}

// waitFor polls until ok or five seconds pass.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited for %s", what)
}

type destEnv struct {
	*detectEnv
	in    *inbox.Store
	dests *destinations.Store
	fake  *productFake
}

func newDestEnv(t *testing.T) *destEnv {
	t.Helper()
	e := &destEnv{fake: newProductFake(t)}
	e.detectEnv = newDetectEnv(t, lookupCH, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		e.in, e.dests = inbox.Open(st), destinations.Open(st, nil)
		c.Inbox, c.Destinations = e.in, e.dests
		if err := c.SSO.SetPublicURL("https://logline.example.com"); err != nil {
			t.Fatal(err)
		}
	})
	return e
}

// rowsRunner is the scheduler's engine with a search that returns rows.
type rowsRunner struct{ rows []map[string]any }

func (r rowsRunner) RunSearch(context.Context, saved.Search, saved.Actor) (saved.Result, error) {
	return saved.Result{Count: len(r.rows), Columns: []string{"user", "host", "src_ip"}, Rows: r.rows, Indexes: []string{"*"}}, nil
}
func (rowsRunner) Health(context.Context) health.Report                     { return nil }
func (rowsRunner) Insert(context.Context, []map[string]any) error           { return nil }
func (rowsRunner) Audit(saved.Actor, string, string, error, map[string]any) {}

// TestDestinations: who may see and change them, the secrets kept in,
// the actions checked against them, preview and test, a firing that
// links its inbox items, PagerDuty following an item to its
// resolution, the inbox's notices, the delivery log, and deleting one
// in use.
func TestDestinations(t *testing.T) {
	env := newDestEnv(t)
	if _, err := env.auth.CreateUser("pat", "", auth.RolePower, testPassword, false); err != nil {
		t.Fatal(err)
	}
	pat := env.login(t, "pat", testPassword)
	viewer := env.login(t, "viewer", testPassword)
	base := env.fake.srv.URL

	if code, _ := call(t, viewer, env.srv, "GET", "/api/destinations", ""); code != 403 {
		t.Errorf("viewer: %d", code)
	}
	if code, body := call(t, pat, env.srv, "GET", "/api/destinations", ""); code != 200 || body["can_edit"] != false {
		t.Errorf("pat lists: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/destinations", `{"name":"x","type":"teams","url":"https://x"}`); code != 403 {
		t.Errorf("pat creates: %d", code)
	}
	create := func(body string) string {
		t.Helper()
		code, out := call(t, env.admin, env.srv, "POST", "/api/destinations", body)
		if code != 201 {
			t.Fatalf("create %s: %d %v", body, code, out)
		}
		return out["destination"].(map[string]any)["id"].(string)
	}
	slack := create(fmt.Sprintf(`{"name":"SOC Slack","type":"slack","url":%q}`, base+"/slack/services/T000/B000/xyzSECRETxyz"))
	pd := create(fmt.Sprintf(`{"name":"On call","type":"pagerduty","routing_key":"R0utingKeyR0utingKeyR0utingKey12","region":"custom","endpoint":%q}`, base+"/pd/v2/enqueue"))
	teams := create(fmt.Sprintf(`{"name":"Teams SecOps","type":"teams","url":%q}`, base+"/teams/workflows/sigSECRET"))
	chat := create(fmt.Sprintf(`{"name":"Google Chat","type":"chat","format":"text","url":%q}`, base+"/chat/v1/spaces/AAA/messages?key=KEYSECRET"))
	code, body := call(t, env.admin, env.srv, "GET", "/api/destinations", "")
	raw, _ := json.Marshal(body)
	if code != 200 || len(body["destinations"].([]any)) != 4 || strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "R0utingKey") {
		t.Fatalf("list: %d %s", code, raw)
	}

	// The actions are checked against the destinations.
	alert := func(actions string) string {
		return fmt.Sprintf(`{"title":"Failed sign-ins","query":"index=auth action=failure","schedule":{"cron":"*/5 * * * *","enabled":false},"alert":{"condition":"results","severity":"high","actions":%s}}`, actions)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", alert(`[{"type":"slack","destination":"nope"}]`)); code != 400 || !strings.Contains(body["error"].(string), "no destination") {
		t.Errorf("a missing destination: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", alert(fmt.Sprintf(`[{"type":"teams","destination":%q}]`, slack))); code != 400 || !strings.Contains(body["error"].(string), "not Microsoft Teams") {
		t.Errorf("a type that differs: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved", alert(fmt.Sprintf(`[{"type":"index"},{"type":"slack","destination":%q,"mention":"@here","fields":["user"],"rows":2},{"type":"pagerduty","destination":%q,"severities":["high","critical"]}]`, slack, pd)))
	if code != 201 {
		t.Fatalf("the alert: %d %v", code, body)
	}
	sv, err := env.saved.Get(body["search"].(map[string]any)["id"].(string))
	if err != nil {
		t.Fatal(err)
	}

	// Preview sends nothing; a test sends one marked message.
	code, body = call(t, pat, env.srv, "POST", "/api/destinations/preview", fmt.Sprintf(`{"destination":%q,"action":{"rows":3,"fields":["user"]},"alert":%q}`, teams, sv.ID))
	if code != 200 || body["payload"].(map[string]any)["type"] != "message" || len(env.fake.of("teams")) != 0 {
		t.Fatalf("preview: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "POST", "/api/destinations/test", fmt.Sprintf(`{"destination":%q,"alert":%q}`, teams, sv.ID)); code != 200 || body["sent"].(map[string]any)["status"] != "sent" {
		t.Fatalf("test: %d %v", code, body)
	}
	if got := env.fake.of("teams"); len(got) != 1 || !strings.Contains(readable(got[0]), "nothing fired") {
		t.Errorf("the test message: %v", got)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/destinations/test", `{"draft":{"name":"x","type":"teams","url":"https://example.com/x"}}`); code != 403 {
		t.Errorf("pat tries a draft: %d", code)
	}

	// A firing: the inbox first, then the messages linking to the items.
	sch := saved.New(saved.Options{Store: env.saved, Runner: rowsRunner{rows: []map[string]any{{"user": "alice", "host": "web-1", "src_ip": "203.0.113.24"}, {"user": "bob", "host": "web-2", "src_ip": "198.51.100.7"}}},
		Sink: inboxSink{env.server}, Notifier: env.server.notifier, BaseURL: env.server.alertBaseURL, Logger: env.server.cfg.Logger})
	run, err := sch.RunNow(context.Background(), sv, saved.Actor{User: "admin", Via: "manual"})
	if err != nil || !run.Fired || len(run.Actions) != 3 {
		t.Fatalf("run: %v %+v", err, run)
	}
	for _, a := range run.Actions {
		if a.Error != "" || a.Skipped != "" {
			t.Errorf("action: %+v", a)
		}
	}
	items, _ := env.in.Items()
	if len(items) != 2 {
		t.Fatalf("items: %+v", items)
	}
	msg := readable(env.fake.of("slack")[0])
	for _, want := range []string{"https://logline.example.com/#inbox/", "#saved/failed-sign-ins", "<!here>", "alice (1)"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the Slack message lacks %s: %s", want, msg)
		}
	}
	pages := env.fake.of("pd")
	if len(pages) != 2 || pages[0]["event_action"] != "trigger" {
		t.Fatalf("pages: %v", pages)
	}

	// Resolving an item resolves its incident, with the same key.
	var alice inbox.Item
	for _, it := range items {
		if it.Entity["user"] == "alice" {
			alice = it
		}
	}
	key := ""
	for _, p := range pages {
		if strings.Contains(readable(p), fmt.Sprintf("#inbox/%d", alice.ID)) {
			key = p["dedup_key"].(string)
		}
	}
	if code, body := call(t, pat, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", alice.ID), `{"status":"resolved","resolution":"blocked the address"}`); code != 200 {
		t.Fatalf("resolve: %d %v", code, body)
	}
	// The change is followed in the background; wait for it, not for a
	// message, so its delivery log is written before the checks below.
	env.server.waitBackground()
	if got := env.fake.of("pd"); len(got) != 3 {
		t.Fatalf("the resolve: %v", got)
	}
	if r := env.fake.of("pd")[2]; r["event_action"] != "resolve" || r["dedup_key"] != key || key == "" {
		t.Errorf("the resolve: %v (key %s)", r, key)
	}

	// The inbox's notices to a chat destination; PagerDuty is refused.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inbox/settings", fmt.Sprintf(`{"retention_days":90,"case_retention_days":365,"max_open":5000,"destination":%q}`, pd)); code != 400 {
		t.Errorf("notices to PagerDuty: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inbox/settings", fmt.Sprintf(`{"retention_days":90,"case_retention_days":365,"max_open":5000,"destination":%q}`, chat)); code != 200 || len(body["settings"].(map[string]any)["destination_kinds"].([]any)) != 1 {
		t.Fatalf("notices to chat: %d %v", code, body)
	}
	var bob inbox.Item
	for _, it := range items {
		if it.Entity["user"] == "bob" {
			bob = it
		}
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", fmt.Sprintf("/api/inbox/%d", bob.ID), `{"assignee":"pat"}`); code != 200 {
		t.Fatalf("assign: %d %v", code, body)
	}
	env.server.waitBackground()
	if got := env.fake.of("chat"); len(got) != 1 {
		t.Fatalf("the notices: %v", got)
	}
	if txt, _ := env.fake.of("chat")[0]["text"].(string); !strings.Contains(txt, "assigned it to pat") || !strings.Contains(txt, fmt.Sprintf("#inbox/%d", bob.ID)) {
		t.Errorf("the notice: %q", txt)
	}
	// Taking bob's item acknowledged its incident.
	if got := env.fake.of("pd"); len(got) != 4 {
		t.Fatalf("the acknowledge: %v", got)
	}

	// The delivery log: each attempt, never the secret.
	code, body = call(t, env.admin, env.srv, "GET", "/api/destinations/"+slack+"/deliveries", "")
	if code != 200 || len(body["deliveries"].([]any)) != 1 || strings.Contains(readable(body), "SECRET") {
		t.Errorf("deliveries: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/destinations/"+pd, "")
	if code != 200 || body["destination"].(map[string]any)["stats"].(map[string]any)["sent"].(float64) != 4 || len(body["destination"].(map[string]any)["used_by"].([]any)) != 1 {
		t.Errorf("the PagerDuty destination: %d %v", code, body)
	}

	// In use: refused, then taken off the alert and deleted.
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/destinations/"+pd, ""); code != 409 || body["kind"] != "in_use" {
		t.Errorf("delete in use: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/destinations/"+pd+"?detach=1", ""); code != 200 || len(body["detached"].([]any)) != 1 {
		t.Errorf("delete with detach: %d %v", code, body)
	}
	if got, _ := env.saved.Get(sv.ID); len(got.Alert.Actions) != 2 {
		t.Errorf("the alert's actions after: %+v", got.Alert.Actions)
	}
}

// TestDetectionActions: a rule's panel sets its chat and paging actions,
// kept until it is turned on and then put on its saved search beside
// the index action.
func TestDetectionActions(t *testing.T) {
	env := newDestEnv(t)
	slack, err := env.dests.Create(destinations.Destination{Name: "SOC", Type: destinations.TypeSlack, URL: env.fake.srv.URL + "/slack/x"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/detections", fmt.Sprintf(`{"rules":[{"yaml":%s}]}`, jsonString(ruleWhoami)))
	if code != 200 {
		t.Fatalf("import: %d %v", code, body)
	}
	id := rulesOf(t, body, "results")[0]["id"].(string)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/"+id, `{"actions":[{"type":"email","to":["a@example.com"]}]}`); code != 400 {
		t.Errorf("an email from the panel: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/"+id, fmt.Sprintf(`{"actions":[{"type":"slack","destination":%q,"severities":["critical"]}]}`, slack.ID)); code != 200 {
		t.Fatalf("set: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/"+id, `{"enabled":true}`); code != 200 {
		t.Fatalf("enable: %d %v", code, body)
	}
	sv, err := env.saved.Get("sigma-" + id)
	if err != nil {
		t.Fatal(err)
	}
	if len(sv.Alert.Actions) != 2 || sv.Alert.Actions[0].Type != "index" || sv.Alert.Actions[1].Destination != slack.ID {
		t.Fatalf("the saved search's actions: %+v", sv.Alert.Actions)
	}
	// Changed in the panel again: the saved search follows, the index
	// action stays.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/detections/"+id, `{"actions":[]}`); code != 200 {
		t.Fatalf("clear: %d %v", code, body)
	}
	if sv, _ := env.saved.Get("sigma-" + id); len(sv.Alert.Actions) != 1 || sv.Alert.Actions[0].Type != "index" {
		t.Errorf("after clearing: %+v", sv.Alert.Actions)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/detections/"+id, "")
	if code != 200 || len(body["detection"].(map[string]any)["actions"].([]any)) != 1 {
		t.Errorf("the view: %d %v", code, body)
	}
}

func readable(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return b.String()
}
