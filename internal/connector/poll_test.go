// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// logAPI is a fake audit log API in the shape of Okta's System Log: an
// SSWS token, since and until, records oldest first, a Link header to the
// next page of at most `limit` records.
type logAPI struct {
	mu       sync.Mutex
	records  []map[string]any // sorted by time
	requests int
	fail429  int // answer 429 to this many requests first
}

func (a *logAPI) add(id string, t time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.records = append(a.records, map[string]any{"uuid": id, "published": t.UTC().Format(time.RFC3339Nano), "eventType": "user.session.start"})
	sort.Slice(a.records, func(i, j int) bool { return a.records[i]["published"].(string) < a.records[j]["published"].(string) })
}

func (a *logAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests++
	if r.Header.Get("Authorization") != "SSWS secret-token" {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"errorCode":"E0000011"}`)
		return
	}
	if a.fail429 > 0 {
		a.fail429--
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	q := r.URL.Query()
	since, _ := time.Parse(time.RFC3339, q.Get("since"))
	until, _ := time.Parse(time.RFC3339, q.Get("until"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	after, _ := strconv.Atoi(q.Get("after"))
	var out []map[string]any
	for i, rec := range a.records {
		t, _ := time.Parse(time.RFC3339Nano, rec["published"].(string))
		if t.Before(since) || !t.Before(until) || i < after {
			continue
		}
		if len(out) == limit {
			q.Set("after", strconv.Itoa(i))
			w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?%s>; rel="next"`, r.Host, r.URL.Path, q.Encode()))
			break
		}
		out = append(out, rec)
	}
	if out == nil {
		out = []map[string]any{}
	}
	json.NewEncoder(w).Encode(out)
}

const oktaSpec = `{
  "name": "system-log",
  "title": "System Log",
  "hosts": ["*.okta.com"],
  "settings": [
    {"name": "domain", "title": "Domain", "type": "host", "required": true, "example": "example.okta.com"},
    {"name": "token", "title": "API token", "type": "secret", "required": true}
  ],
  "auth": {"type": "header", "name": "Authorization", "value": "SSWS {{token}}"},
  "request": {"url": "https://{{domain}}/api/v1/logs", "query": {"since": "{{window.start}}", "until": "{{window.end}}", "limit": "2", "sortOrder": "ASCENDING"}},
  "pagination": {"type": "link"},
  "records": {"time": "published", "id": "uuid"},
  "window": {"start": "2h", "overlap": "5m"},
  "event": {"sourcetype": "okta:system", "source": "okta:{{domain}}", "host": "{{domain}}"}
}`

type collector struct {
	mu     sync.Mutex
	events []Event
	fail   int // fail the sink after this many calls succeed; -1 never
	calls  int
	cps    []Checkpoint
}

func (c *collector) sink(_ context.Context, evs []Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.fail >= 0 && c.calls > c.fail {
		return errors.New("the pipeline is down")
	}
	c.events = append(c.events, evs...)
	return nil
}

func (c *collector) commit(cp Checkpoint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cps = append(c.cps, cp)
	return nil
}

func (c *collector) ids() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, e := range c.events {
		out = append(out, e.ID)
	}
	return out
}

func newConnector(t *testing.T, specJSON string, srv *httptest.Server, settings map[string]string) *Connector {
	t.Helper()
	spec, err := ParseSpec([]byte(specJSON))
	if err != nil {
		t.Fatal(err)
	}
	if settings["domain"] == "" {
		settings["domain"] = strings.TrimPrefix(srv.URL, "https://")
	}
	c, err := New(spec, settings, Options{Transport: srv.Client().Transport, AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPollWindowsAndPages(t *testing.T) {
	api := &logAPI{}
	srv := httptest.NewTLSServer(api)
	defer srv.Close()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		api.add(fmt.Sprintf("r%d", i), now.Add(-time.Duration(90-i*10)*time.Minute))
	}
	c := newConnector(t, oktaSpec, srv, map[string]string{"token": "secret-token"})
	c.Now = func() time.Time { return now }
	col := &collector{fail: -1}
	cp, st, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(col.ids(), ",") != "r0,r1,r2,r3,r4" || st.Pages != 3 {
		t.Fatalf("first poll: %v, %+v", col.ids(), st)
	}
	ev := col.events[0]
	if ev.Sourcetype != "okta:system" || !strings.HasPrefix(ev.Source, "okta:127.0.0.1") || !ev.Time.Equal(now.Add(-90*time.Minute)) || !strings.Contains(ev.Raw, `"eventType":"user.session.start"`) {
		t.Errorf("event: %+v", ev)
	}
	if !cp.Committed.Equal(now) || !cp.End.IsZero() {
		t.Errorf("checkpoint: %+v", cp)
	}
	// A record that arrives late inside the overlap, and a new one: the
	// next poll reads the overlap again, skips what it had and takes both.
	api.add("late", now.Add(-2*time.Minute))
	api.add("new", now.Add(3*time.Minute))
	// The overlap's ids are kept; r4 at -50m is outside it.
	c.Now = func() time.Time { return now.Add(10 * time.Minute) }
	before := len(col.ids())
	cp, st, err = c.Poll(context.Background(), cp, col.sink, col.commit)
	if err != nil {
		t.Fatal(err)
	}
	if got := col.ids()[before:]; strings.Join(got, ",") != "late,new" {
		t.Errorf("second poll: %v %+v", got, st)
	}
	if !cp.Committed.Equal(now.Add(10 * time.Minute)) {
		t.Errorf("committed %v", cp.Committed)
	}
	// Polled again at once: the overlap is read again and nothing comes
	// twice.
	n := len(col.ids())
	if _, st, err := c.Poll(context.Background(), cp, col.sink, col.commit); err != nil || len(col.ids()) != n {
		t.Errorf("polled again: %v, %v, %+v", err, col.ids()[n:], st)
	}
}

// TestPollResume: the pipeline fails after the first page; the next poll
// goes on from the page it was on, with no record twice.
func TestPollResume(t *testing.T) {
	api := &logAPI{}
	srv := httptest.NewTLSServer(api)
	defer srv.Close()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		api.add(fmt.Sprintf("r%d", i), now.Add(-time.Duration(60-i*5)*time.Minute))
	}
	c := newConnector(t, oktaSpec, srv, map[string]string{"token": "secret-token"})
	c.Now = func() time.Time { return now }
	col := &collector{fail: 1}
	cp, _, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit)
	if err == nil {
		t.Fatal("no error from a failing pipeline")
	}
	last := col.cps[len(col.cps)-1]
	if last.End.IsZero() || last.Page == "" || strings.Join(col.ids(), ",") != "r0,r1" {
		t.Fatalf("after the failure: %+v %v", last, col.ids())
	}
	// The engine restarts from the last commit, later.
	c.Now = func() time.Time { return now.Add(time.Hour) }
	col.fail = -1
	cp, _, err = c.Poll(context.Background(), last, col.sink, col.commit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(col.ids(), ",") != "r0,r1,r2,r3,r4,r5" || !cp.Committed.Equal(now) {
		t.Errorf("resumed: %v %v", col.ids(), cp.Committed)
	}
}

func TestPollRetriesAndRefusals(t *testing.T) {
	api := &logAPI{fail429: 1}
	srv := httptest.NewTLSServer(api)
	defer srv.Close()
	now := time.Now().UTC()
	api.add("a", now.Add(-10*time.Minute))
	c := newConnector(t, oktaSpec, srv, map[string]string{"token": "secret-token"})
	col := &collector{fail: -1}
	if _, st, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err != nil || st.Requests != 2 || len(col.ids()) != 1 {
		t.Errorf("after a 429: %v %+v %v", err, st, col.ids())
	}
	bad := newConnector(t, oktaSpec, srv, map[string]string{"token": "wrong"})
	if _, _, err := bad.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); !errors.Is(err, ErrAuth) {
		t.Errorf("wrong token: %v", err)
	}
}

// TestHostGuard: a request, a redirect or a page link to a host the
// connector does not name is refused before it is sent.
func TestHostGuard(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Link", `<https://evil.example.net/steal>; rel="next"`)
		io.WriteString(w, `[{"uuid":"x","published":"2026-11-10T11:59:00Z"}]`)
	}))
	defer srv.Close()
	spec, _ := ParseSpec([]byte(oktaSpec))
	// Without the loopback allowance 127.0.0.1 is not an okta.com host.
	c, _ := New(spec, map[string]string{"domain": strings.TrimPrefix(srv.URL, "https://"), "token": "t"}, Options{Transport: srv.Client().Transport})
	col := &collector{fail: -1}
	if _, _, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); !errors.Is(err, ErrHost) || hits != 0 {
		t.Errorf("an unlisted host: %v, %d hits", err, hits)
	}
	c2 := newConnector(t, oktaSpec, srv, map[string]string{"token": "t"})
	if _, _, err := c2.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err == nil || !strings.Contains(err.Error(), "not on the connector's hosts") || hits != 1 {
		t.Errorf("a link to another host: %v, %d hits", err, hits)
	}
}

func TestSpecChecks(t *testing.T) {
	base := map[string]any{}
	json.Unmarshal([]byte(oktaSpec), &base)
	for name, change := range map[string]func(m map[string]any){
		"unknown key":     func(m map[string]any) { m["script"] = "rm -rf /" },
		"secret in url":   func(m map[string]any) { m["request"].(map[string]any)["url"] = "https://{{domain}}/x?t={{token}}" },
		"secret in event": func(m map[string]any) { m["event"].(map[string]any)["source"] = "{{token}}" },
		"http":            func(m map[string]any) { m["request"].(map[string]any)["url"] = "http://{{domain}}/x" },
		"unknown var":     func(m map[string]any) { m["request"].(map[string]any)["url"] = "https://{{nope}}/x" },
		"bad filter": func(m map[string]any) {
			m["request"].(map[string]any)["query"] = map[string]any{"a": "{{window.start|bogus}}"}
		},
		"wild host": func(m map[string]any) { m["hosts"] = []any{"*"} },
		"auth header": func(m map[string]any) {
			m["request"].(map[string]any)["headers"] = map[string]any{"Authorization": "x"}
		},
		"fast interval":    func(m map[string]any) { m["interval"] = "5s" },
		"no sourcetype":    func(m map[string]any) { m["event"] = map[string]any{} },
		"secret default":   func(m map[string]any) { m["settings"].([]any)[1].(map[string]any)["default"] = "x" },
		"get with a body":  func(m map[string]any) { m["request"].(map[string]any)["body"] = map[string]any{"a": "b"} },
		"cursor no params": func(m map[string]any) { m["pagination"] = map[string]any{"type": "cursor"} },
		"header no name":   func(m map[string]any) { m["pagination"] = map[string]any{"type": "header"} },
		"follow_path alone": func(m map[string]any) {
			m["records"] = map[string]any{"time": "t", "id": "i", "follow_path": "items"}
		},
		"duo no keys": func(m map[string]any) { m["auth"] = map[string]any{"type": "duo", "integration_key": "{{token}}"} },
	} {
		var m map[string]any
		b, _ := json.Marshal(base)
		json.Unmarshal(b, &m)
		change(m)
		b, _ = json.Marshal(m)
		if _, err := ParseSpec(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	spec, err := ParseSpec([]byte(oktaSpec))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spec.CleanSettings(map[string]string{"domain": "evil.example.net", "token": "x"}); err == nil {
		t.Error("a host outside the connector's hosts")
	}
	if s, err := spec.CleanSettings(map[string]string{"domain": "https://Acme.okta.com/", "token": "x"}); err != nil || s["domain"] != "acme.okta.com" {
		t.Errorf("a pasted URL: %v %v", s, err)
	}
	if _, err := spec.CleanSettings(map[string]string{"token": "x"}); err == nil {
		t.Error("a missing required setting")
	}
	if _, err := spec.CleanSettings(map[string]string{"domain": "a.okta.com", "token": "x", "other": "y"}); err == nil {
		t.Error("an unknown setting")
	}
	if !spec.Secret("token") || spec.Secret("domain") {
		t.Error("Secret")
	}
}

// TestCursorBodyAndOAuth: a POST API with the cursor in the body and an
// OAuth 2.0 client credentials token, epoch-second times in the body.
func TestCursorBodyAndOAuth(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	tokens := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			r.ParseForm()
			if r.Form.Get("grant_type") != "client_credentials" {
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			tokens++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"at-1","token_type":"Bearer","expires_in":3600}`)
		case "/lookup":
			if r.Header.Get("Authorization") != "Bearer at-1" || r.Header.Get("X-Target") != "Lookup" {
				w.WriteHeader(403)
				return
			}
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			mu.Lock()
			bodies = append(bodies, b)
			mu.Unlock()
			if b["NextToken"] == nil {
				io.WriteString(w, `{"Events":[{"EventId":"e1","EventTime":1794312000.5,"CloudTrailEvent":"{\"eventName\":\"ConsoleLogin\"}"}],"NextToken":"p2"}`)
				return
			}
			io.WriteString(w, `{"Events":[{"EventId":"e2","EventTime":1794312060,"CloudTrailEvent":"{\"eventName\":\"AssumeRole\"}"}]}`)
		}
	}))
	defer srv.Close()
	spec := `{
	  "name": "lookup", "title": "Lookup", "hosts": ["api.example.com"],
	  "settings": [{"name": "domain", "title": "D", "type": "host"}, {"name": "id", "title": "Id", "type": "string"}, {"name": "secret", "title": "S", "type": "secret"}],
	  "auth": {"type": "oauth2_client", "token_url": "https://{{domain}}/token", "client_id": "{{id}}", "client_secret": "{{secret}}"},
	  "request": {"method": "POST", "url": "https://{{domain}}/lookup", "headers": {"X-Target": "Lookup"},
	    "body": {"StartTime": "{{window.start|unix}}", "EndTime": "{{window.end|unix}}", "MaxResults": 50, "NextToken": "{{cursor}}"}},
	  "pagination": {"type": "cursor", "next": "NextToken", "param": "NextToken", "in": "body"},
	  "records": {"path": "Events", "time": "EventTime", "time_format": "unix", "id": "EventId", "raw": "CloudTrailEvent"},
	  "window": {"delay": "15m"},
	  "event": {"sourcetype": "aws:cloudtrail"}
	}`
	c := newConnector(t, spec, srv, map[string]string{"id": "cid", "secret": "csec"})
	now := time.Unix(1794312900, 0).UTC()
	c.Now = func() time.Time { return now }
	col := &collector{fail: -1}
	if _, st, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err != nil || st.Pages != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	if strings.Join(col.ids(), ",") != "e1,e2" || col.events[0].Raw != `{"eventName":"ConsoleLogin"}` || col.events[0].Time.UnixMilli() != 1794312000500 || col.events[1].Source != "connector:lookup" {
		t.Errorf("events: %+v", col.events)
	}
	start, _ := bodies[0]["StartTime"].(float64)
	end, _ := bodies[0]["EndTime"].(float64)
	if int64(end) != now.Add(-15*time.Minute).Unix() || int64(start) != now.Add(-time.Hour).Unix() || bodies[0]["NextToken"] != nil || bodies[1]["NextToken"] != "p2" || bodies[0]["MaxResults"] != float64(50) {
		t.Errorf("bodies: %v", bodies)
	}
	if tokens != 1 {
		t.Errorf("token requests: %d", tokens)
	}
}

// TestGoogleServiceAccount: the key file's private key signs a JWT the
// token endpoint verifies, and the token is used.
func TestGoogleServiceAccount(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			r.ParseForm()
			parts := strings.Split(r.Form.Get("assertion"), ".")
			if len(parts) != 3 {
				w.WriteHeader(400)
				return
			}
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if rsa.VerifyPKCS1v15(&key.PublicKey, 5, sum[:], sig) != nil { // 5: crypto.SHA256
				w.WriteHeader(401)
				return
			}
			claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
			if !strings.Contains(string(claims), `"iss":"sa@proj.iam.gserviceaccount.com"`) || !strings.Contains(string(claims), "logging.read") {
				w.WriteHeader(401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"gat","token_type":"Bearer","expires_in":3600}`)
		case "/v2/entries:list":
			if r.Header.Get("Authorization") != "Bearer gat" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `{"entries":[{"insertId":"i1","timestamp":"2026-11-10T11:30:00.123456Z","protoPayload":{"methodName":"SetIamPolicy"}}]}`)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	keyFile, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "sa@proj.iam.gserviceaccount.com", "private_key": keyPEM, "private_key_id": "k1", "token_uri": srvURL + "/token"})
	spec := `{
	  "name": "audit", "title": "Audit", "hosts": ["logging.googleapis.com", "oauth2.googleapis.com"],
	  "settings": [{"name": "domain", "title": "D", "type": "host"}, {"name": "key", "title": "Key", "type": "json"}, {"name": "project", "title": "P", "type": "string"}],
	  "auth": {"type": "google_service_account", "key": "{{key}}", "scopes": ["https://www.googleapis.com/auth/logging.read"]},
	  "request": {"method": "POST", "url": "https://{{domain}}/v2/entries:list",
	    "body": {"resourceNames": ["projects/{{project}}"], "filter": "timestamp>=\"{{window.start}}\" AND timestamp<\"{{window.end}}\"", "orderBy": "timestamp asc", "pageToken": "{{cursor}}"}},
	  "pagination": {"type": "cursor", "next": "nextPageToken", "param": "pageToken", "in": "body"},
	  "records": {"path": "entries", "time": "timestamp", "id": "insertId"},
	  "event": {"sourcetype": "gcp:audit", "host": "{{project}}"}
	}`
	c := newConnector(t, spec, srv, map[string]string{"key": string(keyFile), "project": "proj"})
	c.Now = func() time.Time { return time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC) }
	col := &collector{fail: -1}
	if _, _, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err != nil {
		t.Fatal(err)
	}
	if len(col.events) != 1 || col.events[0].Host != "proj" || col.events[0].Time.Nanosecond() != 123456000 {
		t.Errorf("events: %+v", col.events)
	}
	_ = url.Values{}
}

// TestGoogleSubject: with a subject, the JWT asks for delegated access as
// that user (domain-wide delegation, as the Workspace Reports API wants).
func TestGoogleSubject(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var claims string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			r.ParseForm()
			parts := strings.Split(r.Form.Get("assertion"), ".")
			c, _ := base64.RawURLEncoding.DecodeString(parts[1])
			claims = string(c)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"gat","token_type":"Bearer","expires_in":3600}`)
		default:
			io.WriteString(w, `{"items":[{"id":{"time":"2026-11-10T11:30:00.000Z","uniqueQualifier":"1"},"events":[{"name":"login_success"}]}]}`)
		}
	}))
	defer srv.Close()
	keyFile, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "sa@proj.iam.gserviceaccount.com", "private_key": keyPEM, "token_uri": srv.URL + "/token"})
	spec := `{
	  "name": "reports", "title": "Reports", "hosts": ["admin.googleapis.com", "oauth2.googleapis.com"],
	  "settings": [{"name": "domain", "title": "D", "type": "host"}, {"name": "key", "title": "Key", "type": "json"}, {"name": "admin", "title": "A", "type": "string"}],
	  "auth": {"type": "google_service_account", "key": "{{key}}", "subject": "{{admin}}", "scopes": ["https://www.googleapis.com/auth/admin.reports.audit.readonly"]},
	  "request": {"url": "https://{{domain}}/admin/reports/v1/activity/users/all/applications/login", "query": {"startTime": "{{window.start}}", "endTime": "{{window.end}}"}},
	  "pagination": {"type": "cursor", "next": "nextPageToken", "param": "pageToken"},
	  "records": {"path": "items", "time": "id.time", "id": "id.uniqueQualifier"},
	  "event": {"sourcetype": "google:workspace"}
	}`
	c := newConnector(t, spec, srv, map[string]string{"key": string(keyFile), "admin": "admin@example.com"})
	col := &collector{fail: -1}
	if _, _, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(claims, `"sub":"admin@example.com"`) || !strings.Contains(claims, "admin.reports.audit.readonly") {
		t.Errorf("claims: %s", claims)
	}
	if len(col.events) != 1 || col.events[0].ID != "1" {
		t.Errorf("events: %+v", col.events)
	}
}

// TestHeaderPagesAndFollow: an API in the shape of Microsoft 365's
// Management Activity API: a token by client credentials, a listing of
// content documents in a window of zone-less times, paged by a header
// holding the next URL, each document fetched for its records, whose
// times carry no zone.
func TestHeaderPagesAndFollow(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.RequestURI())
		mu.Unlock()
		base := "https://" + r.Host
		switch {
		case r.URL.Path == "/tenant/oauth2/v2.0/token":
			r.ParseForm()
			if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") != "https://manage.office.com/.default" {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"mt","token_type":"Bearer","expires_in":3600}`)
		case r.URL.Path == "/api/v1.0/tenant/activity/feed/subscriptions/content":
			q := r.URL.Query()
			if r.Header.Get("Authorization") != "Bearer mt" || q.Get("contentType") != "Audit.General" || strings.Contains(q.Get("startTime"), "Z") || len(q.Get("startTime")) != 19 {
				w.WriteHeader(400)
				fmt.Fprint(w, q)
				return
			}
			if q.Get("nextPage") == "" {
				w.Header().Set("NextPageUri", base+r.URL.Path+"?"+q.Encode()+"&nextPage=p2")
				fmt.Fprintf(w, `[{"contentType":"Audit.General","contentId":"c1","contentUri":"%s/api/v1.0/tenant/activity/feed/audit/c1","contentCreated":"2026-11-10T11:30:00.000Z"}]`, base)
				return
			}
			fmt.Fprintf(w, `[{"contentType":"Audit.General","contentId":"c2","contentUri":"%s/api/v1.0/tenant/activity/feed/audit/c2","contentCreated":"2026-11-10T11:45:00.000Z"}]`, base)
		case strings.HasPrefix(r.URL.Path, "/api/v1.0/tenant/activity/feed/audit/"):
			if r.Header.Get("Authorization") != "Bearer mt" {
				w.WriteHeader(401)
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/api/v1.0/tenant/activity/feed/audit/")
			fmt.Fprintf(w, `[{"Id":"%s-a","CreationTime":"2026-11-10T11:20:03","Operation":"UserLoggedIn","RecordType":15},{"Id":"%s-b","CreationTime":"2026-11-10T11:21:00","Operation":"FileAccessed","RecordType":6}]`, id, id)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	spec := `{
	  "name": "audit", "title": "Audit", "hosts": ["manage.office.com", "login.microsoftonline.com"],
	  "settings": [{"name": "domain", "title": "D", "type": "host"}, {"name": "tenant", "title": "T", "type": "string"}, {"name": "client_id", "title": "C", "type": "string"}, {"name": "client_secret", "title": "S", "type": "secret"}],
	  "auth": {"type": "oauth2_client", "token_url": "https://{{domain}}/{{tenant}}/oauth2/v2.0/token", "client_id": "{{client_id}}", "client_secret": "{{client_secret}}", "scopes": ["https://manage.office.com/.default"]},
	  "request": {"url": "https://{{domain}}/api/v1.0/{{tenant}}/activity/feed/subscriptions/content", "query": {"contentType": "Audit.General", "startTime": "{{window.start|datetime}}", "endTime": "{{window.end|datetime}}"}},
	  "pagination": {"type": "header", "header": "NextPageUri"},
	  "records": {"follow": "contentUri", "time": "CreationTime", "id": "Id"},
	  "event": {"sourcetype": "m365:audit"}
	}`
	c := newConnector(t, spec, srv, map[string]string{"tenant": "tenant", "client_id": "cid", "client_secret": "cs"})
	c.Now = func() time.Time { return time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC) }
	col := &collector{fail: -1}
	_, st, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(col.ids(), ",") != "c1-a,c1-b,c2-a,c2-b" || st.Pages != 2 || st.Requests != 4 {
		t.Fatalf("events %v, %+v", col.ids(), st)
	}
	if !col.events[0].Time.Equal(time.Date(2026, 11, 10, 11, 20, 3, 0, time.UTC)) || !strings.Contains(col.events[0].Raw, `"Operation":"UserLoggedIn"`) {
		t.Errorf("event: %+v", col.events[0])
	}
	// A document on another host is refused before anything is sent.
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"contentUri":"https://evil.example.net/blob"}]`)
	}))
	defer evil.Close()
	spec2 := strings.Replace(spec, `"auth": {"type": "oauth2_client", "token_url": "https://{{domain}}/{{tenant}}/oauth2/v2.0/token", "client_id": "{{client_id}}", "client_secret": "{{client_secret}}", "scopes": ["https://manage.office.com/.default"]}`, `"auth": {"type": "none"}`, 1)
	c2 := newConnector(t, spec2, evil, map[string]string{"tenant": "tenant", "client_id": "cid", "client_secret": "cs"})
	if _, _, err := c2.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err == nil || !strings.Contains(err.Error(), "not on the connector's hosts") {
		t.Errorf("a document on another host: %v", err)
	}
}

// TestDuoCursorArray: Duo's shape: a signed request, the window in
// epoch milliseconds, records under response.authlogs, the next offset
// an array of two strings sent back joined with a comma.
func TestDuoCursorArray(t *testing.T) {
	var mu sync.Mutex
	var offsets []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		q := r.URL.Query()
		if !ok || user != "DIKEY" || len(pass) != 128 || r.Header.Get("Date") == "" || r.URL.Path != "/admin/v2/logs/authentication" || q.Get("sort") != "ts:asc" || len(q.Get("mintime")) != 13 {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		offsets = append(offsets, q.Get("next_offset"))
		mu.Unlock()
		if q.Get("next_offset") == "" {
			io.WriteString(w, `{"stat":"OK","response":{"authlogs":[{"txid":"t1","isotimestamp":"2026-11-10T11:30:00.123456+00:00","result":"success"}],"metadata":{"next_offset":["1794310200123","t1"],"total_objects":2}}}`)
			return
		}
		io.WriteString(w, `{"stat":"OK","response":{"authlogs":[{"txid":"t2","isotimestamp":"2026-11-10T11:40:00.000000+00:00","result":"denied"}],"metadata":{"total_objects":2}}}`)
	}))
	defer srv.Close()
	spec := `{
	  "name": "authentication-logs", "title": "Authentication logs", "hosts": ["*.duosecurity.com"],
	  "settings": [{"name": "domain", "title": "D", "type": "host"}, {"name": "ikey", "title": "I", "type": "string"}, {"name": "skey", "title": "S", "type": "secret"}],
	  "auth": {"type": "duo", "integration_key": "{{ikey}}", "secret_key": "{{skey}}"},
	  "request": {"url": "https://{{domain}}/admin/v2/logs/authentication", "query": {"mintime": "{{window.start|unix_ms}}", "maxtime": "{{window.end|unix_ms}}", "limit": "1000", "sort": "ts:asc"}},
	  "pagination": {"type": "cursor", "next": "response.metadata.next_offset", "param": "next_offset"},
	  "records": {"path": "response.authlogs", "time": "isotimestamp", "id": "txid"},
	  "window": {"delay": "2m"},
	  "event": {"sourcetype": "duo:admin"}
	}`
	c := newConnector(t, spec, srv, map[string]string{"ikey": "DIKEY", "skey": "sk"})
	c.Now = func() time.Time { return time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC) }
	col := &collector{fail: -1}
	if _, st, err := c.Poll(context.Background(), Checkpoint{}, col.sink, col.commit); err != nil || st.Pages != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	if strings.Join(col.ids(), ",") != "t1,t2" || strings.Join(offsets, "|") != "|1794310200123,t1" || col.events[0].Time.Nanosecond() != 123456000 {
		t.Errorf("events %v offsets %v", col.ids(), offsets)
	}
}
