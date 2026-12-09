// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package apps

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/connector"
	"github.com/Wimanaconda/logline/internal/spl"
)

// TestBuiltinQueriesParse: every query a built-in app ships, its
// dashboards' panels on their base searches and its saved searches,
// parses.
func TestBuiltinQueriesParse(t *testing.T) {
	all, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 4 {
		t.Fatalf("%d built-in apps", len(all))
	}
	for _, a := range all {
		for _, d := range a.Dashboards {
			bases := map[string]string{}
			for _, s := range d.Searches {
				bases[s.ID] = s.Query
				if _, err := spl.Parse(s.Query); err != nil {
					t.Errorf("%s %s base %s: %v", a.Name, d.ID, s.ID, err)
				}
			}
			for _, p := range d.Panels {
				q := p.Query
				if p.Base != "" {
					q = bases[p.Base] + " " + q
				}
				if _, err := spl.Parse(q); err != nil {
					t.Errorf("%s %s panel %s: %v", a.Name, d.ID, p.ID, err)
				}
			}
		}
		for _, s := range a.Searches {
			if _, err := spl.Parse(s.Query); err != nil {
				t.Errorf("%s search %s: %v", a.Name, s.ID, err)
			}
		}
	}
}

// fakeVendor answers as one vendor's API, records what it was asked,
// and reaches whatever host the connector names.
type fakeVendor struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
	srv  *httptest.Server
}

func newVendor(t *testing.T, h func(f *fakeVendor, w http.ResponseWriter, r *http.Request, body string)) *fakeVendor {
	f := &fakeVendor{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, r)
		f.body = append(f.body, string(b))
		f.mu.Unlock()
		h(f, w, r, string(b))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// transport sends every connection to the fake, whatever the host; the
// certificate is the fake's, so its name is not checked.
func (f *fakeVendor) transport() http.RoundTripper {
	tr := f.srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
	}
	return tr
}

func runBuiltin(t *testing.T, app, conn string, settings map[string]string, f *fakeVendor, now time.Time) []connector.Event {
	t.Helper()
	a, ok := Builtin(app)
	if !ok {
		t.Fatalf("no built-in %s", app)
	}
	spec, ok := a.Connector(conn)
	if !ok {
		t.Fatalf("no connector %s", conn)
	}
	clean, err := spec.CleanSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	c, err := connector.New(spec, clean, connector.Options{Transport: f.transport()})
	if err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return now }
	var events []connector.Event
	sink := func(_ context.Context, evs []connector.Event) error { events = append(events, evs...); return nil }
	if _, _, err := c.Poll(context.Background(), connector.Checkpoint{}, sink, func(connector.Checkpoint) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return events
}

var now = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

// TestOkta: GET /api/v1/logs with SSWS, since and until, ascending, 1000
// a page, Link pages.
func TestOkta(t *testing.T) {
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, _ string) {
		q := r.URL.Query()
		if r.URL.Path != "/api/v1/logs" || r.Header.Get("Authorization") != "SSWS tok" || q.Get("sortOrder") != "ASCENDING" || q.Get("limit") != "1000" || q.Get("since") == "" || q.Get("until") == "" {
			w.WriteHeader(400)
			fmt.Fprintf(w, "%s %s %v", r.URL.Path, r.Header.Get("Authorization"), q)
			return
		}
		if q.Get("after") == "" {
			// Okta's next link keeps the query and adds after.
			q.Set("after", "p2")
			w.Header().Set("Link", `<https://acme.okta.com/api/v1/logs?`+q.Encode()+`>; rel="next"`)
			io.WriteString(w, `[{"uuid":"u1","published":"2026-11-10T11:50:00.000Z","eventType":"user.session.start","outcome":{"result":"SUCCESS"}}]`)
			return
		}
		io.WriteString(w, `[{"uuid":"u2","published":"2026-11-10T11:55:00.000Z","eventType":"user.session.start","outcome":{"result":"FAILURE"}}]`)
	})
	evs := runBuiltin(t, "okta", "system-log", map[string]string{"domain": "acme.okta.com", "token": "tok"}, f, now)
	if len(evs) != 2 || evs[0].Sourcetype != "okta:system" || evs[0].Source != "okta:acme.okta.com" || evs[0].Host != "acme.okta.com" {
		t.Fatalf("events: %+v", evs)
	}
	q := f.reqs[0].URL.Query()
	if q.Get("until") != now.Add(-time.Minute).Format(time.RFC3339) || q.Get("since") != now.Add(-time.Hour).Format(time.RFC3339) {
		t.Errorf("window: %v", q)
	}
	if f.reqs[0].Host != "acme.okta.com" {
		t.Errorf("host %s", f.reqs[0].Host)
	}
}

// TestGitHub: the organization's audit log with a created range,
// include=all, oldest first, the API version header and a bearer token.
func TestGitHub(t *testing.T) {
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, _ string) {
		q := r.URL.Query()
		if (r.URL.Path != "/orgs/acme/audit-log" && r.URL.Path != "/enterprises/acme/audit-log") || r.Header.Get("Authorization") != "Bearer ghp" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" ||
			!strings.HasPrefix(q.Get("phrase"), "created:") || q.Get("include") != "all" || q.Get("order") != "asc" || q.Get("per_page") != "100" {
			w.WriteHeader(400)
			fmt.Fprintf(w, "%s %s %v %v", r.URL.Path, r.Header.Get("Authorization"), r.Header, q)
			return
		}
		io.WriteString(w, `[{"@timestamp":1794312000123,"action":"repo.destroy","actor":"pat","repo":"acme/old","_document_id":"d1"}]`)
	})
	evs := runBuiltin(t, "github", "audit-log", map[string]string{"name": "acme", "token": "ghp"}, f, now)
	if len(evs) != 1 || evs[0].ID != "d1" || evs[0].Time.UnixMilli() != 1794312000123 || evs[0].Sourcetype != "github:audit" || evs[0].Host != "api.github.com" {
		t.Fatalf("events: %+v", evs)
	}
	want := "created:" + now.Add(-time.Hour).Format(time.RFC3339) + ".." + now.Add(-2*time.Minute).Format(time.RFC3339)
	if got := f.reqs[0].URL.Query().Get("phrase"); got != want {
		t.Errorf("phrase %q, want %q", got, want)
	}
	// An enterprise, with data residency.
	evs = runBuiltin(t, "github", "audit-log", map[string]string{"scope": "enterprises", "name": "acme", "api": "api.acme.ghe.com", "token": "ghp"}, f, now)
	if r := f.reqs[len(f.reqs)-1]; r.URL.Path != "/enterprises/acme/audit-log" || r.Host != "api.acme.ghe.com" {
		t.Errorf("enterprise: %s %s", r.Host, r.URL.Path)
	}
	if _, err := mustSpec(t, "github", "audit-log").CleanSettings(map[string]string{"name": "acme", "api": "github.evil.example", "token": "x"}); err == nil {
		t.Error("an API host outside the connector's")
	}
}

func mustSpec(t *testing.T, app, conn string) *connector.Spec {
	a, _ := Builtin(app)
	s, ok := a.Connector(conn)
	if !ok {
		t.Fatalf("%s/%s", app, conn)
	}
	return s
}

// TestCloudTrail: LookupEvents as the JSON 1.1 protocol wants it, signed
// for the region and cloudtrail, the window in epoch seconds, NextToken
// in the body, the event read from CloudTrailEvent.
func TestCloudTrail(t *testing.T) {
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, body string) {
		auth := r.Header.Get("Authorization")
		if r.Method != "POST" || r.URL.Path != "/" || r.Header.Get("X-Amz-Target") != "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents" ||
			r.Header.Get("Content-Type") != "application/x-amz-json-1.1" || !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIATEST/"+time.Now().UTC().Format("20060102")+"/eu-west-1/cloudtrail/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=") {
			w.WriteHeader(400)
			io.WriteString(w, auth)
			return
		}
		var b map[string]any
		json.Unmarshal([]byte(body), &b)
		if b["NextToken"] == nil {
			io.WriteString(w, `{"Events":[{"EventId":"e1","EventName":"ConsoleLogin","EventTime":1.7943102E9,"CloudTrailEvent":"{\"eventName\":\"ConsoleLogin\",\"eventSource\":\"signin.amazonaws.com\"}"}],"NextToken":"n2"}`)
			return
		}
		io.WriteString(w, `{"Events":[{"EventId":"e2","EventName":"CreateUser","EventTime":1794310500,"CloudTrailEvent":"{\"eventName\":\"CreateUser\"}"}]}`)
	})
	evs := runBuiltin(t, "aws-cloudtrail", "lookup-events", map[string]string{"region": "eu-west-1", "access_key_id": "AKIATEST", "secret_access_key": "s"}, f, now)
	if len(evs) != 2 || evs[0].Raw != `{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com"}` || evs[0].Sourcetype != "aws:cloudtrail" || evs[1].ID != "e2" {
		t.Fatalf("events: %+v", evs)
	}
	if f.reqs[0].Host != "cloudtrail.eu-west-1.amazonaws.com" {
		t.Errorf("host %s", f.reqs[0].Host)
	}
	var b map[string]any
	json.Unmarshal([]byte(f.body[0]), &b)
	if b["StartTime"] != float64(now.Add(-time.Hour).Unix()) || b["EndTime"] != float64(now.Add(-15*time.Minute).Unix()) || b["MaxResults"] != float64(50) {
		t.Errorf("body %v", b)
	}
	json.Unmarshal([]byte(f.body[1]), &b)
	if b["NextToken"] != "n2" {
		t.Errorf("page two: %v", b)
	}
}

// TestGCPAudit: a service account's token, then entries.list for the
// resource with the audit logs' filter in the window, oldest first.
func TestGCPAudit(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyFile, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "reader@proj.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://oauth2.googleapis.com/token"})
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.Host == "oauth2.googleapis.com" && r.URL.Path == "/token":
			form, _ := url.ParseQuery(body)
			if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || form.Get("assertion") == "" {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"ya29","token_type":"Bearer","expires_in":3600}`)
		case r.Host == "logging.googleapis.com" && r.URL.Path == "/v2/entries:list":
			var b map[string]any
			json.Unmarshal([]byte(body), &b)
			if r.Header.Get("Authorization") != "Bearer ya29" || b["orderBy"] != "timestamp asc" || fmt.Sprint(b["resourceNames"]) != "[projects/proj]" ||
				!strings.Contains(b["filter"].(string), `logName:"cloudaudit.googleapis.com"`) || !strings.Contains(b["filter"].(string), `timestamp>="2026-11-10T11:00:00Z"`) {
				w.WriteHeader(400)
				return
			}
			if b["pageToken"] == nil {
				io.WriteString(w, `{"entries":[{"insertId":"i1","timestamp":"2026-11-10T11:20:00.5Z","protoPayload":{"methodName":"SetIamPolicy"}}],"nextPageToken":"t2"}`)
				return
			}
			io.WriteString(w, `{"entries":[{"insertId":"i2","timestamp":"2026-11-10T11:40:00Z","protoPayload":{"methodName":"v1.compute.instances.insert"}}]}`)
		default:
			w.WriteHeader(404)
		}
	})
	evs := runBuiltin(t, "gcp-audit", "audit-logs", map[string]string{"resource": "projects/proj", "key": string(keyFile)}, f, now)
	if len(evs) != 2 || evs[0].ID != "i1" || evs[0].Sourcetype != "gcp:audit" || evs[0].Host != "projects/proj" || evs[1].ID != "i2" {
		t.Fatalf("events: %+v", evs)
	}
}

// TestGoogleWorkspace: a service account's token with the administrator
// as the JWT's subject, then activities.list for the application in a
// startTime..endTime window, 1000 a page, following nextPageToken.
func TestGoogleWorkspace(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyFile, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "reader@proj.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://oauth2.googleapis.com/token"})
	var claims string
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.Host == "oauth2.googleapis.com" && r.URL.Path == "/token":
			form, _ := url.ParseQuery(body)
			parts := strings.Split(form.Get("assertion"), ".")
			if len(parts) != 3 {
				w.WriteHeader(400)
				return
			}
			b, _ := base64.RawURLEncoding.DecodeString(parts[1])
			claims = string(b)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"ya29","token_type":"Bearer","expires_in":3600}`)
		case r.Host == "admin.googleapis.com" && r.URL.Path == "/admin/reports/v1/activity/users/all/applications/login":
			q := r.URL.Query()
			if r.Header.Get("Authorization") != "Bearer ya29" || q.Get("maxResults") != "1000" || q.Get("startTime") == "" || q.Get("endTime") == "" {
				w.WriteHeader(400)
				fmt.Fprintf(w, "%s %v", r.Header.Get("Authorization"), q)
				return
			}
			if q.Get("pageToken") == "" {
				io.WriteString(w, `{"kind":"admin#reports#activities","nextPageToken":"p2","items":[{"id":{"time":"2026-11-10T11:20:00.123Z","uniqueQualifier":"-1","applicationName":"login"},"actor":{"email":"alice@example.com"},"events":[{"type":"login","name":"login_success"}]}]}`)
				return
			}
			io.WriteString(w, `{"kind":"admin#reports#activities","items":[{"id":{"time":"2026-11-10T11:40:00.000Z","uniqueQualifier":"-2","applicationName":"login"},"actor":{"email":"carol@example.com"},"events":[{"type":"login","name":"login_failure"}]}]}`)
		default:
			w.WriteHeader(404)
		}
	})
	evs := runBuiltin(t, "google-workspace", "activities", map[string]string{"application": "login", "admin": "admin@example.com", "key": string(keyFile)}, f, now)
	if len(evs) != 2 || evs[0].ID != "-1" || evs[0].Time.UnixMilli() != time.Date(2026, 11, 10, 11, 20, 0, 123000000, time.UTC).UnixMilli() || evs[0].Sourcetype != "google:workspace" || evs[0].Source != "google:login" || evs[1].ID != "-2" {
		t.Fatalf("events: %+v", evs)
	}
	if !strings.Contains(claims, `"sub":"admin@example.com"`) || !strings.Contains(claims, "admin.reports.audit.readonly") {
		t.Errorf("claims %s", claims)
	}
	if _, err := mustSpec(t, "google-workspace", "activities").CleanSettings(map[string]string{"application": "everything", "admin": "a@example.com", "key": string(keyFile)}); err == nil {
		t.Error("an application outside the choices")
	}
}

// TestCloudflare: the account's audit logs with since and before, oldest
// first, 1000 a page, the cursor from result_info sent back as cursor.
func TestCloudflare(t *testing.T) {
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, _ string) {
		q := r.URL.Query()
		if r.URL.Path != "/client/v4/accounts/4bb334f7c94c4a29a045f03944f072e5/logs/audit" || r.Header.Get("Authorization") != "Bearer cft" || q.Get("direction") != "asc" || q.Get("limit") != "1000" || q.Get("since") == "" || q.Get("before") == "" {
			w.WriteHeader(400)
			fmt.Fprintf(w, "%s %s %v", r.URL.Path, r.Header.Get("Authorization"), q)
			return
		}
		if q.Get("cursor") == "" {
			io.WriteString(w, `{"success":true,"errors":[],"messages":[],"result":[{"id":"a1","action":{"type":"create","result":"success","time":"2026-11-10T11:20:00Z"},"actor":{"email":"alice@example.com","type":"user"}}],"result_info":{"count":1,"cursor":"c2"}}`)
			return
		}
		if q.Get("cursor") != "c2" {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, `{"success":true,"result":[{"id":"a2","action":{"type":"delete","result":"success","time":"2026-11-10T11:30:00Z"},"actor":{"email":"bob@example.com","type":"user"}}],"result_info":{"count":1,"cursor":""}}`)
	})
	evs := runBuiltin(t, "cloudflare", "audit-logs", map[string]string{"account_id": "4bb334f7c94c4a29a045f03944f072e5", "token": "cft"}, f, now)
	if len(evs) != 2 || evs[0].ID != "a1" || evs[0].Sourcetype != "cloudflare:audit" || evs[0].Source != "cloudflare:4bb334f7c94c4a29a045f03944f072e5" || evs[0].Host != "api.cloudflare.com" || evs[1].ID != "a2" {
		t.Fatalf("events: %+v", evs)
	}
	q := f.reqs[0].URL.Query()
	if q.Get("before") != now.Add(-2*time.Minute).Format(time.RFC3339) || q.Get("since") != now.Add(-time.Hour).Format(time.RFC3339) {
		t.Errorf("window: %v", q)
	}
}

// TestMicrosoft365: the client credentials token for manage.office.com,
// the content listing in a zone-less window with NextPageUri pages, each
// listed blob fetched from the connector's host and its records read.
func TestMicrosoft365(t *testing.T) {
	const tenant = "41463f53-8812-40f4-890f-865bf6e35190"
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.Host == "login.microsoftonline.com" && r.URL.Path == "/"+tenant+"/oauth2/v2.0/token":
			form, _ := url.ParseQuery(body)
			if form.Get("grant_type") != "client_credentials" || form.Get("scope") != "https://manage.office.com/.default" || form.Get("client_id") != "app-id" || form.Get("client_secret") != "app-secret" {
				w.WriteHeader(400)
				io.WriteString(w, body)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"eyJ","token_type":"Bearer","expires_in":3599}`)
		case r.Host == "manage.office.com" && r.URL.Path == "/api/v1.0/"+tenant+"/activity/feed/subscriptions/content":
			q := r.URL.Query()
			if r.Header.Get("Authorization") != "Bearer eyJ" || q.Get("contentType") != "Audit.Exchange" || q.Get("PublisherIdentifier") != tenant || len(q.Get("startTime")) != 19 || len(q.Get("endTime")) != 19 || strings.ContainsAny(q.Get("startTime"), "Z+") {
				w.WriteHeader(400)
				fmt.Fprintf(w, "%s %v", r.Header.Get("Authorization"), q)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if q.Get("page") == "" {
				w.Header().Set("NextPageUri", "https://manage.office.com"+r.URL.Path+"?"+r.URL.RawQuery+"&page=2")
				io.WriteString(w, `[{"contentType":"Audit.Exchange","contentId":"c1","contentUri":"https://manage.office.com/api/v1.0/`+tenant+`/activity/feed/audit/c1","contentCreated":"2026-11-10T11:50:00.000Z","contentExpiration":"2026-11-17T11:50:00.000Z"}]`)
				return
			}
			io.WriteString(w, `[{"contentType":"Audit.Exchange","contentId":"c2","contentUri":"https://manage.office.com/api/v1.0/`+tenant+`/activity/feed/audit/c2","contentCreated":"2026-11-10T11:55:00.000Z","contentExpiration":"2026-11-17T11:55:00.000Z"}]`)
		case r.Host == "manage.office.com" && strings.HasPrefix(r.URL.Path, "/api/v1.0/"+tenant+"/activity/feed/audit/"):
			if r.Header.Get("Authorization") != "Bearer eyJ" {
				w.WriteHeader(401)
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/api/v1.0/"+tenant+"/activity/feed/audit/")
			io.WriteString(w, `[{"Id":"`+id+`-a","RecordType":1,"CreationTime":"2026-11-10T11:20:03","Operation":"Set-Mailbox","Workload":"Exchange"},{"Id":"`+id+`-b","RecordType":1,"CreationTime":"2026-11-10T11:21:00","Operation":"New-InboxRule","Workload":"Exchange"}]`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, r.Host+r.URL.Path)
		}
	})
	evs := runBuiltin(t, "microsoft-365", "activity-feed", map[string]string{"tenant": tenant, "content_type": "Audit.Exchange", "client_id": "app-id", "client_secret": "app-secret"}, f, now)
	if len(evs) != 4 || evs[0].ID != "c1-a" || evs[1].ID != "c1-b" || evs[2].ID != "c2-a" || evs[3].ID != "c2-b" || evs[0].Sourcetype != "m365:audit" || evs[0].Source != "m365:Audit.Exchange" || evs[0].Host != tenant {
		t.Fatalf("events: %+v", evs)
	}
	if !evs[0].Time.Equal(time.Date(2026, 11, 10, 11, 20, 3, 0, time.UTC)) {
		t.Errorf("a zone-less CreationTime read as %v", evs[0].Time)
	}
}

// TestDuo: both logs signed for the API hostname, the window in
// milliseconds, oldest first, 1000 a page, the next_offset array of the
// authentication log joined for the next page.
func TestDuo(t *testing.T) {
	f := newVendor(t, func(f *fakeVendor, w http.ResponseWriter, r *http.Request, _ string) {
		q := r.URL.Query()
		user, pass, ok := r.BasicAuth()
		if !ok || user != "DIXXXXXXXXXXXXXXXXXX" || len(pass) != 128 || r.Header.Get("Date") == "" || q.Get("limit") != "1000" || q.Get("sort") != "ts:asc" || len(q.Get("mintime")) != 13 || len(q.Get("maxtime")) != 13 {
			w.WriteHeader(401)
			fmt.Fprintf(w, "%s %d %v", user, len(pass), q)
			return
		}
		switch r.URL.Path {
		case "/admin/v2/logs/authentication":
			if q.Get("next_offset") == "" {
				io.WriteString(w, `{"stat":"OK","response":{"authlogs":[{"txid":"t1","isotimestamp":"2026-11-10T11:20:00.123456+00:00","result":"success","user":{"name":"alice@example.com"}}],"metadata":{"next_offset":["1794309600123","t1"],"total_objects":2}}}`)
				return
			}
			if q.Get("next_offset") != "1794309600123,t1" {
				w.WriteHeader(400)
				io.WriteString(w, q.Get("next_offset"))
				return
			}
			io.WriteString(w, `{"stat":"OK","response":{"authlogs":[{"txid":"t2","isotimestamp":"2026-11-10T11:30:00.000000+00:00","result":"denied","user":{"name":"carol@example.com"}}],"metadata":{"next_offset":null,"total_objects":2}}}`)
		case "/admin/v2/logs/activity":
			io.WriteString(w, `{"stat":"OK","response":{"items":[{"activity_id":"a1","ts":"2026-11-10T11:25:00.591015+00:00","action":{"name":"user_create"},"outcome":{"result":"SUCCESS"}}],"metadata":{"next_offset":null,"total_objects":1}}}`)
		default:
			w.WriteHeader(404)
		}
	})
	settings := map[string]string{"api_host": "api-12345678.duosecurity.com", "ikey": "DIXXXXXXXXXXXXXXXXXX", "skey": "secret"}
	evs := runBuiltin(t, "duo", "authentication-logs", settings, f, now)
	if len(evs) != 2 || evs[0].ID != "t1" || evs[0].Time.UnixMicro() != time.Date(2026, 11, 10, 11, 20, 0, 123456000, time.UTC).UnixMicro() || evs[0].Sourcetype != "duo:admin" || evs[0].Source != "duo:authentication" || evs[0].Host != "api-12345678.duosecurity.com" || evs[1].ID != "t2" {
		t.Fatalf("authentication: %+v", evs)
	}
	if f.reqs[0].Host != "api-12345678.duosecurity.com" {
		t.Errorf("host %s", f.reqs[0].Host)
	}
	if q := f.reqs[0].URL.Query(); q.Get("mintime") != fmt.Sprint(now.Add(-time.Hour).UnixMilli()) || q.Get("maxtime") != fmt.Sprint(now.Add(-3*time.Minute).UnixMilli()) {
		t.Errorf("window: %v", q)
	}
	evs = runBuiltin(t, "duo", "activity-logs", settings, f, now)
	if len(evs) != 1 || evs[0].ID != "a1" || evs[0].Source != "duo:activity" {
		t.Fatalf("activity: %+v", evs)
	}
	if _, err := mustSpec(t, "duo", "activity-logs").CleanSettings(map[string]string{"api_host": "api.evil.example", "ikey": "DI", "skey": "s"}); err == nil {
		t.Error("an API host outside duosecurity.com")
	}
}
