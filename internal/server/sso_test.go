// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

func chStub(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "[]\n") }

// browser is a client that keeps cookies and stops at redirects, so a
// test sees each hop of the sign-in.
func browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// get fetches a URL with the browser and returns the response (closed)
// and its Location.
func get(t *testing.T, c *http.Client, rawURL string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp, resp.Header.Get("Location")
}

// signInThroughOIDC runs the browser through the whole flow and returns
// where the callback sent it.
func signInThroughOIDC(t *testing.T, env *testEnv, c *http.Client, provider string) (final string, resp *http.Response) {
	t.Helper()
	resp, loc := get(t, c, env.srv.URL+"/api/auth/oidc/"+provider+"/start")
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("start: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(loc, "/authorize?") {
		t.Fatalf("start went to %s", loc)
	}
	resp, loc = get(t, c, loc)
	if resp.StatusCode != http.StatusFound || !strings.Contains(loc, "/api/auth/oidc/"+provider+"/callback?") {
		t.Fatalf("issuer answered %d %s", resp.StatusCode, loc)
	}
	resp, final = get(t, c, loc)
	return final, resp
}

func putProvider(t *testing.T, env *testEnv, idp *ssotest.IdP, enabled bool) {
	t.Helper()
	p := idp.Provider()
	p.Enabled = enabled
	body, _ := json.Marshal(p)
	code, out := call(t, env.admin, env.srv, "PUT", "/api/sso/providers/test", string(body))
	if code != 201 && code != 200 {
		t.Fatalf("put provider: %d %v", code, out)
	}
}

func setMapping(t *testing.T, env *testEnv, mapping string) {
	t.Helper()
	if code, out := call(t, env.admin, env.srv, "PUT", "/api/sso/mapping", mapping); code != 200 {
		t.Fatalf("mapping: %d %v", code, out)
	}
}

func TestOIDCSignInEndToEnd(t *testing.T) {
	env := newTest(t, chStub)
	idp := ssotest.New(t)
	putProvider(t, env, idp, true)
	setMapping(t, env, `{"groups":{"logline admins":["power"]},"default_role":"readonly"}`)

	// The sign-in screen sees the provider, and nothing about it.
	code, out := call(t, http.DefaultClient, env.srv, "GET", "/api/auth/providers", "")
	list, _ := out["providers"].([]any)
	if code != 200 || len(list) != 1 || list[0].(map[string]any)["name"] != "Test IdP" || list[0].(map[string]any)["issuer"] != nil {
		t.Fatalf("providers: %d %v", code, out)
	}

	c := browser()
	final, resp := signInThroughOIDC(t, env, c, "test")
	if resp.StatusCode != http.StatusFound || final != "/" {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback: %d %s %s", resp.StatusCode, final, body)
	}
	// The browser is signed in as the new account, with the mapped role.
	code, me := call(t, c, env.srv, "GET", "/api/auth/me", "")
	user, _ := me["user"].(map[string]any)
	access, _ := me["access"].(map[string]any)
	if code != 200 || user["name"] != "jane.doe" || user["provider"] != "test" || user["display_name"] != "Jane Doe" || access["role"] != "power" {
		t.Fatalf("me: %d %v", code, me)
	}
	caps, _ := access["capabilities"].([]any)
	if !containsAny(caps, "alerts.write") || containsAny(caps, "users.write") {
		t.Errorf("capabilities: %v", caps)
	}
	// Every hop is audited: the login names the provider, the groups and
	// the roles; the account's creation is its own line.
	logins := auditLines(t, env.dir, "login")
	last := logins[len(logins)-1]
	if !last.OK || last.Actor != "jane.doe" || last.Details["provider"] != "test" || last.Details["created"] != true {
		t.Errorf("login audit: %+v", last)
	}
	if created := auditLines(t, env.dir, "user.create"); len(created) == 0 || created[len(created)-1].Details["jit"] != true {
		t.Errorf("user.create audit: %+v", created)
	}

	// The account has no password here and its role is the mapping's.
	code, out = call(t, c, env.srv, "POST", "/api/auth/password", `{"current":"x","new":"a-long-enough-password"}`)
	if code != 400 || !strings.Contains(out["error"].(string), "SSO") {
		t.Errorf("password change: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "PATCH", "/api/users/jane.doe", `{"role":"admin"}`)
	if code != 400 || !strings.Contains(out["error"].(string), "SSO") {
		t.Errorf("role change: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "POST", "/api/users/jane.doe/password", `{}`)
	if code != 400 {
		t.Errorf("password reset: %d %v", code, out)
	}
	// A display name and an own index list still can be set.
	code, out = call(t, env.admin, env.srv, "PATCH", "/api/users/jane.doe", `{"display_name":"J","indexes":["web"]}`)
	if code != 200 {
		t.Errorf("display name: %d %v", code, out)
	}
	// Local sign-in as her fails like a wrong password.
	code, out = call(t, http.DefaultClient, env.srv, "POST", "/api/auth/login", `{"username":"jane.doe","password":"this-password-is-never-accepted"}`)
	if code != 401 {
		t.Errorf("local login as an SSO account: %d %v", code, out)
	}

	// The mapping changes; her next sign-in follows it, into the same
	// account, and the audit line says what the roles were before.
	setMapping(t, env, `{"groups":{"everyone":["user"]},"default_role":"readonly"}`)
	c2 := browser()
	if final, _ := signInThroughOIDC(t, env, c2, "test"); final != "/" {
		t.Fatalf("second sign-in went to %s", final)
	}
	code, me = call(t, c2, env.srv, "GET", "/api/auth/me", "")
	access, _ = me["access"].(map[string]any)
	if code != 200 || access["role"] != "user" || me["user"].(map[string]any)["display_name"] != "Jane Doe" {
		t.Errorf("after remapping: %v", me)
	}
	logins = auditLines(t, env.dir, "login")
	if last = logins[len(logins)-1]; last.Details["roles_before"] == nil || last.Details["created"] != false {
		t.Errorf("remap audit: %+v", last.Details)
	}
	code, out = call(t, env.admin, env.srv, "GET", "/api/users", "")
	users, _ := out["users"].([]any)
	if code != 200 || len(users) != 3 {
		t.Errorf("users: %d %v", code, out)
	}
	// Roles count her under every role she holds.
	code, out = call(t, env.admin, env.srv, "GET", "/api/roles", "")
	for _, r := range out["roles"].([]any) {
		rm := r.(map[string]any)
		if rm["name"] == "user" && rm["accounts"] != float64(1) {
			t.Errorf("user role accounts: %v", rm["accounts"])
		}
	}
	// Settings say a provider is on.
	code, out = call(t, env.admin, env.srv, "GET", "/api/settings", "")
	if a := out["auth"].(map[string]any); code != 200 || len(a["providers"].([]any)) != 1 || a["providers_total"] != float64(1) {
		t.Errorf("settings: %v", out["auth"])
	}
}

func containsAny(list []any, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func ssoError(t *testing.T, final string) string {
	t.Helper()
	u, err := url.Parse(final)
	if err != nil || u.Path != "/" {
		t.Fatalf("redirected to %s", final)
	}
	return u.Query().Get("sso_error")
}

func TestOIDCSignInRefusals(t *testing.T) {
	env := newTest(t, chStub)
	idp := ssotest.New(t)
	putProvider(t, env, idp, true)

	// Deny unmapped: her groups map to nothing.
	setMapping(t, env, `{"groups":{"ops":["user"]},"deny_unmapped":true}`)
	final, resp := signInThroughOIDC(t, env, browser(), "test")
	if resp.StatusCode != http.StatusFound || !strings.Contains(ssoError(t, final), "none of your directory groups") {
		t.Errorf("deny unmapped: %d %s", resp.StatusCode, final)
	}
	if n := env.auth.Count(); n != 2 {
		t.Errorf("%d accounts after a refused sign-in", n)
	}
	// Her username is a local account's.
	setMapping(t, env, `{"groups":{},"default_role":"readonly"}`)
	if _, err := env.auth.CreateUser("jane.doe", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	final, _ = signInThroughOIDC(t, env, browser(), "test")
	if !strings.Contains(ssoError(t, final), "already exists") {
		t.Errorf("name taken: %s", final)
	}
	// The browser that comes back is not the one that left.
	c := browser()
	_, loc := get(t, c, env.srv.URL+"/api/auth/oidc/test/start")
	_, back := get(t, c, loc)
	_, final = get(t, browser(), back)
	if !strings.Contains(ssoError(t, final), "browser that started it") {
		t.Errorf("other browser: %s", final)
	}
	// A forged state.
	_, final = get(t, c, env.srv.URL+"/api/auth/oidc/test/callback?code=x&state=forged")
	if !strings.Contains(ssoError(t, final), "unknown or has expired") {
		t.Errorf("forged state: %s", final)
	}
	// The issuer said no.
	_, final = get(t, c, env.srv.URL+"/api/auth/oidc/test/callback?error=access_denied&error_description=User+cancelled")
	if !strings.Contains(ssoError(t, final), "access_denied") {
		t.Errorf("issuer error: %s", final)
	}
	// A provider that is off, or unknown, is not a way in.
	putProvider(t, env, idp, false)
	resp, _ = get(t, c, env.srv.URL+"/api/auth/oidc/test/start")
	if resp.StatusCode != 404 {
		t.Errorf("disabled start: %d", resp.StatusCode)
	}
	resp, _ = get(t, c, env.srv.URL+"/api/auth/oidc/nope/start")
	if resp.StatusCode != 404 {
		t.Errorf("unknown start: %d", resp.StatusCode)
	}
	code, out := call(t, http.DefaultClient, env.srv, "GET", "/api/auth/providers", "")
	if code != 200 || len(out["providers"].([]any)) != 0 {
		t.Errorf("disabled provider listed: %v", out)
	}
}

func TestOIDCTryAndProviderAPI(t *testing.T) {
	env := newTest(t, chStub)
	idp := ssotest.New(t)
	viewer := env.login(t, "viewer", testPassword)

	// settings.write guards the provider settings.
	if code, _ := call(t, viewer, env.srv, "GET", "/api/sso/providers", ""); code != 403 {
		t.Errorf("viewer lists providers: %d", code)
	}
	// Validation answers 400 with the reason.
	code, out := call(t, env.admin, env.srv, "PUT", "/api/sso/providers/test", `{"type":"oidc","name":"X","issuer":"http://idp.example.com","client_id":"c"}`)
	if code != 400 || !strings.Contains(out["error"].(string), "https") {
		t.Errorf("bad provider: %d %v", code, out)
	}
	putProvider(t, env, idp, false)
	code, out = call(t, env.admin, env.srv, "GET", "/api/sso/providers", "")
	providers, _ := out["providers"].([]any)
	if code != 200 || len(providers) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	p := providers[0].(map[string]any)
	if p["client_secret"] != nil || p["client_secret_set"] != true || p["username_claim"] != "preferred_username" {
		t.Errorf("listed provider: %v", p)
	}
	if out["redirect_urls"].(map[string]any)["test"] != env.srv.URL+"/api/auth/oidc/test/callback" || out["redirect_base"] != env.srv.URL {
		t.Errorf("redirects: %v %v", out["redirect_urls"], out["redirect_base"])
	}
	if len(out["presets"].([]any)) != 8 {
		t.Errorf("presets: %d", len(out["presets"].([]any)))
	}
	// Saving it back without the secret keeps the secret.
	delete(p, "client_secret_set")
	body, _ := json.Marshal(p)
	if code, out = call(t, env.admin, env.srv, "PUT", "/api/sso/providers/test", string(body)); code != 200 || out["provider"].(map[string]any)["client_secret_set"] != true {
		t.Errorf("resave: %d %v", code, out)
	}
	// Discovery as the test.
	code, out = call(t, env.admin, env.srv, "POST", "/api/sso/providers/test/test", "")
	if code != 200 || out["ok"] != true || out["discovery"].(map[string]any)["issuer"] != idp.URL {
		t.Errorf("test: %d %v", code, out)
	}
	// The try: a full sign-in whose callback shows the identity and the
	// roles it would get, with the provider still off and no account made.
	setMapping(t, env, `{"groups":{"Logline Admins":["admin"]},"default_role":"readonly"}`)
	c := browser()
	resp, loc := get(t, c, env.srv.URL+"/api/sso/providers/test/try")
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous try: %d", resp.StatusCode)
	}
	// As the admin: the browser takes the admin's session cookie.
	for _, ck := range env.admin.Jar.Cookies(mustURL(env.srv.URL)) {
		c.Jar.SetCookies(mustURL(env.srv.URL), []*http.Cookie{ck})
	}
	resp, loc = get(t, c, env.srv.URL+"/api/sso/providers/test/try")
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("try start: %d %s", resp.StatusCode, body)
	}
	_, back := get(t, c, loc)
	resp, _ = get(t, c, back)
	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || resp.StatusCode != 200 {
		t.Fatalf("try callback: %d %v", resp.StatusCode, err)
	}
	identity, _ := result["identity"].(map[string]any)
	if identity["username"] != "Jane.Doe" || result["roles"].([]any)[0] != "admin" || result["claims"].(map[string]any)["email"] != "jane@example.com" || result["account"] != nil {
		t.Errorf("try result: %v", result)
	}
	if env.auth.Count() != 2 {
		t.Errorf("the try made an account")
	}
	// The admin's own session is untouched by the try.
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/auth/me", ""); code != 200 {
		t.Errorf("admin session after try: %d", code)
	}
	// Public URL.
	code, out = call(t, env.admin, env.srv, "PUT", "/api/sso/public-url", `{"public_url":"http://logline.example.com"}`)
	if code != 400 {
		t.Errorf("http public url: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "PUT", "/api/sso/public-url", `{"public_url":"https://logline.example.com/"}`)
	if code != 200 || out["redirect_base"] != "https://logline.example.com" {
		t.Errorf("public url: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "GET", "/api/sso/providers", "")
	if out["redirect_urls"].(map[string]any)["test"] != "https://logline.example.com/api/auth/oidc/test/callback" {
		t.Errorf("redirect with public url: %v", out["redirect_urls"])
	}
	// Delete.
	if code, _ = call(t, env.admin, env.srv, "DELETE", "/api/sso/providers/test", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ = call(t, env.admin, env.srv, "DELETE", "/api/sso/providers/test", ""); code != 404 {
		t.Errorf("second delete: %d", code)
	}
	// The refused provider is audited as a failure; the saved one carries
	// its settings and never its secret.
	events := auditLines(t, env.dir, "sso.provider.update")
	if len(events) != 3 || events[0].OK || events[1].Details["client_id"] != "logline" || events[1].Details["client_secret"] != nil || events[2].Details["before"] == nil {
		t.Errorf("provider audit: %+v", events)
	}
	tests, deletes, urls := auditLines(t, env.dir, "sso.provider.test"), auditLines(t, env.dir, "sso.provider.delete"), auditLines(t, env.dir, "sso.public_url.update")
	if len(tests) != 2 || len(deletes) != 2 || !deletes[0].OK || deletes[1].OK || len(urls) != 2 || urls[0].OK || !urls[1].OK {
		t.Errorf("audit counts: tests %d deletes %d urls %+v", len(tests), len(deletes), urls)
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestLDAPLoginThroughTheAPI(t *testing.T) {
	env := newTest(t, chStub)
	// A directory nobody answers at: the sign-in says the directory is
	// the problem, not the password, and does not count as a failure.
	code, out := call(t, env.admin, env.srv, "PUT", "/api/sso/providers/ad", `{"type":"ldap","name":"Lab AD","enabled":true,"preset":"ad","url":"ldap://127.0.0.1:1","bind_dn":"cn=svc,dc=x","bind_password":"pw","base_dn":"dc=x"}`)
	if code != 201 {
		t.Fatalf("put ldap: %d %v", code, out)
	}
	code, out = call(t, http.DefaultClient, env.srv, "POST", "/api/auth/login", `{"username":"jdoe","password":"pw","provider":"ad"}`)
	if code != 502 || !strings.Contains(out["error"].(string), "directory did not answer") || out["kind"] != "login" {
		t.Errorf("ldap down: %d %v", code, out)
	}
	if !env.auth.LockedUntil("jdoe", "127.0.0.1").IsZero() {
		t.Error("a directory failure counted against the user")
	}
	// An empty password is refused before the directory is reached, and
	// counts.
	code, out = call(t, http.DefaultClient, env.srv, "POST", "/api/auth/login", `{"username":"jdoe","password":"","provider":"ad"}`)
	if code != 401 || out["error"] != auth.ErrBadCredentials.Error() {
		t.Errorf("empty password: %d %v", code, out)
	}
	// Unknown provider, OIDC provider named on the form.
	code, out = call(t, http.DefaultClient, env.srv, "POST", "/api/auth/login", `{"username":"jdoe","password":"pw","provider":"nope"}`)
	if code != 400 {
		t.Errorf("unknown provider: %d %v", code, out)
	}
	// The test without credentials probes the connection.
	code, out = call(t, env.admin, env.srv, "POST", "/api/sso/providers/ad/test", "")
	steps, _ := out["steps"].([]any)
	if code != 200 || out["ok"] != false || len(steps) != 1 || steps[0].(map[string]any)["step"] != "connect" {
		t.Errorf("probe: %d %v", code, out)
	}
	// Lockout applies to LDAP sign-ins by the typed name and address.
	env.auth.MaxFailures = 2
	call(t, http.DefaultClient, env.srv, "POST", "/api/auth/login", `{"username":"jdoe","password":"","provider":"ad"}`)
	code, out = call(t, http.DefaultClient, env.srv, "POST", "/api/auth/login", `{"username":"jdoe","password":"pw","provider":"ad"}`)
	if code != 429 {
		t.Errorf("locked: %d %v", code, out)
	}
	// The sign-in screen lists it as an LDAP provider.
	code, out = call(t, http.DefaultClient, env.srv, "GET", "/api/auth/providers", "")
	if list := out["providers"].([]any); code != 200 || len(list) != 1 || list[0].(map[string]any)["type"] != "ldap" {
		t.Errorf("providers: %v", out)
	}
}
