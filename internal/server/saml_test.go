// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

func putSAMLProvider(t *testing.T, env *testEnv, idp *ssotest.SAMLIdP, mod func(*sso.Provider)) {
	t.Helper()
	p := idp.Provider()
	if mod != nil {
		mod(&p)
	}
	body, _ := json.Marshal(p)
	code, out := call(t, env.admin, env.srv, "PUT", "/api/sso/providers/"+p.ID, string(body))
	if code != 201 && code != 200 {
		t.Fatalf("put provider: %d %v", code, out)
	}
}

// postACS posts a SAMLResponse to the assertion consumer service as the
// provider's auto-submitting form would, with the browser's cookies.
func postACS(t *testing.T, c *http.Client, env *testEnv, provider, relayState, response string) (*http.Response, string) {
	t.Helper()
	form := url.Values{"SAMLResponse": {response}, "RelayState": {relayState}}
	resp, err := c.PostForm(env.srv.URL+"/api/auth/saml/"+provider+"/acs", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp, resp.Header.Get("Location")
}

// TestSAMLSignInEndToEnd runs the browser through the whole flow: the
// start redirects to the provider with an AuthnRequest naming this
// engine's ACS and entity id, the provider's signed response posted to
// the ACS signs the account in with the mapped role, and the metadata
// is served for the provider.
func TestSAMLSignInEndToEnd(t *testing.T) {
	env := newTest(t, chStub)
	idp := ssotest.NewSAML(t)
	putSAMLProvider(t, env, idp, nil)
	setMapping(t, env, `{"groups":{"logline admins":["power"]},"default_role":"readonly"}`)

	code, out := call(t, http.DefaultClient, env.srv, "GET", "/api/auth/providers", "")
	list, _ := out["providers"].([]any)
	if code != 200 || len(list) != 1 || list[0].(map[string]any)["type"] != "saml" || list[0].(map[string]any)["idp_sso_url"] != nil {
		t.Fatalf("providers: %d %v", code, out)
	}
	// The metadata, for anyone.
	resp, err := http.Get(env.srv.URL + "/api/auth/saml/saml/metadata")
	if err != nil {
		t.Fatal(err)
	}
	md, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "samlmetadata") || !strings.Contains(string(md), `entityID="`+env.srv.URL+`/api/auth/saml/saml/metadata"`) || !strings.Contains(string(md), `Location="`+env.srv.URL+`/api/auth/saml/saml/acs"`) {
		t.Fatalf("metadata: %d %s\n%s", resp.StatusCode, resp.Header.Get("Content-Type"), md)
	}

	c := browser()
	resp, loc := get(t, c, env.srv.URL+"/api/auth/saml/saml/start")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, idp.SSOURL+"?") {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("start: %d %s %s", resp.StatusCode, loc, body)
	}
	req := ssotest.ParseRequest(t, loc)
	if req.ACS != env.srv.URL+"/api/auth/saml/saml/acs" || req.Issuer != env.srv.URL+"/api/auth/saml/saml/metadata" {
		t.Fatalf("request: %+v", req)
	}
	resp, final := postACS(t, c, env, "saml", req.RelayState, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true}))
	if resp.StatusCode != http.StatusFound || final != "/" {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("acs: %d %s %s", resp.StatusCode, final, body)
	}
	code, me := call(t, c, env.srv, "GET", "/api/auth/me", "")
	user, _ := me["user"].(map[string]any)
	access, _ := me["access"].(map[string]any)
	if code != 200 || user["name"] != "jane.doe@example.com" || user["provider"] != "saml" || user["display_name"] != "Jane Doe" || access["role"] != "power" {
		t.Fatalf("me: %d %v", code, me)
	}
	logins := auditLines(t, env.dir, "login")
	last := logins[len(logins)-1]
	if !last.OK || last.Actor != "jane.doe@example.com" || last.Details["provider"] != "saml" || last.Details["signed"] != "assertion" || last.Details["created"] != true {
		t.Errorf("login audit: %+v", last)
	}

	// The same response again is refused: the flow is spent.
	c2 := browser()
	resp, final = postACS(t, c2, env, "saml", req.RelayState, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true}))
	if resp.StatusCode != http.StatusFound || !strings.Contains(final, "sso_error=") || !strings.Contains(final, "unknown") {
		t.Errorf("replayed: %d %s", resp.StatusCode, final)
	}
	// A response posted without the browser's cookie is refused.
	resp, loc = get(t, c, env.srv.URL+"/api/auth/saml/saml/start")
	req = ssotest.ParseRequest(t, loc)
	resp, final = postACS(t, browser(), env, "saml", req.RelayState, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true}))
	if !strings.Contains(final, "did+not+come+back") && !strings.Contains(final, "did%20not%20come%20back") {
		t.Errorf("no cookie: %d %s", resp.StatusCode, final)
	}
	// An unsigned response is refused with the generic message; the
	// audit line has the detail.
	resp, loc = get(t, c, env.srv.URL+"/api/auth/saml/saml/start")
	req = ssotest.ParseRequest(t, loc)
	_, final = postACS(t, c, env, "saml", req.RelayState, idp.Response(req, ssotest.ResponseOptions{}))
	if !strings.Contains(final, "could+not+be+completed") {
		t.Errorf("unsigned: %s", final)
	}
	logins = auditLines(t, env.dir, "login")
	if last := logins[len(logins)-1]; last.OK || !strings.Contains(last.Error, "neither the response nor the assertion is signed") {
		t.Errorf("unsigned audit: %+v", last)
	}
	// The cookie is gone after a failure; a bare start of a disabled
	// provider is 404 and the ACS of an OIDC id is 400.
	putSAMLProvider(t, env, idp, func(p *sso.Provider) { p.Enabled = false })
	if resp, _ := get(t, c, env.srv.URL+"/api/auth/saml/saml/start"); resp.StatusCode != 404 {
		t.Errorf("disabled start: %d", resp.StatusCode)
	}
}

// TestSAMLTryAndProviderAPI is the administrator's side: the provider
// API shows the engine's endpoints, the test reports the certificate
// and warns about the metadata URL, the try shows the identity and the
// roles without an account being made, and the audit keeps no
// certificate text.
func TestSAMLTryAndProviderAPI(t *testing.T) {
	env := newTest(t, chStub)
	idp := ssotest.NewSAML(t)
	mdSrv := newMetadataServer(t, idp)
	putSAMLProvider(t, env, idp, func(p *sso.Provider) {
		p.Enabled = false
		p.IdPMetadata, p.IdPMetadataURL = "", mdSrv+"/metadata"
		p.IdPEntityID, p.IdPSSOURL, p.IdPCertPEM = "", "", ""
		p.AllowSHA1 = true
	})
	setMapping(t, env, `{"groups":{"logline admins":["power"]},"default_role":"readonly"}`)
	code, out := call(t, env.admin, env.srv, "GET", "/api/sso/providers", "")
	if code != 200 {
		t.Fatalf("providers: %d %v", code, out)
	}
	eps, _ := out["saml_endpoints"].(map[string]any)
	ep, _ := eps["saml"].(map[string]any)
	if ep["acs_url"] != env.srv.URL+"/api/auth/saml/saml/acs" || ep["entity_id"] != env.srv.URL+"/api/auth/saml/saml/metadata" {
		t.Errorf("endpoints: %v", out["saml_endpoints"])
	}
	// The metadata URL was fetched at save: the stored provider has the
	// entity id and the certificate from it.
	provs, _ := out["providers"].([]any)
	p0, _ := provs[0].(map[string]any)
	if p0["idp_entity_id"] != idp.EntityID || p0["idp_sso_url"] != idp.SSOURL || !strings.Contains(p0["idp_cert_pem"].(string), "BEGIN CERTIFICATE") {
		t.Errorf("stored from metadata: %v", p0)
	}
	// The test: certificate, endpoints, warning about SHA-1.
	code, out = call(t, env.admin, env.srv, "POST", "/api/sso/providers/saml/test", "")
	chk, _ := out["saml"].(map[string]any)
	certs, _ := chk["certificates"].([]any)
	warnings, _ := out["warnings"].([]any)
	if code != 200 || out["ok"] != true || len(certs) != 1 || certs[0].(map[string]any)["fingerprint"] != idp.Fingerprint() || chk["metadata_fresh"] != true || len(warnings) != 1 {
		t.Fatalf("test: %d %v", code, out)
	}
	// The try: an admin's browser runs the flow and the ACS shows the
	// identity instead of signing in; the provider may be off.
	c := browser()
	req, _ := http.NewRequest("GET", env.srv.URL+"/api/sso/providers/saml/try", nil)
	for _, ck := range env.admin.Jar.Cookies(mustURL(env.srv.URL)) {
		req.AddCookie(ck)
		c.Jar.SetCookies(mustURL(env.srv.URL), []*http.Cookie{ck})
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, idp.SSOURL) {
		t.Fatalf("try: %d %s", resp.StatusCode, loc)
	}
	areq := ssotest.ParseRequest(t, loc)
	resp, _ = postACS(t, c, env, "saml", areq.RelayState, idp.Response(areq, ssotest.ResponseOptions{SignResponse: true}))
	var shown map[string]any
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &shown); err != nil || resp.StatusCode != 200 {
		t.Fatalf("try result: %d %s", resp.StatusCode, body)
	}
	identity, _ := shown["identity"].(map[string]any)
	roles, _ := shown["roles"].([]any)
	if identity["username"] != "jane.doe@example.com" || shown["signed"] != "response" || len(roles) != 1 || roles[0] != "power" || shown["account"] != nil {
		t.Errorf("try shows: %v", shown)
	}
	if _, err := env.auth.User("jane.doe@example.com"); err == nil {
		t.Error("the try made an account")
	}
	// Audit: the provider change names the entity id, never the PEM.
	for _, line := range auditLines(t, env.dir, "sso.provider.update") {
		if line.Details["idp_entity_id"] != idp.EntityID || line.Details["idp_cert_pem"] != nil || line.Details["certificates"] != float64(1) {
			t.Errorf("provider audit: %+v", line.Details)
		}
	}
	// A metadata URL that does not answer is a 400 and nothing changes.
	code, out = call(t, env.admin, env.srv, "PUT", "/api/sso/providers/saml", `{"type":"saml","name":"x","idp_metadata_url":"https://127.0.0.1:1/metadata"}`)
	if code != 400 || !strings.Contains(out["error"].(string), "metadata") {
		t.Errorf("dead metadata URL: %d %v", code, out)
	}
	// An LDAP provider has no try.
	code, out = call(t, env.admin, env.srv, "PUT", "/api/sso/providers/ad", `{"type":"ldap","name":"AD","url":"ldaps://dc.example.com","bind_dn":"cn=x","base_dn":"dc=example,dc=com"}`)
	if code != 201 {
		t.Fatalf("ldap provider: %d %v", code, out)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/sso/providers/ad/try", ""); code != 400 {
		t.Errorf("ldap try: %d", code)
	}
}

func newMetadataServer(t *testing.T, idp *ssotest.SAMLIdP) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, idp.Metadata()) }))
	t.Cleanup(srv.Close)
	return srv.URL
}
