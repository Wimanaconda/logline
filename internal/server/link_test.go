// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

// linkThroughOIDC runs a signed-in browser through a link and returns
// where the callback sent it.
func linkThroughOIDC(t *testing.T, env *testEnv, c *http.Client, provider string) string {
	t.Helper()
	code, out := call(t, c, env.srv, "POST", "/api/auth/link/"+provider, `{}`)
	if code != 200 {
		t.Fatalf("link start: %d %v", code, out)
	}
	resp, loc := get(t, c, out["redirect"].(string))
	if resp.StatusCode != http.StatusFound || !strings.Contains(loc, "/api/auth/oidc/"+provider+"/callback?") {
		t.Fatalf("issuer answered %d %s", resp.StatusCode, loc)
	}
	_, final := get(t, c, loc)
	return final
}

// TestLinkIdentity: a local account links the identity the provider's
// sign-in proves, and from then on that identity signs in to it with
// its own role; the identity cannot reach a second account, and an
// administrator can unlink it (D131-1, D131-2).
func TestLinkIdentity(t *testing.T) {
	env := newTest(t, chStub)
	idp := ssotest.New(t) // signs in jane.doe, in the group "logline admins"
	putProvider(t, env, idp, true)
	setMapping(t, env, `{"groups":{"logline admins":["power"]},"default_role":"readonly"}`)
	if _, err := env.auth.CreateUser("jane.doe", "Jane", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	if _, err := env.auth.CreateUser("bob", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}

	// Before the link the name is taken, and the refusal says how to link.
	if msg := ssoError(t, mustFinal(t, env, browser())); !strings.Contains(msg, "link this provider on your Account page") {
		t.Fatalf("before the link: %q", msg)
	}

	// A token cannot link, nor can a request without the client header.
	jane := browser()
	if code, out := call(t, jane, env.srv, "POST", "/api/auth/login", `{"username":"jane.doe","password":"`+testPassword+`"}`); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/auth/link/test", strings.NewReader("{}"))
	if resp, err := jane.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("without the client header: %v %v", resp, err)
	}

	final := linkThroughOIDC(t, env, jane, "test")
	u, _ := url.Parse(final)
	if u.Path != "/" || u.Query().Get("linked") != "test" || u.Fragment != "settings/account" {
		t.Fatalf("link callback went to %s", final)
	}
	if links := auditLines(t, env.dir, "user.link"); len(links) != 1 || !links[0].OK || links[0].Target != "jane.doe" || links[0].Details["subject"] == nil {
		t.Errorf("user.link audit: %+v", links)
	}

	// Now the provider's sign-in reaches the local account, with its own
	// role, not the mapping's power.
	other := browser()
	if f := mustFinal(t, env, other); f != "/" {
		t.Fatalf("sign-in after the link went to %s", f)
	}
	code, me := call(t, other, env.srv, "GET", "/api/auth/me", "")
	user, _ := me["user"].(map[string]any)
	access, _ := me["access"].(map[string]any)
	if code != 200 || user["name"] != "jane.doe" || user["provider"] != nil || access["role"] != "user" {
		t.Fatalf("me after a linked sign-in: %d %v", code, me)
	}
	if links, _ := user["links"].([]any); len(links) != 1 || links[0].(map[string]any)["username"] != "jane.doe" {
		t.Errorf("links: %v", user["links"])
	}
	logins := auditLines(t, env.dir, "login")
	if last := logins[len(logins)-1]; last.Actor != "jane.doe" || last.Details["linked"] != "jane.doe" {
		t.Errorf("login audit: %+v", last)
	}
	// Her password still works.
	if code, _ := call(t, browser(), env.srv, "POST", "/api/auth/login", `{"username":"jane.doe","password":"`+testPassword+`"}`); code != 200 {
		t.Errorf("password after the link: %d", code)
	}

	// Bob cannot take the same identity.
	bob := browser()
	if code, out := call(t, bob, env.srv, "POST", "/api/auth/login", `{"username":"bob","password":"`+testPassword+`"}`); code != 200 {
		t.Fatalf("bob: %d %v", code, out)
	}
	u, _ = url.Parse(linkThroughOIDC(t, env, bob, "test"))
	if e := u.Query().Get("link_error"); !strings.Contains(e, "already signs in to another account") {
		t.Errorf("bob's link: %s", u)
	}

	// An administrator unlinks; the provider's sign-in is refused again.
	if code, out := call(t, env.admin, env.srv, "DELETE", "/api/users/jane.doe/links/test", ""); code != 204 {
		t.Fatalf("unlink: %d %v", code, out)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/users/jane.doe/links/test", ""); code != 404 {
		t.Errorf("unlink twice: %d", code)
	}
	if msg := ssoError(t, mustFinal(t, env, browser())); !strings.Contains(msg, "already exists") {
		t.Errorf("after the unlink: %q", msg)
	}
}

func mustFinal(t *testing.T, env *testEnv, c *http.Client) string {
	t.Helper()
	final, _ := signInThroughOIDC(t, env, c, "test")
	return final
}
