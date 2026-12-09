// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

const redirect = "https://logline.example/api/auth/oidc/test/callback"

func TestOIDCSignIn(t *testing.T) {
	idp := ssotest.New(t)
	p := idp.Provider()
	o := sso.NewOIDC()
	ctx := context.Background()

	authURL, state, err := o.Begin(ctx, p, redirect, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"response_type=code", "code_challenge_method=S256", "nonce=", "scope=openid+profile+email", "redirect_uri=https%3A%2F%2Flogline.example"} {
		if !strings.Contains(authURL, want) {
			t.Errorf("authorization URL lacks %s: %s", want, authURL)
		}
	}
	code, back := ssotest.Authorize(t, authURL)
	if back != state {
		t.Fatalf("state came back as %q, sent %q", back, state)
	}
	id, err := o.Complete(ctx, p, back, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "sub-123" || id.Username != "Jane.Doe" || id.DisplayName != "Jane Doe" || id.Email != "jane@example.com" || id.Provider != "test" {
		t.Errorf("identity: %+v", id.SSOIdentity)
	}
	if len(id.Groups) != 2 || id.Groups[0] != "Logline Admins" {
		t.Errorf("groups: %v", id.Groups)
	}
	if id.Test || len(id.Warnings) != 0 {
		t.Errorf("test=%v warnings=%v", id.Test, id.Warnings)
	}
	// A state is good once.
	if _, err := o.Complete(ctx, p, back, state, code); !errors.Is(err, sso.ErrFlowUnknown) {
		t.Errorf("second completion: %v", err)
	}
}

func TestOIDCRefusals(t *testing.T) {
	idp := ssotest.New(t)
	p := idp.Provider()
	o := sso.NewOIDC()
	ctx := context.Background()
	begin := func() (code, state string) {
		t.Helper()
		authURL, state, err := o.Begin(ctx, p, redirect, false)
		if err != nil {
			t.Fatal(err)
		}
		code, _ = ssotest.Authorize(t, authURL)
		return code, state
	}

	code, state := begin()
	if _, err := o.Complete(ctx, p, state, "another-browser", code); !errors.Is(err, sso.ErrFlowMismatch) {
		t.Errorf("cookie mismatch: %v", err)
	}
	if _, err := o.Complete(ctx, p, "unknown", "unknown", code); !errors.Is(err, sso.ErrFlowUnknown) {
		t.Errorf("unknown state: %v", err)
	}
	code, state = begin()
	other := p
	other.ID = "other"
	if _, err := o.Complete(ctx, other, state, state, code); !errors.Is(err, sso.ErrFlowUnknown) {
		t.Errorf("another provider's flow: %v", err)
	}

	idp.BadNonce = true
	code, state = begin()
	if _, err := o.Complete(ctx, p, state, state, code); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("bad nonce: %v", err)
	}
	idp.BadNonce = false

	idp.NoIDToken = true
	code, state = begin()
	if _, err := o.Complete(ctx, p, state, state, code); err == nil || !strings.Contains(err.Error(), "id_token") {
		t.Errorf("no id_token: %v", err)
	}
	idp.NoIDToken = false

	// A code the issuer does not know (or already redeemed).
	_, state = begin()
	if _, err := o.Complete(ctx, p, state, state, "code-forged"); err == nil || !strings.Contains(err.Error(), "exchanging") {
		t.Errorf("forged code: %v", err)
	}

	// A provider that is turned off signs nobody in, but can be tried.
	off := p
	off.Enabled = false
	if _, _, err := o.Begin(ctx, off, redirect, false); !errors.Is(err, sso.ErrDisabled) {
		t.Errorf("disabled Begin: %v", err)
	}
	authURL, state, err := o.Begin(ctx, off, redirect, true)
	if err != nil {
		t.Fatal(err)
	}
	code, _ = ssotest.Authorize(t, authURL)
	id, err := o.Complete(ctx, off, state, state, code)
	if err != nil || !id.Test {
		t.Errorf("test flow on a disabled provider: %v test=%v", err, id.Test)
	}
}

func TestOIDCClaimsFromUserInfo(t *testing.T) {
	idp := ssotest.New(t)
	// Okta's shape: the ID token has the username but no groups; UserInfo
	// has the groups.
	idp.Claims = map[string]any{"preferred_username": "jdoe", "email": "j@example.com"}
	idp.UserInfo = map[string]any{"groups": []any{"Readers"}, "name": "J. Doe"}
	p := idp.Provider()
	o := sso.NewOIDC()
	ctx := context.Background()
	authURL, state, err := o.Begin(ctx, p, redirect, false)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := ssotest.Authorize(t, authURL)
	id, err := o.Complete(ctx, p, state, state, code)
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Groups) != 1 || id.Groups[0] != "Readers" || id.DisplayName != "J. Doe" {
		t.Errorf("identity from UserInfo: %+v", id.SSOIdentity)
	}

	// No groups anywhere: a warning, and the sign-in goes on with none.
	idp.UserInfo = nil
	authURL, state, _ = o.Begin(ctx, p, redirect, false)
	code, _ = ssotest.Authorize(t, authURL)
	id, err = o.Complete(ctx, p, state, state, code)
	if err != nil || len(id.Groups) != 0 || len(id.Warnings) != 1 || !strings.Contains(id.Warnings[0], "groups") {
		t.Errorf("no groups: err=%v groups=%v warnings=%v", err, id.Groups, id.Warnings)
	}

	// Entra's overage marker: the groups are at a Graph endpoint named
	// in _claim_sources instead of in the token.
	idp.Claims["_claim_names"] = map[string]any{"groups": "src1"}
	idp.Claims["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": "https://graph.microsoft.com/v1.0/users/x/getMemberObjects"}}
	authURL, state, _ = o.Begin(ctx, p, redirect, false)
	code, _ = ssotest.Authorize(t, authURL)
	id, err = o.Complete(ctx, p, state, state, code)
	if err != nil || len(id.Warnings) != 1 || !strings.Contains(id.Warnings[0], "overage") {
		t.Errorf("overage: %v %v", err, id.Warnings)
	}
	delete(idp.Claims, "_claim_names")
	delete(idp.Claims, "_claim_sources")

	// The username claim is missing everywhere: the error names what
	// is there, so the administrator can pick the right claim.
	p.UsernameClaim = "upn"
	authURL, state, _ = o.Begin(ctx, p, redirect, false)
	code, _ = ssotest.Authorize(t, authURL)
	if _, err := o.Complete(ctx, p, state, state, code); err == nil || !strings.Contains(err.Error(), `"upn"`) || !strings.Contains(err.Error(), "preferred_username") {
		t.Errorf("missing username claim: %v", err)
	}

	// A groups claim that is one string.
	p.UsernameClaim = "preferred_username"
	idp.Claims["groups"] = "Everyone"
	authURL, state, _ = o.Begin(ctx, p, redirect, false)
	code, _ = ssotest.Authorize(t, authURL)
	id, err = o.Complete(ctx, p, state, state, code)
	if err != nil || len(id.Groups) != 1 || id.Groups[0] != "Everyone" {
		t.Errorf("string groups: %v %v", err, id.Groups)
	}
}

func TestOIDCDiscover(t *testing.T) {
	idp := ssotest.New(t)
	p := idp.Provider()
	p.Scopes = append(p.Scopes, "groups")
	o := sso.NewOIDC()
	d, warnings, err := o.Discover(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if d.Issuer != idp.URL || d.TokenEndpoint != idp.URL+"/token" || d.UserInfoEndpoint != idp.URL+"/userinfo" {
		t.Errorf("discovery: %+v", d)
	}
	// The fake lists neither the groups scope nor the groups claim.
	if len(warnings) != 2 || !strings.Contains(warnings[0], "groups") || !strings.Contains(warnings[1], `"groups"`) {
		t.Errorf("warnings: %v", warnings)
	}
	p.Issuer = "http://127.0.0.1:9/"
	if _, _, err := o.Discover(context.Background(), p); err == nil || !strings.Contains(err.Error(), "discovery") {
		t.Errorf("unreachable issuer: %v", err)
	}
}
