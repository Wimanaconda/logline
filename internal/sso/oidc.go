// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/egress"
)

// OpenID Connect: the authorization code flow with PKCE, a state the
// browser must bring back and a nonce the ID token must carry. Discovery
// runs against the provider's issuer and is cached; the ID token is
// verified against the issuer's keys (go-oidc), and the UserInfo endpoint
// fills in claims the ID token left out, which is where Okta puts the
// groups unless told otherwise.

// FlowTTL is how long a sign-in may take between leaving for the
// provider and coming back.
const FlowTTL = 10 * time.Minute

// Errors of the flow.
var (
	ErrFlowUnknown  = errors.New("this sign-in attempt is unknown or has expired; start again")
	ErrFlowMismatch = errors.New("the sign-in did not come back to the browser that started it")
)

// OIDC runs the flows of every OIDC provider. One per engine.
type OIDC struct {
	mu        sync.Mutex
	flows     map[string]flow
	limit     flowLimit
	providers map[string]cachedProvider
	// Now is the clock; HTTPClient talks to the issuer (nil is a client
	// with the provider's timeout).
	Now        func() time.Time
	HTTPClient *http.Client
	// GraphURL is Microsoft Graph's endpoint for the groups overage;
	// "" is DefaultGraphURL.
	GraphURL string
}

type flow struct {
	provider, nonce, verifier, redirect string
	test                                bool
	// link is the local account that started the flow to link the
	// identity to itself (D131-1); "" for a sign-in.
	link    string
	created time.Time
	// client is who started it, for MaxFlowsPerClient (flows.go).
	client string
}

type cachedProvider struct {
	p    *oidc.Provider
	when time.Time
}

// NewOIDC returns an empty flow table.
func NewOIDC() *OIDC {
	return &OIDC{flows: map[string]flow{}, providers: map[string]cachedProvider{}, Now: time.Now}
}

func (o *OIDC) client(p Provider) *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return egress.Client(egress.PurposeSSO, p.Timeout())
}

// discover returns the issuer's discovery document, cached for an hour.
func (o *OIDC) discover(ctx context.Context, p Provider) (*oidc.Provider, error) {
	o.mu.Lock()
	c, ok := o.providers[p.Issuer]
	o.mu.Unlock()
	if ok && o.Now().Sub(c.when) < time.Hour {
		return c.p, nil
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, o.client(p)), p.Timeout())
	defer cancel()
	prov, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovery at %s: %w", p.Issuer, err)
	}
	o.mu.Lock()
	o.providers[p.Issuer] = cachedProvider{p: prov, when: o.Now()}
	o.mu.Unlock()
	return prov, nil
}

// Forget drops the cached discovery of an issuer, after its provider
// was changed.
func (o *OIDC) Forget(issuer string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.providers, issuer)
}

func (o *OIDC) config(p Provider, prov *oidc.Provider, redirect string) *oauth2.Config {
	return &oauth2.Config{ClientID: p.ClientID, ClientSecret: p.ClientSecret, Endpoint: prov.Endpoint(), RedirectURL: redirect, Scopes: p.Scopes}
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // cannot fail on Go 1.24+
	return hex.EncodeToString(b)
}

// Begin starts a sign-in through p: it returns the URL to send the
// browser to and the state the browser must bring back (the caller puts
// it in a cookie). With test set, Complete reports the identity without
// a sign-in happening, for the provider test.
func (o *OIDC) Begin(ctx context.Context, p Provider, redirect string, test bool) (authURL, state string, err error) {
	return o.begin(ctx, p, redirect, test, "", "")
}

// BeginFrom is Begin for a sign-in from client (FlowClient of its
// address), which may have at most MaxFlowsPerClient waiting;
// ErrTooManyFlows past that or past MaxFlows.
func (o *OIDC) BeginFrom(ctx context.Context, p Provider, redirect string, test bool, client string) (authURL, state string, err error) {
	return o.begin(ctx, p, redirect, test, "", client)
}

// BeginLink starts the flow that links the identity to the local account
// user, which is signed in and started it; Complete reports the identity
// with Link set instead of a sign-in happening.
func (o *OIDC) BeginLink(ctx context.Context, p Provider, redirect, user string) (authURL, state string, err error) {
	if user == "" {
		return "", "", errors.New("no account to link to")
	}
	return o.begin(ctx, p, redirect, false, user, LinkClient(user))
}

func (o *OIDC) begin(ctx context.Context, p Provider, redirect string, test bool, link, client string) (authURL, state string, err error) {
	if !p.Enabled && !test {
		return "", "", ErrDisabled
	}
	// Refused before discovery, so a flood past the caps costs no call
	// to the issuer.
	o.mu.Lock()
	now := o.Now()
	o.sweepLocked(now)
	err = o.limit.admit(len(o.flows), client)
	o.mu.Unlock()
	if err != nil {
		return "", "", err
	}
	prov, err := o.discover(ctx, p)
	if err != nil {
		return "", "", err
	}
	state, nonce, verifier := random(), random(), oauth2.GenerateVerifier()
	o.mu.Lock()
	if err := o.limit.admit(len(o.flows), client); err != nil {
		o.mu.Unlock()
		return "", "", err
	}
	o.flows[state] = flow{provider: p.ID, nonce: nonce, verifier: verifier, redirect: redirect, test: test, link: link, created: now, client: client}
	o.limit.add(client)
	o.mu.Unlock()
	url := o.config(p, prov, redirect).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	return url, state, nil
}

// Identity is what a completed sign-in learned: the identity the auth
// store makes an account from, the claims it was read from (keys and
// values, for the provider test; the caller never logs them) and
// anything that looked off.
type Identity struct {
	auth.SSOIdentity
	Claims   map[string]any
	Warnings []string
	Test     bool
	// Link is the local account the flow links the identity to, when it
	// was started by BeginLink.
	Link string
	// Return is the path on this engine to land on after the sign-in,
	// from a sign-in started at a SAML identity provider; "" is /.
	Return string
	// Session is what a SAML sign-in records on its session for single
	// logout; nil for the others.
	Session *auth.SessionSSO
}

// Complete finishes the sign-in that Begin started: it checks that the
// state is known, that the browser's cookie matches it and that the
// provider is the one the flow started with, exchanges the code, verifies
// the ID token and its nonce, and reads the identity from the claims.
func (o *OIDC) Complete(ctx context.Context, p Provider, state, cookieState, code string) (Identity, error) {
	o.mu.Lock()
	f, ok := o.flows[state]
	if ok {
		delete(o.flows, state)
		o.limit.remove(f.client)
	}
	o.mu.Unlock()
	if !ok || o.Now().Sub(f.created) > FlowTTL {
		return Identity{}, ErrFlowUnknown
	}
	if cookieState == "" || cookieState != state {
		return Identity{}, ErrFlowMismatch
	}
	if f.provider != p.ID {
		return Identity{}, ErrFlowUnknown
	}
	if !p.Enabled && !f.test {
		return Identity{}, ErrDisabled
	}
	if code == "" {
		return Identity{}, errors.New("the provider sent no authorization code")
	}
	prov, err := o.discover(ctx, p)
	if err != nil {
		return Identity{}, err
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, o.client(p)), p.Timeout())
	defer cancel()
	cfg := o.config(p, prov, f.redirect)
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(f.verifier))
	if err != nil {
		return Identity{}, fmt.Errorf("exchanging the code: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, errors.New("the token response has no id_token; is openid among the scopes?")
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: p.ClientID}).Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("verifying the ID token: %w", err)
	}
	if idt.Nonce != f.nonce {
		return Identity{}, errors.New("the ID token's nonce does not match this sign-in")
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("reading the ID token's claims: %w", err)
	}
	id := Identity{Claims: claims, Test: f.test, Link: f.link}
	// What the ID token lacks, UserInfo may have. Okta puts the groups
	// there unless the authorization server adds them to the ID token;
	// some providers keep email and name there too.
	if _, has := claims[p.GroupsClaim]; (p.GroupsClaim != "" && !has) || claims[p.UsernameClaim] == nil {
		var disc struct {
			UserInfo string `json:"userinfo_endpoint"`
		}
		if prov.Claims(&disc) == nil && disc.UserInfo != "" {
			if ui, err := prov.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
				more := map[string]any{}
				if ui.Claims(&more) == nil {
					for k, v := range more {
						if _, there := claims[k]; !there {
							claims[k] = v
						}
					}
				}
			} else {
				id.Warnings = append(id.Warnings, "UserInfo could not be read: "+err.Error())
			}
		}
	}
	id.SSOIdentity, id.Warnings = identityFromClaims(p, idt.Subject, claims, id.Warnings)
	// Entra's groups overage: read them from Microsoft Graph (D131-7).
	if len(id.Groups) == 0 && p.GroupsClaim != "" && p.readsGraph() && overage(claims, p.GroupsClaim) {
		kept := id.Warnings[:0:0]
		for _, w := range id.Warnings {
			if !strings.Contains(w, "groups overage") {
				kept = append(kept, w)
			}
		}
		groups, err := o.graphGroups(ctx, p, tok.AccessToken)
		if err != nil {
			id.Warnings = append(kept, "the account is in more groups than fit in a token, and they could not be read from Microsoft Graph: "+err.Error()+"; the roles come from the default role")
		} else {
			id.Groups = groups
			id.Warnings = append(kept, fmt.Sprintf("the account is in more groups than fit in a token; %d were read from Microsoft Graph", len(groups)))
		}
	}
	if id.Username == "" {
		keys := make([]string, 0, len(claims))
		for k := range claims {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return id, fmt.Errorf("the ID token and UserInfo have no %q claim; the claims present are %s", p.UsernameClaim, strings.Join(keys, ", "))
	}
	return id, nil
}

// identityFromClaims reads the identity out of the claims. The groups
// claim may be a list of strings or one string.
func identityFromClaims(p Provider, subject string, claims map[string]any, warnings []string) (auth.SSOIdentity, []string) {
	str := func(k string) string {
		if k == "" {
			return ""
		}
		if v, ok := claims[k].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	id := auth.SSOIdentity{Provider: p.ID, Subject: subject, Username: str(p.UsernameClaim), DisplayName: str(p.NameClaim), Email: str(p.EmailClaim)}
	if p.GroupsClaim != "" {
		switch g := claims[p.GroupsClaim].(type) {
		case []any:
			for _, x := range g {
				if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
					id.Groups = append(id.Groups, strings.TrimSpace(s))
				}
			}
		case string:
			if strings.TrimSpace(g) != "" {
				id.Groups = []string{strings.TrimSpace(g)}
			}
		case nil:
			// Entra leaves the groups out of the token when there are
			// more than it allows and says so in _claim_names.
			if names, ok := claims["_claim_names"].(map[string]any); ok {
				if _, over := names[p.GroupsClaim]; over {
					warnings = append(warnings, "the account is in more groups than the provider puts in a token (the groups overage); the roles come from the default role unless the provider is set to emit only assigned groups")
				}
			} else {
				warnings = append(warnings, fmt.Sprintf("no %q claim in the ID token or UserInfo; the account gets the default role", p.GroupsClaim))
			}
		default:
			warnings = append(warnings, fmt.Sprintf("the %q claim is not a list of strings", p.GroupsClaim))
		}
	}
	return id, warnings
}

// Discovery is what the provider test learns about an OIDC issuer.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserInfoEndpoint      string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI               string   `json:"jwks_uri"`
	ScopesSupported       []string `json:"scopes_supported,omitempty"`
	ClaimsSupported       []string `json:"claims_supported,omitempty"`
}

// Discover fetches the issuer's discovery document (not from the cache)
// and says what of the provider's settings it does not list.
func (o *OIDC) Discover(ctx context.Context, p Provider) (Discovery, []string, error) {
	o.Forget(p.Issuer)
	prov, err := o.discover(ctx, p)
	if err != nil {
		return Discovery{}, nil, err
	}
	var d Discovery
	if err := prov.Claims(&d); err != nil {
		return Discovery{}, nil, fmt.Errorf("reading the discovery document: %w", err)
	}
	var warnings []string
	if len(d.ScopesSupported) > 0 {
		var missing []string
		for _, s := range p.Scopes {
			found := false
			for _, have := range d.ScopesSupported {
				if have == s {
					found = true
				}
			}
			if !found {
				missing = append(missing, s)
			}
		}
		if len(missing) > 0 {
			warnings = append(warnings, "the issuer does not list the scope(s) "+strings.Join(missing, ", ")+" as supported")
		}
	}
	if len(d.ClaimsSupported) > 0 {
		for _, c := range []string{p.UsernameClaim, p.GroupsClaim} {
			if c == "" {
				continue
			}
			found := false
			for _, have := range d.ClaimsSupported {
				if have == c {
					found = true
				}
			}
			if !found {
				warnings = append(warnings, fmt.Sprintf("the issuer does not list the %q claim as supported; the ID token may still carry it when the provider is set to add it", c))
			}
		}
	}
	return d, warnings, nil
}
