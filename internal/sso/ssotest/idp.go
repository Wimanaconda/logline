// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package ssotest is a fake OpenID Connect issuer for tests of the
// sso package and of the server's sign-in flow.
package ssotest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/sso"
)

// IdP is an OpenID Connect issuer in a test server: discovery, keys,
// an authorization endpoint that sends the browser straight back with a
// code, a token endpoint that checks the PKCE verifier and signs an ID
// token, and UserInfo. What it puts in the tokens is set per test.
type IdP struct {
	// URL is the issuer.
	URL   string
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]codeRecord
	// Claims go into the ID token; UserInfo into the UserInfo answer.
	// Subject is the sub; ClientID and Secret are what the client must
	// present.
	Claims   map[string]any
	UserInfo map[string]any
	Subject  string
	ClientID string
	Secret   string
	// NoIDToken makes the token endpoint leave id_token out; BadNonce
	// makes it ignore the nonce the client sent.
	NoIDToken, BadNonce bool
	// TokenCalls counts token requests.
	TokenCalls int
}

type codeRecord struct {
	nonce, challenge, redirect string
}

// New starts the issuer; it stops with the test.
func New(t *testing.T) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &IdP{key: key, codes: map[string]codeRecord{}, Subject: "sub-123", ClientID: "logline", Secret: "s3cret",
		Claims: map[string]any{"preferred_username": "Jane.Doe", "name": "Jane Doe", "email": "jane@example.com", "groups": []any{"Logline Admins", "Everyone"}}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"userinfo_endpoint": f.srv.URL + "/userinfo", "jwks_uri": f.srv.URL + "/keys",
			"scopes_supported": []string{"openid", "profile", "email"}, "claims_supported": []string{"sub", "preferred_username", "name", "email"},
			"id_token_signing_alg_values_supported": []string{"RS256"}, "response_types_supported": []string{"code"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		pub := f.key.PublicKey
		writeJSON(w, map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("client_id") != f.ClientID || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			http.Error(w, "bad authorization request: "+r.URL.RawQuery, 400)
			return
		}
		code := "code-" + q.Get("state")
		f.mu.Lock()
		f.codes[code] = codeRecord{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		f.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri")) // cannot fail: the test sets it
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.TokenCalls++
		_ = r.ParseForm() // best effort: a bad body fails the checks below
		id, secret, _ := r.BasicAuth()
		if id == "" {
			id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		if id != f.ClientID || secret != f.Secret {
			w.WriteHeader(401)
			writeJSON(w, map[string]any{"error": "invalid_client"})
			return
		}
		rec, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != rec.challenge || r.Form.Get("redirect_uri") != rec.redirect {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"error": "invalid_grant"})
			return
		}
		out := map[string]any{"access_token": "at-" + r.Form.Get("code"), "token_type": "Bearer", "expires_in": 3600}
		if !f.NoIDToken {
			claims := map[string]any{"iss": f.srv.URL, "sub": f.Subject, "aud": f.ClientID, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": rec.nonce}
			if f.BadNonce {
				claims["nonce"] = "other"
			}
			for k, v := range f.Claims {
				claims[k] = v
			}
			out["id_token"] = f.Sign(claims)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer at-") {
			w.WriteHeader(401)
			return
		}
		ui := map[string]any{"sub": f.Subject}
		for k, v := range f.UserInfo {
			ui[k] = v
		}
		writeJSON(w, ui)
	})
	f.srv = httptest.NewServer(mux)
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // best effort: a test client that went away
}

// Sign makes a signed ID token of the claims.
func (f *IdP) Sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v) // cannot fail: maps of strings and numbers
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Provider is an OIDC provider pointed at the issuer, validated.
func (f *IdP) Provider() sso.Provider {
	p := sso.Provider{ID: "test", Kind: sso.KindOIDC, Name: "Test IdP", Enabled: true, Preset: sso.PresetGeneric, Issuer: f.srv.URL, ClientID: f.ClientID, ClientSecret: f.Secret}
	if err := p.Validate(); err != nil {
		panic(err)
	}
	return p
}

// Authorize follows the authorization URL to the fake issuer, which
// answers with the redirect back; it returns the code and state that
// redirect carries, as the browser would bring them.
func Authorize(t *testing.T, authURL string) (code, state string) {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", resp.StatusCode)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("code"), u.Query().Get("state")
}
