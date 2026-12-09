// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/secrets"
)

func oidcProvider() Provider {
	return Provider{ID: "okta", Kind: KindOIDC, Name: "Okta", Preset: PresetOkta, Issuer: "https://example.okta.com/oauth2/default/", ClientID: "abc", ClientSecret: "shh"}
}

func ldapProvider() Provider {
	return Provider{ID: "ad", Kind: KindLDAP, Name: "Corp AD", Preset: PresetAD, URL: "ldaps://dc.example.com", BindDN: "cn=svc,dc=example,dc=com", BindPassword: "pw", BaseDN: "dc=example,dc=com"}
}

func TestValidateFillsDefaults(t *testing.T) {
	p := oidcProvider()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Issuer != "https://example.okta.com/oauth2/default" || p.UsernameClaim != "preferred_username" || p.GroupsClaim != "groups" || strings.Join(p.Scopes, " ") != "openid profile email groups" {
		t.Errorf("okta defaults: %+v", p)
	}
	l := ldapProvider()
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	if l.UserFilter != "(&(objectClass=user)(sAMAccountName={username}))" || l.UsernameAttr != "sAMAccountName" || l.GroupAttr != "memberOf" || !strings.Contains(l.GroupFilter, "1.2.840.113556.1.4.1941") || l.GroupNameAttr != "cn" {
		t.Errorf("ad defaults: %+v", l)
	}
	// No preset: the generic defaults of the kind.
	g := Provider{ID: "kc", Kind: KindOIDC, Name: "Keycloak", Issuer: "https://kc.example.com/realms/x", ClientID: "c", Scopes: []string{"profile"}}
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(g.Scopes, " ") != "openid profile" || g.UsernameClaim != "preferred_username" {
		t.Errorf("generic defaults: %+v", g)
	}
}

func TestValidateRefusals(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Provider)
		want string
	}{
		{"bad id", func(p *Provider) { p.ID = "Okta!" }, "provider id"},
		{"no name", func(p *Provider) { p.Name = " " }, "needs a name"},
		{"wrong preset kind", func(p *Provider) { p.Preset = PresetAD }, "is for ldap"},
		{"unknown preset", func(p *Provider) { p.Preset = "auth0" }, "unknown preset"},
		{"http issuer", func(p *Provider) { p.Issuer = "http://idp.example.com" }, "https"},
		{"well-known in issuer", func(p *Provider) { p.Issuer = "https://x.example.com/.well-known/openid-configuration" }, "base URL"},
		{"no client id", func(p *Provider) { p.ClientID = "" }, "client id"},
		{"ldap fields on oidc", func(p *Provider) { p.URL = "ldaps://x" }, "no LDAP or SAML settings"},
		{"timeout", func(p *Provider) { p.TimeoutSeconds = 500 }, "timeout"},
	}
	for _, c := range cases {
		p := oidcProvider()
		c.mod(&p)
		err := p.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	lcases := []struct {
		name string
		mod  func(*Provider)
		want string
	}{
		{"bad url", func(p *Provider) { p.URL = "https://dc" }, "ldap://"},
		{"plain ldap", func(p *Provider) { p.URL = "ldap://dc.example.com" }, "clear"},
		{"starttls on ldaps", func(p *Provider) { p.StartTLS = true }, "ldaps:// is TLS"},
		{"no base dn", func(p *Provider) { p.BaseDN = "" }, "base_dn"},
		{"filter without username", func(p *Provider) { p.UserFilter = "(uid=x)" }, "{username}"},
		{"no template without bind", func(p *Provider) { p.BindDN = "" }, "user_dn_template"},
		{"group filter without placeholder", func(p *Provider) { p.GroupFilter = "(cn=x)" }, "{dn}"},
		{"bad ca", func(p *Provider) { p.CAPEM = "not pem" }, "ca_pem"},
		{"oidc fields on ldap", func(p *Provider) { p.ClientID = "x" }, "no OIDC or SAML settings"},
	}
	for _, c := range lcases {
		p := ldapProvider()
		c.mod(&p)
		err := p.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Plain LDAP and http are allowed on localhost: a lab, a test.
	p := ldapProvider()
	p.URL = "ldap://localhost:389"
	if err := p.Validate(); err != nil {
		t.Errorf("plain ldap on localhost: %v", err)
	}
	o := oidcProvider()
	o.Issuer = "http://127.0.0.1:8080/realms/x"
	if err := o.Validate(); err != nil {
		t.Errorf("http issuer on localhost: %v", err)
	}
	// StartTLS on ldap:// is fine anywhere; a template instead of a
	// service account too.
	p = ldapProvider()
	p.URL, p.StartTLS, p.BindDN, p.BindPassword, p.UserDNTemplate = "ldap://dc.example.com", true, "", "", "uid={username},ou=people,dc=example,dc=com"
	if err := p.Validate(); err != nil {
		t.Errorf("starttls with template: %v", err)
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Providers()) != 0 || len(s.Enabled()) != 0 {
		t.Fatal("new store is not empty")
	}
	p := oidcProvider()
	p.Enabled = true
	saved, err := s.Put(p, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if saved.UpdatedBy != "admin" || saved.ClientSecret != "shh" {
		t.Errorf("saved: %+v", saved)
	}
	st, err := os.Stat(filepath.Join(dir, "sso.json"))
	if err != nil {
		t.Fatal(err)
	}
	if runtimePermsMatter() && st.Mode().Perm() != 0o600 {
		t.Errorf("sso.json mode %o", st.Mode().Perm())
	}
	// The public form has no secret, only the fact of one.
	pub := saved.Public()
	if pub.ClientSecret != "" || !pub.ClientSecretSet || pub.BindPasswordSet {
		t.Errorf("public: %+v", pub)
	}
	// A blank secret keeps the stored one; a new one replaces it.
	p.ClientSecret = ""
	p.Name = "Okta (prod)"
	saved, err = s.Put(p, "admin")
	if err != nil || saved.ClientSecret != "shh" || saved.Name != "Okta (prod)" {
		t.Errorf("blank secret: %v %+v", err, saved)
	}
	p.ClientSecret = "new"
	if saved, _ = s.Put(p, "admin"); saved.ClientSecret != "new" {
		t.Errorf("new secret not taken")
	}
	// The kind is fixed.
	l := ldapProvider()
	l.ID = "okta"
	if _, err := s.Put(l, "admin"); err == nil || !strings.Contains(err.Error(), "type cannot change") {
		t.Errorf("kind change: %v", err)
	}
	l.ID = "ad"
	if _, err := s.Put(l, "admin"); err != nil {
		t.Fatal(err)
	}
	// Enabled lists only what is on, as summaries.
	en := s.Enabled()
	if len(en) != 1 || en[0].ID != "okta" || en[0].Kind != KindOIDC || en[0].Name != "Okta (prod)" {
		t.Errorf("enabled: %+v", en)
	}
	// Reopen: everything is back.
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Providers(); len(got) != 2 || got[0].ID != "ad" || got[1].ClientSecret != "new" || got[0].BindPassword != "pw" {
		t.Errorf("reloaded: %+v", got)
	}
	if err := s2.Delete("ad"); err != nil {
		t.Fatal(err)
	}
	if err := s2.Delete("ad"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := s2.Provider("ad"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted provider found: %v", err)
	}
	// The public URL.
	for _, bad := range []string{"logline.example.com", "http://logline.example.com", "https://x.example.com/?a=1", "ftp://x"} {
		if err := s2.SetPublicURL(bad); err == nil {
			t.Errorf("public url %q accepted", bad)
		}
	}
	if err := s2.SetPublicURL("https://logline.example.com/"); err != nil || s2.PublicURL() != "https://logline.example.com" {
		t.Errorf("public url: %v %q", err, s2.PublicURL())
	}
	if err := s2.SetPublicURL(""); err != nil || s2.PublicURL() != "" {
		t.Errorf("clearing the public url: %v", err)
	}
}

func runtimePermsMatter() bool { return os.PathSeparator == '/' }

// With a master key the file holds the secrets encrypted, a file written
// without one is encrypted on the first open with a key, and a file with
// encrypted secrets refuses to open without the key.
func TestStoreSealsSecrets(t *testing.T) {
	dir := t.TempDir()
	key := secrets.Generate()
	s, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{ID: "okta", Kind: KindOIDC, Name: "Okta", Preset: PresetOkta, Issuer: "https://acme.okta.com", ClientID: "cid", ClientSecret: "s3cret-value"}
	if _, err := s.Put(p, "admin"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "sso.json"))
	if strings.Contains(string(raw), "s3cret-value") || !strings.Contains(string(raw), `"client_secret": "enc:v1:`) {
		t.Fatalf("sso.json must hold the secret encrypted:\n%s", raw)
	}
	again, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := again.Provider("okta"); got.ClientSecret != "s3cret-value" {
		t.Fatalf("reopened secret %q", got.ClientSecret)
	}
	// Saving the provider back without a secret keeps the stored one,
	// still encrypted.
	p.ClientSecret = ""
	if _, err := again.Put(p, "admin"); err != nil {
		t.Fatal(err)
	}
	if got, _ := again.Provider("okta"); got.ClientSecret != "s3cret-value" {
		t.Fatalf("after a blank save the secret is %q", got.ClientSecret)
	}
	if _, err := Open(dir, nil); !errors.Is(err, secrets.ErrNoKey) {
		t.Fatalf("opening without the key: %v", err)
	}
	if _, err := Open(dir, secrets.Generate()); err == nil {
		t.Fatal("opening with another key must fail")
	}

	// A file from before the key: encrypted on the first open with one.
	plain := t.TempDir()
	ps, _ := Open(plain, nil)
	if _, err := ps.Put(p2(), "admin"); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(plain, "sso.json"))
	if !strings.Contains(string(raw), `"bind_password": "ldap-pw"`) {
		t.Fatalf("without a key the file is clear:\n%s", raw)
	}
	migrated, err := Open(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(plain, "sso.json"))
	if strings.Contains(string(raw), "ldap-pw") || !strings.Contains(string(raw), `"bind_password": "enc:v1:`) {
		t.Fatalf("the first open with a key must encrypt the file:\n%s", raw)
	}
	if got, _ := migrated.Provider("ad"); got.BindPassword != "ldap-pw" {
		t.Fatalf("migrated secret %q", got.BindPassword)
	}
}

func p2() Provider {
	return Provider{ID: "ad", Kind: KindLDAP, Name: "AD", Preset: PresetAD, URL: "ldaps://dc.example.org", BindDN: "cn=svc,dc=example,dc=org", BindPassword: "ldap-pw", BaseDN: "dc=example,dc=org"}
}

func TestExpandEscapes(t *testing.T) {
	if got := expand("(uid={username})", "a*b)(c", "", true); got != `(uid=a\2ab\29\28c)` {
		t.Errorf("filter escape: %s", got)
	}
	if got := expand("uid={username},ou=people", "a,b=c", "", false); got != `uid=a\,b=c,ou=people` {
		t.Errorf("dn escape: %s", got)
	}
	if got := expand("(member:1.2.840.113556.1.4.1941:={dn})", "", "cn=J (Doe),ou=x", true); got != `(member:1.2.840.113556.1.4.1941:=cn=J \28Doe\29,ou=x)` {
		t.Errorf("dn in filter: %s", got)
	}
	if firstRDN("cn=Admins,ou=groups,dc=example,dc=com") != "Admins" || firstRDN("not a dn") != "" {
		t.Error("firstRDN")
	}
}

func TestLDAPEmptyPasswordNeverBinds(t *testing.T) {
	// A closed port: were the engine to connect, this would fail with a
	// connection error, not bad credentials.
	p := ldapProvider()
	p.URL = "ldap://127.0.0.1:1"
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"jdoe", ""}, {"", "pw"}, {"j\x00doe", "pw"}} {
		if _, err := Authenticate(context.Background(), p, c[0], c[1]); !errors.Is(err, auth.ErrBadCredentials) {
			t.Errorf("%q/%q: %v", c[0], c[1], err)
		}
	}
	// With both, the engine does connect, and the error is about that.
	res, err := Authenticate(context.Background(), p, "jdoe", "pw")
	if err == nil || errors.Is(err, auth.ErrBadCredentials) || len(res.Steps) != 1 || res.Steps[0].Step != "connect" || res.Steps[0].OK {
		t.Errorf("closed port: %v %+v", err, res.Steps)
	}
	probe := Probe(context.Background(), p)
	if len(probe.Steps) != 1 || probe.Steps[0].OK {
		t.Errorf("probe: %+v", probe.Steps)
	}
}
