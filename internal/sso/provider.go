// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package sso is single sign-on: the identity providers an administrator
// sets up (OIDC through Okta, Microsoft Entra or any other issuer; LDAP
// and Active Directory; SAML 2.0), the protocol work of signing someone
// in through one, and the test an administrator runs before trusting it. What a
// sign-in learns is an auth.SSOIdentity; the auth store turns that into
// an account and its roles (auth.Store.SignInSSO), so this package knows
// nothing about roles beyond passing the groups along.
package sso

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// Kind is a provider's protocol.
type Kind string

// The protocols.
const (
	KindOIDC Kind = "oidc"
	KindLDAP Kind = "ldap"
	KindSAML Kind = "saml"
)

// Provider is one identity provider. The OIDC, LDAP and SAML fields are
// three parts; a provider fills the part of its kind (SAML shares the
// attribute names with LDAP). The secrets (ClientSecret, BindPassword)
// stay in sso.json, mode 0600, encrypted with the master key when the
// engine has one, and never leave the server: Public strips them and
// says whether one is set.
type Provider struct {
	// ID names the provider in URLs and in the accounts it signs in
	// (auth.User.Provider): lower case, fixed once accounts exist.
	ID      string `json:"id"`
	Kind    Kind   `json:"type"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Preset is the template the provider was made from (PresetNames);
	// it fills the blanks below and tells the UI which notes to show.
	Preset string `json:"preset,omitempty"`

	// OIDC. Issuer is the URL discovery runs against
	// (<issuer>/.well-known/openid-configuration). Scopes default to
	// openid, profile, email (and groups for Okta). UsernameClaim names
	// the claim the account is named after (preferred_username, email,
	// upn), GroupsClaim the one with the directory groups.
	Issuer        string   `json:"issuer,omitempty"`
	ClientID      string   `json:"client_id,omitempty"`
	ClientSecret  string   `json:"client_secret,omitempty"`
	Scopes        []string `json:"scopes,omitempty"`
	UsernameClaim string   `json:"username_claim,omitempty"`
	NameClaim     string   `json:"name_claim,omitempty"`
	EmailClaim    string   `json:"email_claim,omitempty"`
	GroupsClaim   string   `json:"groups_claim,omitempty"`
	// GraphGroups reads the groups from Microsoft Graph when a token says
	// they did not fit (Entra's overage, D131-7); on for the Entra preset.
	GraphGroups bool `json:"graph_groups,omitempty"`

	// LDAP. URL is ldap://host[:389] or ldaps://host[:636]; StartTLS
	// upgrades an ldap:// connection before anything is sent. CAPEM pins
	// the directory's CA; InsecureSkipVerify is for a lab only. With a
	// BindDN the engine binds as that service account, finds the user
	// under BaseDN with UserFilter ({username} is the name typed) and
	// then binds as the user; without one it binds as UserDNTemplate
	// with {username} filled in. Groups come from GroupAttr on the user
	// (memberOf) and, when GroupFilter is set, from a search under
	// GroupBaseDN (or BaseDN) with {dn} and {username} filled in; Active
	// Directory's (member:1.2.840.113556.1.4.1941:={dn}) follows nested
	// groups. A group is known by its GroupNameAttr (cn) and by its DN,
	// so the mapping may name either. SAML reads UsernameAttr,
	// DisplayAttr, EmailAttr and GroupAttr too: the attribute's Name or
	// FriendlyName in the assertion; an empty UsernameAttr names the
	// account after the NameID.
	URL                string `json:"url,omitempty"`
	StartTLS           bool   `json:"start_tls,omitempty"`
	CAPEM              string `json:"ca_pem,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	BindDN             string `json:"bind_dn,omitempty"`
	BindPassword       string `json:"bind_password,omitempty"`
	BaseDN             string `json:"base_dn,omitempty"`
	UserFilter         string `json:"user_filter,omitempty"`
	UserDNTemplate     string `json:"user_dn_template,omitempty"`
	UsernameAttr       string `json:"username_attr,omitempty"`
	DisplayAttr        string `json:"display_attr,omitempty"`
	EmailAttr          string `json:"email_attr,omitempty"`
	GroupAttr          string `json:"group_attr,omitempty"`
	GroupBaseDN        string `json:"group_base_dn,omitempty"`
	GroupFilter        string `json:"group_filter,omitempty"`
	GroupNameAttr      string `json:"group_name_attr,omitempty"`

	// SAML. The identity provider is described by its metadata, fetched
	// from IdPMetadataURL when the provider is saved or pasted into
	// IdPMetadata, which fills IdPEntityID, IdPSSOURL (the HTTP-Redirect
	// single sign-on endpoint) and IdPCertPEM (the signing certificates,
	// PEM); without metadata the three are typed. SPEntityID is the
	// entity id the engine goes by, the metadata URL when empty.
	// NameIDFormat is asked for in the request when set. AllowSHA1 lets
	// a provider that still signs with SHA-1 through.
	IdPMetadataURL string `json:"idp_metadata_url,omitempty"`
	IdPMetadata    string `json:"idp_metadata,omitempty"`
	IdPEntityID    string `json:"idp_entity_id,omitempty"`
	IdPSSOURL      string `json:"idp_sso_url,omitempty"`
	IdPCertPEM     string `json:"idp_cert_pem,omitempty"`
	SPEntityID     string `json:"sp_entity_id,omitempty"`
	NameIDFormat   string `json:"name_id_format,omitempty"`
	AllowSHA1      bool   `json:"allow_sha1,omitempty"`
	// SPKey and SPCert are the engine's own key for this provider (PEM;
	// the key sealed with the master key) and SPPrevKey and SPPrevCert
	// the ones before the last renewal, kept for decryption (D131-8).
	// The API never takes or returns a key; SPKeySet says one is there.
	SPKey      string `json:"sp_key,omitempty"`
	SPCert     string `json:"sp_cert,omitempty"`
	SPPrevKey  string `json:"sp_prev_key,omitempty"`
	SPPrevCert string `json:"sp_prev_cert,omitempty"`
	// SignRequests signs the AuthnRequest with the engine's key (D131-9).
	SignRequests bool `json:"sign_requests,omitempty"`
	// WantEncrypted refuses an assertion that arrives in the clear; an
	// encrypted one is opened with the engine's key either way (D131-10).
	WantEncrypted bool `json:"want_encrypted,omitempty"`
	// AllowIdPInitiated accepts a response that answers no request of the
	// engine's: a sign-in started at the identity provider (D131-12).
	AllowIdPInitiated bool `json:"allow_idp_initiated,omitempty"`
	// SingleLogout signs the provider out with the engine and takes the
	// provider's logout requests (D131-13); IdPSLOURL and
	// IdPSLOResponseURL are its HTTP-Redirect SingleLogoutService, from
	// the metadata.
	SingleLogout      bool   `json:"single_logout,omitempty"`
	IdPSLOURL         string `json:"idp_slo_url,omitempty"`
	IdPSLOResponseURL string `json:"idp_slo_response_url,omitempty"`
	// Binding is how the response comes back: "" (the HTTP-POST binding)
	// or "artifact" (D131-14), resolved at IdPArtifactURL, the provider's
	// SOAP ArtifactResolutionService from the metadata.
	Binding        string `json:"binding,omitempty"`
	IdPArtifactURL string `json:"idp_artifact_url,omitempty"`

	// TimeoutSeconds bounds discovery, the token exchange, every LDAP
	// operation and the metadata fetch; 0 is ten seconds.
	TimeoutSeconds int `json:"timeout_s,omitempty"`

	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`

	// ClientSecretSet and BindPasswordSet are what Public says in place
	// of the secrets; they are not stored.
	ClientSecretSet bool `json:"client_secret_set,omitempty"`
	BindPasswordSet bool `json:"bind_password_set,omitempty"`
	SPKeySet        bool `json:"sp_key_set,omitempty"`
}

// Public is the provider as the API shows it: without its secrets.
func (p Provider) Public() Provider {
	p.ClientSecretSet, p.BindPasswordSet = p.ClientSecret != "", p.BindPassword != ""
	p.ClientSecret, p.BindPassword = "", ""
	p.SPKeySet = p.SPKey != ""
	p.SPKey, p.SPPrevKey = "", ""
	return p
}

// Summary is what the sign-in screen needs: no settings at all.
type Summary struct {
	ID   string `json:"id"`
	Kind Kind   `json:"type"`
	Name string `json:"name"`
}

// Summary is the provider for the sign-in screen.
func (p Provider) Summary() Summary { return Summary{ID: p.ID, Kind: p.Kind, Name: p.Name} }

// Timeout is the provider's timeout as a duration.
func (p Provider) Timeout() time.Duration {
	if p.TimeoutSeconds <= 0 {
		return 10 * time.Second
	}
	return time.Duration(p.TimeoutSeconds) * time.Second
}

// Presets. A preset fills what the provider leaves blank, so an
// administrator types the issuer or the directory URL and the client
// id and is done; every field can still be changed.
const (
	PresetOkta      = "okta"
	PresetEntra     = "entra"
	PresetGeneric   = "oidc"
	PresetAD        = "ad"
	PresetOpenLDAP  = "openldap"
	PresetOktaSAML  = "okta-saml"
	PresetEntraSAML = "entra-saml"
	PresetSAML      = "saml"
)

// PresetInfo describes a preset for the UI.
type PresetInfo struct {
	Name     string   `json:"name"`
	Kind     Kind     `json:"type"`
	Label    string   `json:"label"`
	Note     string   `json:"note"`
	Defaults Provider `json:"defaults"`
}

// Presets lists the presets in the order the UI offers them.
var Presets = []PresetInfo{
	{PresetOkta, KindOIDC, "Okta",
		"Issuer: https://<org>.okta.com/oauth2/default (the default authorization server) or https://<org>.okta.com. Make a Web application with the redirect URL below, and give the groups claim to the ID token (Security, API, the authorization server, Claims: groups, matching the groups you map), or the groups scope.",
		Provider{Scopes: []string{"openid", "profile", "email", "groups"}, UsernameClaim: "preferred_username", NameClaim: "name", EmailClaim: "email", GroupsClaim: "groups"}},
	{PresetEntra, KindOIDC, "Microsoft Entra ID",
		"Issuer: https://login.microsoftonline.com/<tenant id>/v2.0. Register a Web application with the redirect URL below, add the groups claim under Token configuration (security groups; pick sAMAccountName or the display name as the claim value so the mapping can name groups, or map the group object ids). Grant the delegated permission User.Read: when an account is in more groups than fit in a token, the engine reads them from Microsoft Graph with it, by object id and display name.",
		Provider{Scopes: []string{"openid", "profile", "email", "User.Read"}, UsernameClaim: "preferred_username", NameClaim: "name", EmailClaim: "email", GroupsClaim: "groups", GraphGroups: true}},
	{PresetGeneric, KindOIDC, "Other OpenID Connect provider",
		"Any issuer whose discovery document is at <issuer>/.well-known/openid-configuration (Keycloak, Authentik, Dex, Google Workspace). Name the claims the provider uses for the username and the groups.",
		Provider{Scopes: []string{"openid", "profile", "email"}, UsernameClaim: "preferred_username", NameClaim: "name", EmailClaim: "email", GroupsClaim: "groups"}},
	{PresetAD, KindLDAP, "Active Directory",
		"URL: ldaps://dc.example.com or ldap://dc.example.com with StartTLS. A service account that may read users and groups binds first, finds the user by sAMAccountName and the engine binds as the user. Nested groups are followed through LDAP_MATCHING_RULE_IN_CHAIN.",
		Provider{UserFilter: "(&(objectClass=user)(sAMAccountName={username}))", UsernameAttr: "sAMAccountName", DisplayAttr: "displayName", EmailAttr: "mail",
			GroupAttr: "memberOf", GroupFilter: "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))", GroupNameAttr: "cn"}},
	{PresetOpenLDAP, KindLDAP, "OpenLDAP or another directory",
		"URL: ldaps://ldap.example.com or ldap://ldap.example.com with StartTLS. Either a service account that finds the user by uid, or no service account and a DN template such as uid={username},ou=people,dc=example,dc=com. Groups are the groupOfNames or posixGroup entries that list the user.",
		Provider{UserFilter: "(&(objectClass=inetOrgPerson)(uid={username}))", UsernameAttr: "uid", DisplayAttr: "cn", EmailAttr: "mail",
			GroupAttr: "memberOf", GroupFilter: "(|(member={dn})(uniqueMember={dn})(memberUid={username}))", GroupNameAttr: "cn"}},
	{PresetOktaSAML, KindSAML, "Okta (SAML)",
		"Make a SAML 2.0 app integration whose Single sign-on URL is the ACS URL below and whose Audience URI is the entity id below; the NameID is the Okta username. Add attribute statements named email and displayName, and a group attribute statement named groups whose filter matches the groups you map. Then paste the app's metadata URL (Sign On, Identity Provider metadata).",
		Provider{EmailAttr: "email", DisplayAttr: "displayName", GroupAttr: "groups"}},
	{PresetEntraSAML, KindSAML, "Microsoft Entra ID (SAML)",
		"Enterprise applications, New application, Create your own, then Single sign-on, SAML: the Identifier (Entity ID) and the Reply URL are below, and the App Federation Metadata Url under SAML Certificates is the metadata URL. Add a group claim (Attributes & Claims; pick sAMAccountName or the display name as the source so the mapping can name groups, or map the object ids). The NameID is the user principal name.",
		Provider{EmailAttr: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", DisplayAttr: "http://schemas.microsoft.com/identity/claims/displayname", GroupAttr: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"}},
	{PresetSAML, KindSAML, "Other SAML 2.0 identity provider",
		"ADFS, Shibboleth, Keycloak, SimpleSAMLphp, PingFederate or another: register this engine from its metadata URL below (or the entity id and the ACS URL) and release the attributes named here; a name matches the attribute's Name or FriendlyName. Leave the username attribute empty to name accounts after the NameID.",
		Provider{EmailAttr: "mail", DisplayAttr: "displayName", GroupAttr: "groups"}},
}

func preset(name string) (PresetInfo, bool) {
	for _, p := range Presets {
		if p.Name == name {
			return p, true
		}
	}
	return PresetInfo{}, false
}

var idRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// WithDefaults fills the blanks of a provider from its preset (or from
// the generic one of its kind) and returns the result.
func (p Provider) WithDefaults() Provider {
	name := p.Preset
	if _, ok := preset(name); !ok {
		switch p.Kind {
		case KindLDAP:
			name = PresetOpenLDAP
		case KindSAML:
			name = PresetSAML
		default:
			name = PresetGeneric
		}
	}
	d, _ := preset(name)
	def := d.Defaults
	fill := func(dst *string, v string) {
		if strings.TrimSpace(*dst) == "" {
			*dst = v
		}
	}
	switch p.Kind {
	case KindOIDC:
		if len(p.Scopes) == 0 {
			p.Scopes = slices.Clone(def.Scopes)
		}
		fill(&p.UsernameClaim, def.UsernameClaim)
		fill(&p.NameClaim, def.NameClaim)
		fill(&p.EmailClaim, def.EmailClaim)
		fill(&p.GroupsClaim, def.GroupsClaim)
	case KindSAML:
		fill(&p.DisplayAttr, def.DisplayAttr)
		fill(&p.EmailAttr, def.EmailAttr)
		fill(&p.GroupAttr, def.GroupAttr)
	default:
		fill(&p.UsernameAttr, def.UsernameAttr)
		fill(&p.DisplayAttr, def.DisplayAttr)
		fill(&p.EmailAttr, def.EmailAttr)
		fill(&p.GroupAttr, def.GroupAttr)
		fill(&p.GroupNameAttr, def.GroupNameAttr)
		if strings.TrimSpace(p.UserFilter) == "" && strings.TrimSpace(p.UserDNTemplate) == "" {
			p.UserFilter = def.UserFilter
		}
		fill(&p.GroupFilter, def.GroupFilter)
	}
	return p
}

// Validate checks a provider as it would be stored, with its defaults
// filled in.
func (p *Provider) Validate() error {
	p.ID = strings.ToLower(strings.TrimSpace(p.ID))
	if !idRe.MatchString(p.ID) {
		return errors.New("provider id must be 1-32 characters of a-z, 0-9 and dash, starting with a letter")
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("the provider needs a name; it is what the sign-in button says")
	}
	if len(p.Name) > 60 {
		return errors.New("the provider's name is longer than 60 characters")
	}
	if p.Preset != "" {
		pi, ok := preset(p.Preset)
		if !ok {
			return fmt.Errorf("unknown preset %q", p.Preset)
		}
		if pi.Kind != p.Kind {
			return fmt.Errorf("preset %q is for %s providers", p.Preset, pi.Kind)
		}
	}
	if p.TimeoutSeconds < 0 || p.TimeoutSeconds > 120 {
		return errors.New("timeout must be between 1 and 120 seconds")
	}
	*p = p.WithDefaults()
	switch p.Kind {
	case KindOIDC:
		return p.validateOIDC()
	case KindLDAP:
		return p.validateLDAP()
	case KindSAML:
		return p.validateSAML()
	default:
		return fmt.Errorf("provider type must be %q, %q or %q", KindOIDC, KindLDAP, KindSAML)
	}
}

// validateSAML checks a SAML provider: the identity provider's entity
// id, single sign-on URL and certificates, from its metadata when that
// is given (the metadata wins over what was typed), and no settings of
// the other kinds.
func (p *Provider) validateSAML() error {
	for _, f := range []*string{&p.IdPMetadataURL, &p.IdPEntityID, &p.IdPSSOURL, &p.IdPCertPEM, &p.SPEntityID, &p.NameIDFormat, &p.UsernameAttr, &p.DisplayAttr, &p.EmailAttr, &p.GroupAttr} {
		*f = strings.TrimSpace(*f)
	}
	p.IdPMetadata = strings.TrimSpace(p.IdPMetadata)
	if p.IdPMetadataURL != "" {
		u, err := url.Parse(p.IdPMetadataURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("idp_metadata_url must be a URL such as https://idp.example.com/metadata")
		}
		if u.Scheme == "http" && !localHost(u.Hostname()) {
			return errors.New("idp_metadata_url must use https (http is allowed for localhost only); or paste the metadata")
		}
	}
	if p.IdPMetadata != "" {
		info, err := ParseIdPMetadata([]byte(p.IdPMetadata))
		if err != nil {
			return err
		}
		p.IdPEntityID, p.IdPSSOURL, p.IdPCertPEM = info.EntityID, info.SSOURL, strings.Join(info.Certificates, "")
		p.IdPSLOURL, p.IdPSLOResponseURL, p.IdPArtifactURL = info.SLOURL, info.SLOResponseURL, info.ArtifactURL
	}
	switch p.Binding = strings.TrimSpace(p.Binding); p.Binding {
	case "", BindingArtifact:
	default:
		return fmt.Errorf("binding %q: empty (HTTP-POST) or %q", p.Binding, BindingArtifact)
	}
	for _, f := range []struct {
		name, value string
		need        bool
	}{{"idp_slo_url", p.IdPSLOURL, p.SingleLogout}, {"idp_artifact_url", p.IdPArtifactURL, p.Binding == BindingArtifact}} {
		if f.value == "" {
			if f.need {
				return fmt.Errorf("%s is needed and the provider's metadata does not offer it (%s)", f.name, map[string]string{"idp_slo_url": "an HTTP-Redirect SingleLogoutService", "idp_artifact_url": "a SOAP ArtifactResolutionService"}[f.name])
			}
			continue
		}
		u, err := url.Parse(f.value)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Scheme == "http" && !localHost(u.Hostname()) && f.name == "idp_artifact_url") {
			return fmt.Errorf("%s must be an https URL (http only on localhost for the artifact service)", f.name)
		}
	}
	if p.IdPEntityID == "" {
		return errors.New("the provider's entity id is required: from its metadata (idp_metadata_url or idp_metadata) or typed (idp_entity_id)")
	}
	if strings.ContainsAny(p.IdPEntityID, " \t\n<>\"") {
		return errors.New("idp_entity_id is not a URI")
	}
	u, err := url.Parse(p.IdPSSOURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("idp_sso_url must be the provider's single sign-on URL for the HTTP-Redirect binding, https://...")
	}
	certs, err := parseCerts(p.IdPCertPEM)
	if err != nil {
		return fmt.Errorf("idp_cert_pem: %w", err)
	}
	usable := 0
	for _, c := range certs {
		switch c.PublicKey.(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey:
			usable++
		}
	}
	if usable == 0 {
		return errors.New("idp_cert_pem: none of the certificates has an RSA or EC key; RSA and ECDSA signatures are the ones verified")
	}
	p.IdPCertPEM = pemOf(certs)
	if p.SPEntityID != "" && strings.ContainsAny(p.SPEntityID, " \t\n<>\"") {
		return errors.New("sp_entity_id is not a URI")
	}
	if p.NameIDFormat != "" && !strings.HasPrefix(p.NameIDFormat, "urn:") {
		return errors.New("name_id_format must be a URN such as " + NameIDEmail + ", or empty to leave it to the provider")
	}
	for _, f := range []string{p.Issuer, p.ClientID, p.ClientSecret, p.URL, p.BindDN, p.BindPassword, p.BaseDN, p.UserFilter, p.UserDNTemplate, p.GroupFilter} {
		if f != "" {
			return errors.New("a SAML provider takes no OIDC or LDAP settings")
		}
	}
	return nil
}

func (p *Provider) validateOIDC() error {
	p.Issuer = strings.TrimRight(strings.TrimSpace(p.Issuer), "/")
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("issuer must be a URL such as https://example.okta.com/oauth2/default")
	}
	if u.Scheme != "https" && !localHost(u.Hostname()) {
		return errors.New("issuer must use https (http is allowed for localhost only)")
	}
	if strings.Contains(p.Issuer, "/.well-known/") {
		return errors.New("issuer is the base URL, without /.well-known/openid-configuration")
	}
	p.ClientID = strings.TrimSpace(p.ClientID)
	if p.ClientID == "" {
		return errors.New("client id is required")
	}
	if !slices.Contains(p.Scopes, "openid") {
		p.Scopes = append([]string{"openid"}, p.Scopes...)
	}
	for _, c := range []*string{&p.UsernameClaim, &p.NameClaim, &p.EmailClaim, &p.GroupsClaim} {
		*c = strings.TrimSpace(*c)
	}
	if p.UsernameClaim == "" {
		return errors.New("the username claim is required (preferred_username, email or upn)")
	}
	for _, f := range []string{p.URL, p.BindDN, p.BindPassword, p.BaseDN, p.UserFilter, p.UserDNTemplate, p.IdPEntityID, p.IdPSSOURL, p.IdPCertPEM, p.IdPMetadata, p.IdPMetadataURL} {
		if f != "" {
			return errors.New("an OIDC provider takes no LDAP or SAML settings")
		}
	}
	return nil
}

func (p *Provider) validateLDAP() error {
	p.URL = strings.TrimSpace(p.URL)
	u, err := url.Parse(p.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return errors.New("url must be ldap://host[:389] or ldaps://host[:636]")
	}
	if u.Scheme == "ldaps" && p.StartTLS {
		return errors.New("StartTLS is for ldap:// URLs; ldaps:// is TLS from the start")
	}
	if u.Scheme == "ldap" && !p.StartTLS && !localHost(u.Hostname()) {
		return errors.New("ldap:// without StartTLS sends passwords in the clear; turn StartTLS on or use ldaps:// (plain ldap:// is allowed for localhost only)")
	}
	if p.CAPEM = strings.TrimSpace(p.CAPEM); p.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(p.CAPEM)) {
			return errors.New("ca_pem holds no PEM certificate")
		}
	}
	for _, f := range []*string{&p.BindDN, &p.BaseDN, &p.UserFilter, &p.UserDNTemplate, &p.UsernameAttr, &p.DisplayAttr, &p.EmailAttr, &p.GroupAttr, &p.GroupBaseDN, &p.GroupFilter, &p.GroupNameAttr} {
		*f = strings.TrimSpace(*f)
	}
	if p.BindDN != "" {
		if p.BaseDN == "" {
			return errors.New("base_dn is required with a service account: where the users are searched")
		}
		if !strings.Contains(p.UserFilter, "{username}") {
			return errors.New("user_filter must contain {username}, such as (uid={username})")
		}
	} else {
		if !strings.Contains(p.UserDNTemplate, "{username}") {
			return errors.New("without a service account (bind_dn), user_dn_template must contain {username}, such as uid={username},ou=people,dc=example,dc=com")
		}
	}
	if p.GroupFilter != "" && !strings.Contains(p.GroupFilter, "{dn}") && !strings.Contains(p.GroupFilter, "{username}") {
		return errors.New("group_filter must contain {dn} or {username}")
	}
	if p.GroupFilter != "" && p.GroupBaseDN == "" && p.BaseDN == "" {
		return errors.New("group_filter needs group_base_dn (or base_dn) to search under")
	}
	if p.UsernameAttr == "" {
		return errors.New("username_attr is required: the attribute the account is named after")
	}
	for _, f := range []string{p.Issuer, p.ClientID, p.ClientSecret, p.IdPEntityID, p.IdPSSOURL, p.IdPCertPEM, p.IdPMetadata, p.IdPMetadataURL} {
		if f != "" {
			return errors.New("an LDAP provider takes no OIDC or SAML settings")
		}
	}
	return nil
}

func localHost(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}

// Settings is sso.json: the providers and the engine's public URL.
type Settings struct {
	Providers []Provider `json:"providers"`
	// PublicURL is how browsers reach the engine, for the OIDC redirect
	// URL (<public URL>/api/auth/oidc/<id>/callback). Empty means the
	// URL the request came in on.
	PublicURL string `json:"public_url,omitempty"`
	// TrustedProxies are the addresses and networks whose
	// X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host the engine
	// believes (proxies.go). Empty means none.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
}

// Errors of the store.
var (
	ErrNotFound = errors.New("no such provider")
	ErrDisabled = errors.New("the provider is turned off")
)

// Store keeps sso.json in the data directory, mode 0600 like the other
// auth files, since it holds the client secret and the bind password.
type Store struct {
	st  state.Store
	key secrets.Key
	mu  sync.Mutex
	set Settings
	Now func() time.Time

	nets    []*net.IPNet // set.TrustedProxies parsed, for netsFor
	netsFor []string
}

// Open loads the store, creating nothing until the first write. The
// secrets in the file are decrypted with key as they are read and
// encrypted with it as they are written; a file written before the key
// existed is re-saved encrypted at once. A nil key keeps them in the
// clear, and refuses a file that holds encrypted ones.
func Open(dir string, key secrets.Key) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, err
	}
	return OpenStore(st, key)
}

// ssoDoc is the document.
const ssoDoc = "sso.json"

// OpenStore is Open on the documents in st.
func OpenStore(st state.Store, key secrets.Key) (*Store, error) {
	s := &Store{st: st, key: key, Now: time.Now}
	data, _, err := st.Read(ssoDoc)
	if errors.Is(err, state.ErrNotFound) || err == nil && len(data) == 0 {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := unmarshal(data, &s.set); err != nil {
		return nil, fmt.Errorf("sso.json: %w", err)
	}
	inClear, err := s.unsealAll()
	if err != nil {
		return nil, fmt.Errorf("sso.json: %w", err)
	}
	if inClear && key != nil {
		if err := s.save(); err != nil {
			return nil, fmt.Errorf("sso.json: encrypting the stored secrets: %w", err)
		}
	}
	return s, nil
}

// secretFields are a provider's secrets with the purpose each is sealed
// under.
func secretFields(p *Provider) []struct {
	value   *string
	purpose string
} {
	return []struct {
		value   *string
		purpose string
	}{{&p.ClientSecret, secrets.PurposeSSOClient}, {&p.BindPassword, secrets.PurposeSSOBind}, {&p.SPKey, secrets.PurposeSSOSPKey}, {&p.SPPrevKey, secrets.PurposeSSOSPKey}}
}

// unsealAll decrypts the secrets just read, and says whether any was
// stored in the clear.
func (s *Store) unsealAll() (inClear bool, err error) {
	for i := range s.set.Providers {
		p := &s.set.Providers[i]
		for _, f := range secretFields(p) {
			if *f.value == "" {
				continue
			}
			if !secrets.IsSealed(*f.value) {
				inClear = true
				continue
			}
			v, err := s.key.Open(f.purpose, *f.value)
			if err != nil {
				return false, fmt.Errorf("provider %s: %w", p.ID, err)
			}
			*f.value = v
		}
	}
	return inClear, nil
}

// save writes the settings with every secret encrypted (when there is a
// key); the copy in memory stays clear.
func (s *Store) save() error {
	out := s.set
	out.Providers = slices.Clone(s.set.Providers)
	for i := range out.Providers {
		p := &out.Providers[i]
		for _, f := range secretFields(p) {
			v, err := s.key.Seal(f.purpose, *f.value)
			if err != nil {
				return err
			}
			*f.value = v
		}
	}
	data, err := marshal(out)
	if err != nil {
		return err
	}
	_, err = s.st.Write(ssoDoc, data, state.Any)
	return err
}

// Providers lists every provider with its secrets, for the server's own
// use; callers that answer the API use Public.
func (s *Store) Providers() []Provider {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.set.Providers)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Enabled lists the providers that are turned on, as the sign-in screen
// shows them.
func (s *Store) Enabled() []Summary {
	var out []Summary
	for _, p := range s.Providers() {
		if p.Enabled {
			out = append(out, p.Summary())
		}
	}
	if out == nil {
		out = []Summary{}
	}
	return out
}

// Provider returns one provider with its secrets.
func (s *Store) Provider(id string) (Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.set.Providers {
		if p.ID == id {
			return p, nil
		}
	}
	return Provider{}, ErrNotFound
}

// Put creates or replaces a provider. A blank secret in the new version
// keeps the stored one, so the API can send a provider back without
// ever having seen its secret; the kind of an existing provider cannot
// change, because its accounts carry its id.
func (s *Store) Put(p Provider, by string) (Provider, error) {
	if err := p.Validate(); err != nil {
		return Provider{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, cur := range s.set.Providers {
		if cur.ID == p.ID {
			idx = i
			if cur.Kind != p.Kind {
				return Provider{}, errors.New("a provider's type cannot change; make a new provider")
			}
			if p.ClientSecret == "" {
				p.ClientSecret = cur.ClientSecret
			}
			if p.BindPassword == "" {
				p.BindPassword = cur.BindPassword
			}
			// The engine's key is never taken from a request.
			p.SPKey, p.SPCert, p.SPPrevKey, p.SPPrevCert = cur.SPKey, cur.SPCert, cur.SPPrevKey, cur.SPPrevCert
		}
	}
	if idx < 0 {
		p.SPKey, p.SPCert, p.SPPrevKey, p.SPPrevCert = "", "", "", ""
	}
	if p.NeedsSPKey() && p.SPKey == "" {
		k, c, err := newSPKey(p.ID, s.Now())
		if err != nil {
			return Provider{}, err
		}
		p.SPKey, p.SPCert = k, c
	}
	p.UpdatedAt, p.UpdatedBy = s.Now(), by
	p.ClientSecretSet, p.BindPasswordSet, p.SPKeySet = false, false, false
	prev := s.set.Providers
	next := slices.Clone(prev)
	if idx < 0 {
		next = append(next, p)
	} else {
		next[idx] = p
	}
	s.set.Providers = next
	if err := s.save(); err != nil {
		s.set.Providers = prev
		return Provider{}, err
	}
	return p, nil
}

// RenewSPKey gives a SAML provider a new key and certificate, keeping the
// current ones as the previous for decryption until the next renewal.
// The identity provider must re-read the metadata (or be given the new
// certificate) for signed requests to verify.
func (s *Store) RenewSPKey(id, by string) (Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cur := range s.set.Providers {
		if cur.ID != id {
			continue
		}
		if cur.Kind != KindSAML {
			return Provider{}, errors.New("only a SAML provider has a key of the engine's")
		}
		k, c, err := newSPKey(id, s.Now())
		if err != nil {
			return Provider{}, err
		}
		p := cur
		if p.SPKey != "" {
			p.SPPrevKey, p.SPPrevCert = p.SPKey, p.SPCert
		}
		p.SPKey, p.SPCert = k, c
		p.UpdatedAt, p.UpdatedBy = s.Now(), by
		prev := s.set.Providers
		next := slices.Clone(prev)
		next[i] = p
		s.set.Providers = next
		if err := s.save(); err != nil {
			s.set.Providers = prev
			return Provider{}, err
		}
		return p, nil
	}
	return Provider{}, ErrNotFound
}

// Delete removes a provider. Its accounts stay (and can no longer sign
// in) until an administrator deletes them.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.set.Providers
	next := slices.DeleteFunc(slices.Clone(prev), func(p Provider) bool { return p.ID == id })
	if len(next) == len(prev) {
		return ErrNotFound
	}
	s.set.Providers = next
	if err := s.save(); err != nil {
		s.set.Providers = prev
		return err
	}
	return nil
}

// PublicURL is the engine's public URL, or "".
func (s *Store) PublicURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set.PublicURL
}

// SetPublicURL stores the engine's public URL; empty goes back to the
// request's own.
func (s *Store) SetPublicURL(raw string) error {
	raw, err := cleanPublicURL(raw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.set.PublicURL
	s.set.PublicURL = raw
	if err := s.save(); err != nil {
		s.set.PublicURL = prev
		return err
	}
	return nil
}

// cleanPublicURL validates the engine's public URL; "" is allowed.
func cleanPublicURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("public_url must be https://host[:port][/path], with no query")
	}
	if u.Scheme == "http" && !localHost(u.Hostname()) {
		return "", errors.New("public_url must use https (http is allowed for localhost only)")
	}
	return raw, nil
}

// Restore replaces the providers, the public URL and the trusted proxies
// in one write, for a restore from the configuration history, which
// holds no secrets: a provider that exists keeps its client secret and
// bind password; one that comes back has neither, so it is disabled
// until an administrator sets them, and its id is returned; providers
// not in the list go.
func (s *Store) Restore(providers []Provider, publicURL string, trustedProxies []string, by string) (withoutSecrets []string, err error) {
	publicURL, err = cleanPublicURL(publicURL)
	if err != nil {
		return nil, err
	}
	trustedProxies, _, err = ParseProxies(trustedProxies)
	if err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}
	for i := range providers {
		if err := providers[i].Validate(); err != nil {
			return nil, fmt.Errorf("provider %q: %w", providers[i].ID, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := map[string]Provider{}
	for _, p := range s.set.Providers {
		cur[p.ID] = p
	}
	next := make([]Provider, 0, len(providers))
	seen := map[string]bool{}
	for _, p := range providers {
		if seen[p.ID] {
			return nil, fmt.Errorf("provider %q twice", p.ID)
		}
		seen[p.ID] = true
		if c, ok := cur[p.ID]; ok {
			if c.Kind != p.Kind {
				return nil, fmt.Errorf("provider %q: its type cannot change from %s to %s", p.ID, c.Kind, p.Kind)
			}
			p.ClientSecret, p.BindPassword = c.ClientSecret, c.BindPassword
			p.SPKey, p.SPCert, p.SPPrevKey, p.SPPrevCert = c.SPKey, c.SPCert, c.SPPrevKey, c.SPPrevCert
		} else {
			p.ClientSecret, p.BindPassword = "", ""
			p.SPKey, p.SPCert, p.SPPrevKey, p.SPPrevCert = "", "", "", ""
			if p.Enabled {
				p.Enabled = false
				withoutSecrets = append(withoutSecrets, p.ID)
			}
		}
		if p.NeedsSPKey() && p.SPKey == "" {
			k, c, err := newSPKey(p.ID, s.Now())
			if err != nil {
				return nil, err
			}
			p.SPKey, p.SPCert = k, c
		}
		p.UpdatedAt, p.UpdatedBy = s.Now(), by
		p.ClientSecretSet, p.BindPasswordSet, p.SPKeySet = false, false, false
		next = append(next, p)
	}
	sort.Slice(next, func(i, j int) bool { return next[i].ID < next[j].ID })
	prev := s.set
	s.set.Providers, s.set.PublicURL, s.set.TrustedProxies = next, publicURL, trustedProxies
	if err := s.save(); err != nil {
		s.set = prev
		return nil, err
	}
	return withoutSecrets, nil
}

// Reload reads sso.json again, after another writer put a copy back.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _, err := s.st.Read(ssoDoc)
	if errors.Is(err, state.ErrNotFound) || err == nil && len(data) == 0 {
		s.set = Settings{}
		return nil
	}
	if err != nil {
		return err
	}
	var set Settings
	if err := unmarshal(data, &set); err != nil {
		return fmt.Errorf("sso.json: %w", err)
	}
	s.set = set
	_, err = s.unsealAll()
	return err
}
