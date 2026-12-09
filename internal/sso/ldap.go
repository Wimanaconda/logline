// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/egress"
)

// LDAP and Active Directory: the engine connects (LDAPS, or LDAP with
// StartTLS), finds the user either through a service account and a
// search or by filling a DN template, binds as the user with the
// password typed on the sign-in screen, and reads the user's attributes
// and groups. The password goes to the directory and nowhere else; the
// account made here has none.

// Step is one stage of an LDAP sign-in, as the provider test reports it.
type Step struct {
	Step   string `json:"step"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// LDAPResult is what a sign-in or a test through LDAP learned.
type LDAPResult struct {
	Identity auth.SSOIdentity
	// DN is the user's distinguished name; Attributes the ones read.
	DN         string
	Attributes map[string][]string
	Steps      []Step
	Warnings   []string
}

// ok records a step that worked; note one that did not; failed records
// a failure and hands the error back, for a return.
func (r *LDAPResult) ok(step, detail string) {
	r.Steps = append(r.Steps, Step{Step: step, OK: true, Detail: detail})
}
func (r *LDAPResult) note(step string, err error) {
	r.Steps = append(r.Steps, Step{Step: step, OK: false, Detail: err.Error()})
}
func (r *LDAPResult) failed(step string, err error) error {
	r.note(step, err)
	return err
}

func tlsConfig(p Provider) (*tls.Config, error) {
	u, err := url.Parse(p.URL)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: p.InsecureSkipVerify} // #nosec G402 -- only when an administrator turns verification off for a lab directory
	if p.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(p.CAPEM)) {
			return nil, errors.New("ca_pem holds no PEM certificate")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// expand fills {username} and {dn} in a filter or a template. The
// username is escaped for the place it goes: filter syntax in a filter,
// DN syntax in a DN template.
func expand(s, username, dn string, filter bool) string {
	if filter {
		return strings.NewReplacer("{username}", ldap.EscapeFilter(username), "{dn}", ldap.EscapeFilter(dn)).Replace(s)
	}
	return strings.NewReplacer("{username}", ldap.EscapeDN(username), "{dn}", dn).Replace(s)
}

// connect dials the directory and upgrades to TLS when asked.
func connect(ctx context.Context, p Provider, res *LDAPResult) (*ldap.Conn, error) {
	tc, err := tlsConfig(p)
	if err != nil {
		return nil, res.failed("tls", err)
	}
	if u, perr := url.Parse(p.URL); perr == nil && u.Hostname() != "" {
		if err := egress.Check(egress.PurposeLDAP, u.Host); err != nil {
			return nil, res.failed("connect", err)
		}
	}
	dialer := &net.Dialer{Timeout: p.Timeout()}
	conn, err := ldap.DialURL(p.URL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, res.failed("connect", err)
	}
	conn.SetTimeout(p.Timeout())
	res.ok("connect", "connected to "+p.URL)
	if p.StartTLS {
		if err := conn.StartTLS(tc); err != nil {
			conn.Close()
			return nil, res.failed("start_tls", err)
		}
		res.ok("start_tls", "TLS established")
	}
	return conn, nil
}

// Authenticate signs username in through p. A wrong password, an
// unknown user and a user matched more than once all answer
// auth.ErrBadCredentials, so the sign-in screen says the same thing for
// each; the steps say which it was for the audit log and the test.
func Authenticate(ctx context.Context, p Provider, username, password string) (LDAPResult, error) {
	res := LDAPResult{Attributes: map[string][]string{}}
	username = strings.TrimSpace(username)
	// An LDAP bind with an empty password is an anonymous bind, which
	// succeeds: it must never count as a sign-in.
	if username == "" || password == "" {
		return res, auth.ErrBadCredentials
	}
	if strings.ContainsAny(username, "\x00\r\n") {
		return res, auth.ErrBadCredentials
	}
	conn, err := connect(ctx, p, &res)
	if err != nil {
		return res, err
	}
	defer conn.Close()

	attrs := []string{p.UsernameAttr}
	for _, a := range []string{p.DisplayAttr, p.EmailAttr, p.GroupAttr} {
		if a != "" && !slices.Contains(attrs, a) {
			attrs = append(attrs, a)
		}
	}
	var entry *ldap.Entry
	if p.BindDN != "" {
		if err := conn.Bind(p.BindDN, p.BindPassword); err != nil {
			return res, res.failed("service_bind", fmt.Errorf("binding as %s: %w", p.BindDN, err))
		}
		res.ok("service_bind", "bound as "+p.BindDN)
		filter := expand(p.UserFilter, username, "", true)
		sr, err := conn.Search(ldap.NewSearchRequest(p.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false, filter, attrs, nil))
		if err != nil {
			return res, res.failed("user_search", fmt.Errorf("searching %s with %s: %w", p.BaseDN, filter, err))
		}
		switch len(sr.Entries) {
		case 0:
			res.note("user_search", errors.New("no entry matches "+filter+" under "+p.BaseDN))
			return res, auth.ErrBadCredentials
		case 1:
			entry = sr.Entries[0]
			res.ok("user_search", "found "+entry.DN)
		default:
			res.note("user_search", errors.New("more than one entry matches "+filter))
			return res, auth.ErrBadCredentials
		}
		if err := conn.Bind(entry.DN, password); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				res.note("user_bind", errors.New("the directory refused the password"))
				return res, auth.ErrBadCredentials
			}
			return res, res.failed("user_bind", fmt.Errorf("binding as %s: %w", entry.DN, err))
		}
		res.ok("user_bind", "bound as "+entry.DN)
	} else {
		dn := expand(p.UserDNTemplate, username, "", false)
		if err := conn.Bind(dn, password); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				res.note("user_bind", errors.New("the directory refused the password for "+dn))
				return res, auth.ErrBadCredentials
			}
			return res, res.failed("user_bind", fmt.Errorf("binding as %s: %w", dn, err))
		}
		res.ok("user_bind", "bound as "+dn)
		// The user's own entry, read as the user; a directory that
		// hides it leaves the identity with the typed name.
		sr, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", attrs, nil))
		if err != nil || len(sr.Entries) == 0 {
			detail := "the entry could not be read as the user; the typed name is used"
			if err != nil {
				detail += ": " + err.Error()
			}
			res.Warnings = append(res.Warnings, detail)
			res.ok("user_read", detail)
			entry = &ldap.Entry{DN: dn}
		} else {
			entry = sr.Entries[0]
			res.ok("user_read", "read "+entry.DN)
		}
	}
	res.DN = entry.DN
	for _, a := range entry.Attributes {
		res.Attributes[a.Name] = a.Values
	}
	id := auth.SSOIdentity{Provider: p.ID, Subject: entry.DN, Username: username, DisplayName: entry.GetAttributeValue(p.DisplayAttr), Email: entry.GetAttributeValue(p.EmailAttr)}
	if v := entry.GetAttributeValue(p.UsernameAttr); v != "" {
		id.Username = v
	}
	// Groups: the user's memberOf (or the like), and the groups a search
	// finds; each is known by its name attribute and by its DN.
	seen := map[string]bool{}
	add := func(names ...string) {
		for _, n := range names {
			n = strings.TrimSpace(n)
			if n != "" && !seen[strings.ToLower(n)] {
				seen[strings.ToLower(n)] = true
				id.Groups = append(id.Groups, n)
			}
		}
	}
	if p.GroupAttr != "" {
		for _, dn := range entry.GetAttributeValues(p.GroupAttr) {
			add(dn, firstRDN(dn))
		}
	}
	if p.GroupFilter != "" {
		base := p.GroupBaseDN
		if base == "" {
			base = p.BaseDN
		}
		// The groups are read as the service account when there is one:
		// the user's own bind proved the password, and a directory often
		// lets a user see little beyond its own entry.
		if p.BindDN != "" {
			if err := conn.Bind(p.BindDN, p.BindPassword); err != nil {
				return res, res.failed("service_rebind", fmt.Errorf("binding again as %s: %w", p.BindDN, err))
			}
		}
		filter := expand(p.GroupFilter, username, entry.DN, true)
		gattrs := []string{p.GroupNameAttr}
		sr, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, gattrs, nil))
		if err != nil {
			// Without a service account the search ran as the user, and
			// may be refused; the sign-in goes on with what memberOf said.
			res.Warnings = append(res.Warnings, "the group search failed: "+err.Error())
			res.note("group_search", err)
		} else {
			for _, g := range sr.Entries {
				add(g.DN, g.GetAttributeValue(p.GroupNameAttr))
			}
			res.ok("group_search", fmt.Sprintf("%d group(s) list the user under %s", len(sr.Entries), base))
		}
	}
	slices.Sort(id.Groups)
	res.Identity = id
	res.ok("identity", fmt.Sprintf("username %s, %d group name(s)", id.Username, len(id.Groups)))
	return res, nil
}

// firstRDN is the value of a DN's first component: the cn of
// cn=Admins,ou=groups,dc=example,dc=com. "" when the DN does not parse.
func firstRDN(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 || len(parsed.RDNs[0].Attributes) == 0 {
		return ""
	}
	return parsed.RDNs[0].Attributes[0].Value
}

// Probe connects and binds the service account (or only connects, for a
// provider that binds as the user) without signing anyone in: the test
// without credentials.
func Probe(ctx context.Context, p Provider) LDAPResult {
	res := LDAPResult{Attributes: map[string][]string{}}
	conn, err := connect(ctx, p, &res)
	if err != nil {
		return res
	}
	defer conn.Close()
	if p.BindDN == "" {
		res.ok("service_bind", "no service account: the engine binds as the user with the DN template "+p.UserDNTemplate)
		return res
	}
	if err := conn.Bind(p.BindDN, p.BindPassword); err != nil {
		res.note("service_bind", fmt.Errorf("binding as %s: %w", p.BindDN, err))
		return res
	}
	res.ok("service_bind", "bound as "+p.BindDN)
	sr, err := conn.Search(ldap.NewSearchRequest(p.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"1.1"}, nil))
	if err != nil {
		res.note("base_dn", fmt.Errorf("reading %s: %w", p.BaseDN, err))
		return res
	}
	res.ok("base_dn", fmt.Sprintf("%s exists (%d entry)", p.BaseDN, len(sr.Entries)))
	return res
}
