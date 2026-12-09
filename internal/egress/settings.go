// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Wimanaconda/logline/internal/secrets"
)

// File is the setting's document in the state store: one for the
// cluster (D-PX-1), group-readable so the CLI reads it too.
const File = "egress.json"

// The modes.
const (
	// ModeEnvironment is the default: each process's HTTPS_PROXY,
	// HTTP_PROXY and NO_PROXY, as before the setting existed.
	ModeEnvironment = "environment"
	// ModeManual sends through the proxy the setting names.
	ModeManual = "manual"
	// ModeOff connects directly, even when the environment names a proxy.
	ModeOff = "off"
)

// Modes lists the modes in the order the page shows them.
var Modes = []string{ModeEnvironment, ModeManual, ModeOff}

// Limits of the trusted CA bundle.
const (
	MaxCAs        = 64
	MaxBundleSize = 256 << 10
)

// Proxy is the proxy part of the setting.
type Proxy struct {
	Mode string `json:"mode"`
	// URL is http://, https:// (TLS to the proxy) or socks5://, with no
	// credentials in it: they have fields of their own.
	URL      string `json:"url,omitempty"`
	Username string `json:"username,omitempty"`
	// Password is sealed with the master key in the document and never
	// answered, logged or kept in the history.
	Password string   `json:"password,omitempty"`
	NoProxy  []string `json:"no_proxy,omitempty"`
}

// Settings is egress.json.
type Settings struct {
	Proxy Proxy `json:"proxy"`
	// CABundle is PEM: certificates added to the system's roots for every
	// outbound TLS connection, in every mode.
	CABundle string `json:"ca_bundle,omitempty"`
	// Allow is the outbound allow-list (allow.go); its zero value is off.
	Allow Allow `json:"allow,omitzero"`
	// Policy is the outbound address policy (policy.go); its zero value
	// is the default: private addresses in monitor, no internal service.
	Policy    Policy    `json:"policy,omitzero"`
	Updated   time.Time `json:"updated,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// MigrationsFile records the one-time changes upgrades made to the
// setting (MigrationLoopbackKept), so each is made once. It is a
// document of its own, so a host with nothing to change keeps no
// egress.json, and a restore of the setting from the history leaves the
// record; no release before 1.6.0 reads or writes either.
const MigrationsFile = "egress-migrations.json"

// migrationsDoc is MigrationsFile.
type migrationsDoc struct {
	Migrations []string `json:"migrations"`
}

// Validate normalizes the settings and refuses what cannot work: an
// unknown mode, a manual mode without a usable URL, credentials in the
// URL, a password without a user name, an unreadable no_proxy entry, a
// bundle that is not CA certificates or holds an expired one, an
// allow-list entry that is not a host, *.suffix, address or CIDR.
func (s *Settings) Validate(now time.Time) error {
	if err := s.Allow.Validate(); err != nil {
		return err
	}
	if err := s.Policy.Validate(); err != nil {
		return err
	}
	p := &s.Proxy
	p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	if p.Mode == "" {
		p.Mode = ModeEnvironment
	}
	switch p.Mode {
	case ModeEnvironment, ModeManual, ModeOff:
	default:
		return fmt.Errorf("the mode is %s", strings.Join(Modes, ", "))
	}
	p.URL = strings.TrimSpace(p.URL)
	p.Username = strings.TrimSpace(p.Username)
	if p.URL != "" {
		u, err := ParseProxyURL(p.URL)
		if err != nil {
			return err
		}
		p.URL = u.String()
	}
	if p.Mode == ModeManual && p.URL == "" {
		return errors.New("the manual mode needs the proxy's URL")
	}
	if p.Password != "" && p.Username == "" {
		return errors.New("a proxy password needs a user name")
	}
	if strings.ContainsAny(p.Username, ":\r\n") {
		return errors.New("the proxy user name holds a colon or a line break")
	}
	_, norm, err := parseNoProxy(p.NoProxy, true)
	if err != nil {
		return err
	}
	p.NoProxy = norm
	if strings.TrimSpace(s.CABundle) == "" {
		s.CABundle = ""
		return nil
	}
	certs, err := ParseBundle(s.CABundle, now)
	if err != nil {
		return err
	}
	s.CABundle = EncodeBundle(certs)
	return nil
}

// ParseProxyURL reads a proxy's URL: http, https or socks5 (D-PX-6),
// a host and an optional port, nothing else. A URL without a scheme is
// taken as http, as the environment's are.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("the proxy URL does not parse")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("the proxy URL's scheme is %q: http, https or socks5", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("the proxy URL holds credentials: put the user name and password in their own fields")
	}
	if u.Hostname() == "" {
		return nil, errors.New("the proxy URL names no host")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the proxy URL is a scheme, a host and a port, nothing more")
	}
	u.Path = ""
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

// ParseBundle reads PEM certificates: at most MaxCAs and MaxBundleSize,
// each a CA certificate that has not expired; a repeat is dropped.
func ParseBundle(bundle string, now time.Time) ([]*x509.Certificate, error) {
	if len(bundle) > MaxBundleSize {
		return nil, fmt.Errorf("the trusted CA bundle is over %d KiB", MaxBundleSize>>10)
	}
	rest := []byte(bundle)
	var out []*x509.Certificate
	seen := map[[32]byte]bool{}
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the trusted CA bundle holds a %s block; only certificates belong in it", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate in the bundle does not parse: %v", err)
		}
		name := certName(c.Subject.CommonName, c.Subject.String())
		if !isCA(c) {
			return nil, fmt.Errorf("%s is not a CA certificate; add the root (or intermediate) CA that issues the certificates, not a server's own", name)
		}
		if now.After(c.NotAfter) {
			return nil, fmt.Errorf("%s expired on %s", name, c.NotAfter.UTC().Format("2006-01-02"))
		}
		sum := sha256.Sum256(c.Raw)
		if seen[sum] {
			continue
		}
		seen[sum] = true
		out = append(out, c)
		if len(out) > MaxCAs {
			return nil, fmt.Errorf("the trusted CA bundle holds more than %d certificates", MaxCAs)
		}
	}
	if len(bytes.TrimSpace(rest)) > 0 && len(out) == 0 {
		return nil, errors.New("the trusted CA bundle is not PEM: paste the -----BEGIN CERTIFICATE----- blocks")
	}
	if len(out) == 0 {
		return nil, errors.New("the trusted CA bundle holds no certificate")
	}
	return out, nil
}

// isCA says c may issue certificates: a CA by its basic constraints,
// or a self-signed certificate of the first version, which has none.
func isCA(c *x509.Certificate) bool {
	if c.BasicConstraintsValid {
		return c.IsCA
	}
	return c.Version < 3 && bytes.Equal(c.RawSubject, c.RawIssuer)
}

// EncodeBundle writes certificates back as PEM, one after another.
func EncodeBundle(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})) // #nosec G104 -- a strings.Builder does not fail
	}
	return b.String()
}

func certName(cn, full string) string {
	if cn != "" {
		return cn
	}
	return full
}

// CA describes one certificate of the bundle.
type CA struct {
	Subject  string    `json:"subject"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after"`
	SHA256   string    `json:"sha256"`
	// InSystem says the system's store already trusts it.
	InSystem bool `json:"in_system"`
	// ExpiresSoon is within 30 days of NotAfter.
	ExpiresSoon bool `json:"expires_soon,omitempty"`
	Expired     bool `json:"expired,omitempty"`
	// PEM is the certificate itself, so the page can drop one and send
	// the rest back.
	PEM string `json:"pem"`
}

// Fingerprint is a certificate's SHA-256, in lower-case hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// DescribeBundle lists the bundle's certificates. It reads leniently:
// an expired one is listed, marked, rather than refused.
func DescribeBundle(bundle string, now time.Time) []CA {
	out := []CA{}
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			continue
		}
		out = append(out, CA{
			Subject:     certName(c.Subject.CommonName, c.Subject.String()),
			Issuer:      certName(c.Issuer.CommonName, c.Issuer.String()),
			NotAfter:    c.NotAfter.UTC(),
			SHA256:      Fingerprint(c),
			InSystem:    systemTrusts(c),
			Expired:     now.After(c.NotAfter),
			ExpiresSoon: !now.After(c.NotAfter) && c.NotAfter.Sub(now) < 30*24*time.Hour,
			PEM:         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
		})
	}
	return out
}

// systemTrusts says the system's roots verify c on its own.
func systemTrusts(c *x509.Certificate) bool {
	_, err := c.Verify(x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// RemoveCA drops the certificate with a SHA-256 from a bundle; ok is
// false when none has it.
func RemoveCA(bundle, sha string) (string, bool) {
	sha = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(sha), ":", ""))
	var keep []*x509.Certificate
	found := false
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			continue
		}
		if Fingerprint(c) == sha {
			found = true
			continue
		}
		keep = append(keep, c)
	}
	return EncodeBundle(keep), found
}

// View is what the API answers: the setting without the password.
type View struct {
	Mode        string    `json:"mode"`
	URL         string    `json:"url,omitempty"`
	Username    string    `json:"username,omitempty"`
	PasswordSet bool      `json:"password_set"`
	NoProxy     []string  `json:"no_proxy"`
	CABundle    string    `json:"ca_bundle,omitempty"`
	CAs         []CA      `json:"cas"`
	Allow       Allow     `json:"allow"`
	Policy      Policy    `json:"policy"`
	Updated     time.Time `json:"updated,omitempty"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	Version     string    `json:"version"`
}

// ViewOf is s without its password.
func ViewOf(s Settings, version string, now time.Time) View {
	np := s.Proxy.NoProxy
	if np == nil {
		np = []string{}
	}
	mode := s.Proxy.Mode
	if mode == "" {
		mode = ModeEnvironment
	}
	allow := s.Allow
	if allow.Mode == "" {
		allow.Mode = AllowOff
	}
	if allow.Hosts == nil {
		allow.Hosts = []AllowEntry{}
	}
	pol := s.Policy
	pol.Private = pol.PrivateMode()
	if pol.Internal == nil {
		pol.Internal = []AllowEntry{}
	}
	return View{Mode: mode, URL: s.Proxy.URL, Username: s.Proxy.Username, PasswordSet: s.Proxy.Password != "", NoProxy: np,
		CABundle: s.CABundle, CAs: DescribeBundle(s.CABundle, now), Allow: allow, Policy: pol, Updated: s.Updated, UpdatedBy: s.UpdatedBy, Version: version}
}

// Public is s as the configuration history and the audit keep it: no
// password, and the bundle by its certificates' fingerprints.
func Public(s Settings) map[string]any {
	out := map[string]any{"mode": s.Proxy.Mode}
	if s.Proxy.URL != "" {
		out["url"] = s.Proxy.URL
	}
	if s.Proxy.Username != "" {
		out["username"] = s.Proxy.Username
	}
	if len(s.Proxy.NoProxy) > 0 {
		out["no_proxy"] = s.Proxy.NoProxy
	}
	var shas []string
	for _, c := range DescribeBundle(s.CABundle, time.Now()) {
		shas = append(shas, c.SHA256)
	}
	if len(shas) > 0 {
		out["ca_sha256"] = shas
	}
	if (s.Allow.Mode != "" && s.Allow.Mode != AllowOff) || len(s.Allow.Hosts) > 0 {
		hosts := make([]string, 0, len(s.Allow.Hosts))
		for _, e := range s.Allow.Hosts {
			hosts = append(hosts, e.Match)
		}
		out["allow"] = map[string]any{"mode": s.Allow.Mode, "hosts": hosts}
	}
	if s.Policy.Private != "" || len(s.Policy.Internal) > 0 {
		internal := make([]string, 0, len(s.Policy.Internal))
		for _, e := range s.Policy.Internal {
			internal = append(internal, e.Match)
		}
		pol := map[string]any{"private": s.Policy.PrivateMode(), "internal": internal}
		if len(s.Policy.Kept) > 0 {
			pol["kept"] = s.Policy.Kept
		}
		out["policy"] = pol
	}
	return out
}

// Store keeps the setting in the state store, the password sealed with
// the master key under secrets.PurposeEgressProxy.
type Store struct {
	st  Docs
	key secrets.Key
	mu  sync.Mutex
	Now func() time.Time
}

// Docs is the part of the state store (internal/state) the setting
// needs; a state.Store is one. The package does not import the state
// store, which reaches ClickHouse through a client that uses Direct.
type Docs interface {
	Read(name string) ([]byte, string, error)
	Stat(name string) (string, error)
	Write(name string, data []byte, expect string) (string, error)
}

// Versions a write expects, as the state store spells them.
const (
	VersionAbsent = ""
	VersionAny    = "*"
)

// OpenStore is the setting on st; nothing is written until a change.
func OpenStore(st Docs, key secrets.Key) *Store {
	return &Store{st: st, key: key, Now: time.Now}
}

// ErrPassword says the stored password could not be opened (no key in
// this process, or another key's); the settings came back without it.
var ErrPassword = errors.New("the proxy password could not be decrypted")

// Load reads the setting and its version (VersionAbsent when none is
// stored, which is the environment mode). The password comes back in
// the clear; when it cannot be opened the rest comes back with
// ErrPassword.
func (s *Store) Load() (Settings, string, error) {
	var out Settings
	v, err := s.read(&out)
	if err != nil {
		return Settings{Proxy: Proxy{Mode: ModeEnvironment}}, "", fmt.Errorf("%s: %w", File, err)
	}
	if out.Proxy.Mode == "" {
		out.Proxy.Mode = ModeEnvironment
	}
	if out.Proxy.Password != "" && secrets.IsSealed(out.Proxy.Password) {
		plain, oerr := s.key.Open(secrets.PurposeEgressProxy, out.Proxy.Password)
		if oerr != nil {
			out.Proxy.Password = ""
			return out, v, fmt.Errorf("%w: %v", ErrPassword, oerr)
		}
		out.Proxy.Password = plain
	}
	return out, v, nil
}

// Version is the document's version, "" when there is none; cheap, so
// the users of the setting poll it.
func (s *Store) Version() string {
	v, err := s.st.Stat(File)
	if err != nil {
		return ""
	}
	return v
}

// Change is a write of the whole setting. Password nil keeps the
// stored one, "" clears it; Allow nil keeps the stored allow-list
// (whatever Settings.Allow holds), and its empty mode is resolved by
// ResolveAllow; Version is the one read (VersionAbsent for none,
// VersionAny to skip the check).
type Change struct {
	Settings Settings
	Password *string
	Allow    *Allow
	// Policy nil keeps the stored address policy.
	Policy  *Policy
	Version string
}

// Set validates and writes a change; it returns the setting as stored
// (with the password) and its new version. A stored password whose
// user name changes is dropped unless a new one comes with it.
func (s *Store) Set(c Change, by string) (Settings, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	next := c.Settings
	cur, _, lerr := s.Load()
	switch {
	case c.Password != nil:
		next.Proxy.Password = *c.Password
	case lerr != nil && errors.Is(lerr, ErrPassword):
		return Settings{}, "", fmt.Errorf("%w; give the password again", lerr)
	case next.Proxy.Username != "" && strings.EqualFold(strings.TrimSpace(next.Proxy.Username), cur.Proxy.Username):
		next.Proxy.Password = cur.Proxy.Password
	default:
		next.Proxy.Password = ""
	}
	if c.Allow == nil && lerr != nil && !errors.Is(lerr, ErrPassword) {
		// Keeping a list that could not be read would drop it.
		return Settings{}, "", lerr
	}
	next.Allow = cur.Allow
	if c.Allow != nil {
		next.Allow = ResolveAllow(cur.Allow, *c.Allow)
	}
	next.Policy = cur.Policy
	if c.Policy != nil {
		next.Policy = *c.Policy
		next.Policy.Kept = keptOf(cur.Policy.Kept, c.Policy.Kept)
	}
	if err := next.Validate(now); err != nil {
		return Settings{}, "", err
	}
	next.Updated, next.UpdatedBy = now.UTC().Truncate(time.Millisecond), by
	v, err := s.write(next, c.Version)
	if err != nil {
		return Settings{}, "", err
	}
	return next, v, nil
}

// Restore puts a setting from the configuration history back. The
// history never holds the password: the stored one is kept when the
// URL and user name match, and withoutPassword says when it could not
// be.
func (s *Store) Restore(in Settings, by string) (withoutPassword bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	cur, _, lerr := s.Load()
	in.Proxy.Password = ""
	if in.Proxy.Username != "" {
		if lerr == nil && cur.Proxy.Password != "" && cur.Proxy.Username == in.Proxy.Username && cur.Proxy.URL == in.Proxy.URL {
			in.Proxy.Password = cur.Proxy.Password
		} else {
			withoutPassword = true
		}
	}
	// A restored bundle may hold a certificate that has expired since;
	// it is kept, as the history had it, and doctor warns about it.
	bundle := in.CABundle
	in.CABundle = ""
	if err := in.Validate(now); err != nil {
		return false, err
	}
	in.CABundle = bundle
	in.Updated, in.UpdatedBy = now.UTC().Truncate(time.Millisecond), by
	if _, err := s.write(in, VersionAny); err != nil {
		return false, err
	}
	return withoutPassword, nil
}

// migrations reads MigrationsFile and its version.
func (s *Store) migrations() (migrationsDoc, string, error) {
	var d migrationsDoc
	v, err := s.st.Stat(MigrationsFile)
	if err != nil || v == "" {
		return d, VersionAbsent, err
	}
	data, v, err := s.st.Read(MigrationsFile)
	if err != nil {
		return d, "", err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &d); err != nil {
			return d, "", fmt.Errorf("%s: not valid JSON: %w", MigrationsFile, err)
		}
	}
	return d, v, nil
}

// Migrated says the one-time change name was made.
func (s *Store) Migrated(name string) (bool, error) {
	d, _, err := s.migrations()
	return slices.Contains(d.Migrations, name), err
}

// Migrate makes the one-time change name once: it adds entries to the
// internal services, marked kept (an entry already there is left as it
// is), then records name in MigrationsFile. Both are written at the
// version read, so another engine making it at the same time gets
// state.ErrConflict, and a start that stops between the two makes it
// again without adding an entry twice. It answers the entries it added,
// and done false when the change was made before. The rest of the
// setting is written back as it was read, and egress.json not at all
// when nothing is added; a password that could not be opened stops it,
// since writing would drop the password.
func (s *Store) Migrate(name string, entries []AllowEntry, by string) (added []string, done bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	md, mv, err := s.migrations()
	if err != nil {
		return nil, false, err
	}
	if slices.Contains(md.Migrations, name) {
		return nil, false, nil
	}
	if len(entries) > 0 {
		if added, err = s.keep(entries, by); err != nil {
			return nil, false, err
		}
	}
	md.Migrations = append(md.Migrations, name)
	b, err := json.MarshalIndent(md, "", "  ")
	if err != nil {
		return nil, false, err
	}
	if _, err := s.st.Write(MigrationsFile, append(b, '\n'), mv); err != nil {
		return nil, false, err
	}
	return added, true, nil
}

// keep adds entries to the internal services, marked kept, and answers
// the ones it added. Lock held.
func (s *Store) keep(entries []AllowEntry, by string) (added []string, err error) {
	cur, v, lerr := s.Load()
	if lerr != nil {
		return nil, lerr
	}
	next := cur
	next.Policy.Internal = slices.Clone(cur.Policy.Internal)
	next.Policy.Kept = slices.Clone(cur.Policy.Kept)
	have := map[string]bool{}
	for _, e := range next.Policy.Internal {
		if m, err := normalizeInternalMatch(e.Match); err == nil {
			have[m] = true
		}
	}
	for _, e := range entries {
		m, err := normalizeInternalMatch(e.Match)
		if err != nil || have[m] {
			continue
		}
		if len(next.Policy.Internal) >= MaxInternal {
			break // the list is full: what is left stays refused, and Health names it
		}
		note := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, e.Note)
		if len(note) > MaxAllowNote {
			note = strings.ToValidUTF8(note[:MaxAllowNote], "")
		}
		have[m] = true
		next.Policy.Internal = append(next.Policy.Internal, AllowEntry{Match: m, Note: note})
		next.Policy.Kept = append(next.Policy.Kept, m)
		added = append(added, m)
	}
	if len(added) == 0 {
		return nil, nil
	}
	if err := next.Policy.Validate(); err != nil {
		return nil, err
	}
	next.Updated, next.UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
	if _, err := s.write(next, v); err != nil {
		return nil, err
	}
	return added, nil
}

func (s *Store) write(in Settings, expect string) (string, error) {
	if in.Proxy.Password != "" && s.key != nil {
		sealed, err := s.key.Seal(secrets.PurposeEgressProxy, in.Proxy.Password)
		if err != nil {
			return "", err
		}
		in.Proxy.Password = sealed
	}
	b, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return "", err
	}
	return s.st.Write(File, append(b, '\n'), expect)
}

// read decodes the document; none, or an empty one, is the default.
func (s *Store) read(out *Settings) (string, error) {
	v, err := s.st.Stat(File)
	if err != nil || v == "" {
		return VersionAbsent, err
	}
	data, v, err := s.st.Read(File)
	if err != nil {
		if again, serr := s.st.Stat(File); serr == nil && again == "" {
			return VersionAbsent, nil // removed between the two calls
		}
		return "", err
	}
	if len(data) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return "", fmt.Errorf("not valid JSON: %w", err)
	}
	return v, nil
}
