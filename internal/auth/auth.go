// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package auth is authentication and access: local users with argon2id
// passwords, accounts provisioned by SSO sign-in (sso.go), cookie
// sessions, API tokens, login lockout, roles (rbac.go) and the audit log.
// The state is documents in a state.Store: users.json, tokens.json,
// roles.json and one sessions/<hash>.json per login, which on one host
// are the files of those names in the data directory and on more than
// one engine a table in ClickHouse; the interface is what the server
// and CLI program against.
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// Role names a role: one of the built-ins below or a custom one an admin
// defined. What a role may do is in rbac.go.
type Role string

const (
	RoleAdmin    Role = "admin"
	RolePower    Role = "power"
	RoleUser     Role = "user"
	RoleReadOnly Role = "readonly"
)

// Roles lists the built-in roles in descending capability.
var Roles = []Role{RoleAdmin, RolePower, RoleUser, RoleReadOnly}

// User is a local account.
type User struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Role        Role   `json:"role"`
	// Indexes is the account's own list of the indexes it may search,
	// used instead of its role's; nil means the role's.
	Indexes []string `json:"indexes,omitzero"`
	// SearchLimits are the account's own, each set one winning over its
	// roles' (D135-4); nil means its roles' throughout.
	SearchLimits *SearchLimits `json:"search_limits,omitempty"`
	// Provider is the SSO provider the account signs in through (its id
	// in sso.json); "" is a local account with a password. Subject is
	// the provider's stable id for the account: the OIDC sub, the LDAP
	// DN. The pair is how a sign-in finds its account again.
	Provider string `json:"provider,omitempty"`
	Subject  string `json:"subject,omitempty"`
	// Roles are every role the account's directory groups mapped to at
	// its last sign-in (SSO accounts only; Role is the first of them and
	// the access is their union). Groups are the groups seen then, for
	// the Users page and the audit log.
	Roles  []Role   `json:"roles,omitempty"`
	Groups []string `json:"groups,omitempty"`
	// Links are the SSO identities a local account also signs in with
	// (D131-1): each made by the account itself, signed in, proving the
	// identity at the provider. A linked sign-in keeps the account's own
	// role (D131-2).
	Links        []SSOLink `json:"links,omitempty"`
	Email        string    `json:"email,omitempty"`
	PasswordHash string    `json:"password_hash,omitempty"`
	MustChange   bool      `json:"must_change_password,omitempty"`
	Disabled     bool      `json:"disabled,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	LastLogin    time.Time `json:"last_login,omitempty"`
}

// Public strips what must never leave the server.
func (u User) Public() User {
	u.PasswordHash = ""
	return u
}

// Local reports whether the account signs in with a password kept here,
// as opposed to through an SSO provider.
func (u User) Local() bool { return u.Provider == "" }

// Holds reports whether the account holds a role: its one role for a
// local account, any of the mapped ones for an SSO account.
func (u User) Holds(r Role) bool {
	if u.Role == r {
		return true
	}
	for _, x := range u.Roles {
		if x == r {
			return true
		}
	}
	return false
}

// Session is a browser login. Only the hash of the cookie value is stored.
type Session struct {
	Hash      string    `json:"hash"`
	User      string    `json:"user"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	LastSeen  time.Time `json:"last_seen"`
	IP        string    `json:"ip,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	// SSO is the SAML sign-in the session came from, for single logout.
	SSO *SessionSSO `json:"sso,omitempty"`
}

// SessionSSO is what a SAML sign-in recorded on its session: the
// provider, the NameID and the provider's session index (D131-13).
type SessionSSO struct {
	Provider     string `json:"provider"`
	NameID       string `json:"name_id"`
	NameIDFormat string `json:"name_id_format,omitempty"`
	SessionIndex string `json:"session_index,omitempty"`
}

// Token is an API token. The secret is shown once at creation; only its
// hash is stored.
type Token struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	User  string `json:"user"`
	Hash  string `json:"hash"`
	Scope string `json:"scope"` // "search" or "full" (the user's role)
	// Indexes, when set, narrow the token to these patterns out of its
	// owner's; empty means all the owner may read. See Narrow.
	Indexes []string `json:"indexes,omitempty"`
	// Capabilities, when set, narrow the token to these of its owner's
	// capabilities, cut again at every use (D131-3).
	Capabilities []Capability `json:"capabilities,omitempty"`
	// SavedSearch, when set, limits the token to that saved search's
	// results (D131-4).
	SavedSearch string `json:"saved_search,omitempty"`
	// SharedResults says whether the token reads search jobs other
	// accounts shared by link (#364). Absent, as on every token made
	// before it existed, it follows the default: on for a token without
	// an index list, off for one with one (see ReadsShared). Public
	// fills it in, so every listing says what applies.
	SharedResults *bool     `json:"shared_results,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	LastUsed      time.Time `json:"last_used,omitempty"`
}

// SharedResultsDefault is what a token reads of shared search results
// when it was not told: a token narrowed to some indexes is kept to
// them, one that reads all its owner may reads what is shared too
// (D364-2).
func SharedResultsDefault(indexes []string) bool { return len(indexes) == 0 }

// ReadsShared reports whether the token may read a search job shared by
// link that it would not read otherwise: its own setting, or the
// default for its index list.
func (t Token) ReadsShared() bool {
	if t.SharedResults != nil {
		return *t.SharedResults
	}
	return SharedResultsDefault(t.Indexes)
}

// Public strips the hash and states the shared-results setting that
// applies, the default included.
func (t Token) Public() Token {
	t.Hash = ""
	v := t.ReadsShared()
	t.SharedResults = &v
	return t
}

// Narrow cuts an access, the token's owner's as it is now, down to the
// token's own index patterns. A pattern the owner's access no longer
// covers is dropped, so a token never reaches more than its owner does
// at the time of the request; a token without patterns passes the
// access through.
func (t Token) Narrow(a Access) Access {
	a = NarrowIndexes(a, t.Indexes)
	if len(t.Capabilities) > 0 {
		kept := []Capability{}
		for _, c := range a.Capabilities {
			if slices.Contains(t.Capabilities, c) {
				kept = append(kept, c)
			}
		}
		a.Capabilities = kept
	}
	return a
}

// NarrowIndexes cuts an access down to the patterns, dropping any the
// access does not cover; no patterns leave it as it is. It is what a
// token's own index list does to its owner's access, at the request and
// again when a queued search runs.
func NarrowIndexes(a Access, patterns []string) Access {
	if len(patterns) == 0 {
		return a
	}
	kept := []string{}
	for _, p := range patterns {
		if IndexesCover(a.Indexes, []string{p}) {
			kept = append(kept, p)
		}
	}
	a.Indexes = kept
	return a
}

// Errors the server maps to responses.
var (
	ErrBadCredentials = errors.New("invalid username or password")
	ErrLocked         = errors.New("too many failed logins; try again later")
	ErrDisabled       = errors.New("account is disabled")
	ErrNotFound       = errors.New("not found")
	ErrExists         = errors.New("already exists")
	ErrNoSession      = errors.New("not signed in")
	ErrLastAdmin      = errors.New("cannot remove the last local admin")
	// ErrSSOAccount is a change a local account takes and an SSO account
	// does not: its roles come from the group mapping at every sign-in
	// and it has no password here.
	ErrSSOAccount = errors.New("the account signs in through SSO: its roles come from the group mapping and it has no password here")
	// ErrNameTaken is an SSO sign-in whose username belongs to another
	// account: a local one, or one from another provider or subject.
	ErrNameTaken = errors.New("an account with this username already exists and is not this identity's; if it is yours, sign in with its password and link this provider on your Account page, or ask an administrator")
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Store holds the auth state.
type Store struct {
	dir string // the data directory when opened from one, for messages and tests
	st  state.Store
	mu  sync.Mutex

	users    []User
	tokens   []Token
	roles    rolesFile
	sessions map[string]*Session // the sessions this engine has seen, by hash
	lock     *lockouts           // failed sign-ins, under their own lock (signin.go)
	versions map[string]string   // each document's version as last read or written

	// Now is the clock, replaceable in tests.
	Now func() time.Time
	// SessionTTL is the absolute session lifetime, SessionIdle the idle
	// timeout; both default to a working day and two hours.
	SessionTTL  time.Duration
	SessionIdle time.Duration
	// MaxFailures before lockout and the lockout base duration.
	MaxFailures int
	Lockout     time.Duration
	// OnError is told about a write the store could not make for a
	// bookkeeping change (a last-login time, a session touch, a reload of
	// a file something else rewrote): the action itself has happened in
	// memory and is not undone. The engine logs these; nil drops them.
	OnError func(error)
}

// report hands a best-effort failure to OnError, with what was being done.
func (s *Store) report(what string, err error) {
	if err != nil && s.OnError != nil {
		s.OnError(fmt.Errorf("%s: %w", what, err))
	}
}

// The documents.
const (
	usersDoc  = "users.json"
	tokensDoc = "tokens.json"
	rolesDoc  = "roles.json"
	// sessionsPrefix is the directory of the per-session documents,
	// sessions/<hash>.json; legacySessionsDoc held them all in one file
	// before and is converted once.
	sessionsPrefix    = "sessions/"
	legacySessionsDoc = "sessions.json"
)

// ErrChanged is a write refused because the document changed between
// this store's last read and its write: another engine, or the command
// line on this host, wrote it. The store has reloaded; the caller can
// try again.
var ErrChanged = errors.New("changed meanwhile by another engine or the command line; try again")

// Open loads the store from the data directory dir, creating it when
// missing: the files backend, the one-host default.
func Open(dir string) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, err
	}
	s, err := OpenStore(st)
	if err != nil {
		return nil, err
	}
	s.dir = dir
	return s, nil
}

// OpenStore loads the store from the documents in st.
func OpenStore(st state.Store) (*Store, error) {
	s := &Store{st: st, sessions: map[string]*Session{}, lock: newLockouts(), versions: map[string]string{},
		Now: time.Now, SessionTTL: 12 * time.Hour, SessionIdle: 2 * time.Hour, MaxFailures: 5, Lockout: time.Minute}
	if err := s.load(usersDoc, &s.users); err != nil {
		return nil, err
	}
	if err := s.load(tokensDoc, &s.tokens); err != nil {
		return nil, err
	}
	if err := s.loadRoles(); err != nil {
		return nil, err
	}
	if err := s.convertSessions(); err != nil {
		return nil, err
	}
	return s, nil
}

// convertSessions turns the one sessions.json of earlier releases into
// a document per session, dropping the expired, and removes the file.
func (s *Store) convertSessions() error {
	var list []Session
	version, err := state.ReadJSON(s.st, legacySessionsDoc, &list)
	if err != nil {
		return err
	}
	if version == state.Absent {
		return nil
	}
	now := s.Now()
	for i := range list {
		sess := list[i]
		if !sess.ExpiresAt.After(now) || sess.Hash == "" {
			continue
		}
		if _, err := state.WriteJSON(s.st, sessionDoc(sess.Hash), sess, state.Any); err != nil {
			return fmt.Errorf("converting %s: %w", legacySessionsDoc, err)
		}
		s.sessions[sess.Hash] = &sess
	}
	return s.st.Remove(legacySessionsDoc)
}

func sessionDoc(hash string) string { return sessionsPrefix + hash + ".json" }

// load reads a document into v and remembers its version; a document
// that is not there leaves v as it is.
func (s *Store) load(name string, v any) error {
	version, err := state.ReadJSON(s.st, name, v)
	if err != nil {
		return err
	}
	s.versions[name] = version
	return nil
}

// save writes a document at the version last read or written. When the
// document changed meanwhile, nothing is written, every document is
// reloaded so the copy in memory is the current one, and the caller
// gets ErrChanged.
func (s *Store) save(name string, v any) error {
	version, err := state.WriteJSON(s.st, name, v, s.versions[name])
	if errors.Is(err, state.ErrConflict) {
		s.reload()
		return fmt.Errorf("%s: %w", name, ErrChanged)
	}
	if err != nil {
		return err
	}
	s.versions[name] = version
	return nil
}

// refresh reloads any document changed since it was last read or
// written, so `logline users ...` from a shell, or a change made through
// another engine, takes effect in this one without a restart. Called
// with the lock held.
func (s *Store) refresh() {
	for _, name := range []string{usersDoc, tokensDoc, rolesDoc} {
		cur, err := s.st.Stat(name)
		if err != nil {
			s.report("checking "+name, err)
			continue
		}
		if cur != s.versions[name] {
			s.reloadOne(name)
		}
	}
}

// reload reloads every document, after a write found one changed.
func (s *Store) reload() {
	for _, name := range []string{usersDoc, tokensDoc, rolesDoc} {
		s.reloadOne(name)
	}
}

// reloadOne reads one document again. One that was rewritten but does
// not parse leaves the copy in memory in place; the operator hears about
// it through OnError.
func (s *Store) reloadOne(name string) {
	var err error
	switch name {
	case usersDoc:
		var users []User
		if err = s.load(usersDoc, &users); err == nil {
			s.users = users
		}
	case tokensDoc:
		var tokens []Token
		if err = s.load(tokensDoc, &tokens); err == nil {
			s.tokens = tokens
		}
	case rolesDoc:
		prev := s.roles
		if err = s.loadRoles(); err != nil {
			s.roles = prev
		}
	}
	s.report("reloading "+name, err)
}

func (s *Store) saveUsers() error  { return s.save(usersDoc, s.users) }
func (s *Store) saveTokens() error { return s.save(tokensDoc, s.tokens) }

// saveSession writes one session's document. Sessions are written
// unconditionally: the only field two engines both change is the
// last-seen time, and the later one is right.
func (s *Store) saveSession(sess *Session) error {
	_, err := state.WriteJSON(s.st, sessionDoc(sess.Hash), sess, state.Any)
	return err
}

// removeSession ends a session everywhere: this engine's memory and
// the store.
func (s *Store) removeSession(hash string) error {
	delete(s.sessions, hash)
	return s.st.Remove(sessionDoc(hash))
}

// lookupSession finds a session by hash: in memory, checked against the
// store so a logout or a touch on another engine is seen, or read from
// the store when this engine has not seen it (a login on another
// engine). nil when there is none.
func (s *Store) lookupSession(hash string) *Session {
	name := sessionDoc(hash)
	if sess := s.sessions[hash]; sess != nil {
		cur, err := s.st.Stat(name)
		if err != nil {
			s.report("checking "+name, err)
			return sess
		}
		if cur == state.Absent {
			delete(s.sessions, hash)
			return nil
		}
		if cur == s.versions[name] {
			return sess
		}
	}
	var sess Session
	version, err := state.ReadJSON(s.st, name, &sess)
	if err != nil {
		s.report("reading "+name, err)
		return s.sessions[hash]
	}
	if version == state.Absent || sess.Hash != hash {
		delete(s.sessions, hash)
		return nil
	}
	s.sessions[hash] = &sess
	s.versions[name] = version
	return &sess
}

// allSessions reads every session in the store, including those other
// engines created, for the sweeps that end sessions by user or age.
func (s *Store) allSessions() ([]*Session, error) {
	names, err := s.st.List(sessionsPrefix)
	if err != nil {
		return nil, err
	}
	var all []*Session
	for _, name := range names {
		hash := strings.TrimSuffix(strings.TrimPrefix(name, sessionsPrefix), ".json")
		if sess := s.lookupSession(hash); sess != nil {
			all = append(all, sess)
		}
	}
	return all, nil
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ---- users -----------------------------------------------------------------

// Users lists accounts without their hashes, sorted by name.
func (s *Store) Users() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	out := make([]User, len(s.users))
	for i, u := range s.users {
		out[i] = u.Public()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Count returns how many accounts exist.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return len(s.users)
}

func (s *Store) find(name string) *User {
	name = strings.ToLower(strings.TrimSpace(name))
	for i := range s.users {
		if s.users[i].Name == name {
			return &s.users[i]
		}
	}
	return nil
}

// User returns one account without its hash.
func (s *Store) User(name string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(name)
	if u == nil {
		return User{}, ErrNotFound
	}
	return u.Public(), nil
}

// CreateUser adds an account. The password must pass CheckPassword unless
// mustChange is set, which is how generated passwords are handed out.
func (s *Store) CreateUser(name, displayName string, role Role, password string, mustChange bool) (User, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRe.MatchString(name) {
		return User{}, errors.New("username must be 1-64 characters of a-z, 0-9, dot, underscore or dash")
	}
	if !mustChange {
		if err := CheckPassword(name, password); err != nil {
			return User{}, err
		}
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if _, ok := s.roleDef(role); !ok {
		return User{}, fmt.Errorf("unknown role %q", role)
	}
	if s.find(name) != nil {
		return User{}, ErrExists
	}
	now := s.Now()
	u := User{Name: name, DisplayName: displayName, Role: role, PasswordHash: hash, MustChange: mustChange, CreatedAt: now, UpdatedAt: now}
	s.users = append(s.users, u)
	if err := s.saveUsers(); err != nil {
		s.users = s.users[:len(s.users)-1]
		return User{}, err
	}
	return u.Public(), nil
}

// UpdateUser changes role, display name or the disabled flag. Nil fields
// are left alone. Demoting or disabling the last admin is refused.
func (s *Store) UpdateUser(name string, displayName *string, role *Role, disabled *bool) (User, error) {
	return s.Update(name, UserUpdate{DisplayName: displayName, Role: role, Disabled: disabled})
}

// UserUpdate is a change to an account; nil fields are left alone.
// Indexes points at the account's own index list: a nil list goes back
// to its role's, an empty one is no index at all.
type UserUpdate struct {
	DisplayName *string
	Role        *Role
	Disabled    *bool
	Indexes     *[]string
	// SearchLimits replaces the account's own limits; an all-zero set
	// goes back to its roles'.
	SearchLimits *SearchLimits
}

// Update applies a change to an account in one write, so a new role and
// a new index list land together or not at all.
func (s *Store) Update(name string, up UserUpdate) (User, error) {
	displayName, role, disabled := up.DisplayName, up.Role, up.Disabled
	var indexes []string
	if up.Indexes != nil {
		var err error
		if indexes, err = CleanIndexes(*up.Indexes); err != nil {
			return User{}, err
		}
	}
	var lim *SearchLimits
	if up.SearchLimits != nil {
		var err error
		if lim, err = cleanLimits(up.SearchLimits); err != nil {
			return User{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(name)
	if u == nil {
		return User{}, ErrNotFound
	}
	if role != nil {
		if _, ok := s.roleDef(*role); !ok {
			return User{}, fmt.Errorf("unknown role %q", *role)
		}
		if !u.Local() {
			return User{}, ErrSSOAccount
		}
	}
	losesAdmin := u.Local() && u.Role == RoleAdmin && !u.Disabled && ((role != nil && *role != RoleAdmin) || (disabled != nil && *disabled))
	if losesAdmin && s.activeAdmins() <= 1 {
		return User{}, ErrLastAdmin
	}
	prev := *u
	if displayName != nil {
		u.DisplayName = *displayName
	}
	if role != nil && *role != u.Role {
		// A role taken away ends the account's sessions, as a disable
		// does: whatever was open under the old role is signed in again.
		u.Role = *role
		s.dropSessions(u.Name)
	}
	if up.Indexes != nil {
		u.Indexes = indexes
	}
	if up.SearchLimits != nil {
		u.SearchLimits = lim
	}
	if disabled != nil {
		u.Disabled = *disabled
		if *disabled {
			s.dropSessions(u.Name)
		}
	}
	u.UpdatedAt = s.Now()
	if err := s.saveUsers(); err != nil {
		*u = prev
		return User{}, err
	}
	return u.Public(), nil
}

// activeAdmins counts the local admin accounts that are enabled. SSO
// admins do not count: they vanish when the directory or the mapping
// changes, so one local admin always stays, and signs in whatever the
// identity provider does.
func (s *Store) activeAdmins() int {
	n := 0
	for _, u := range s.users {
		if u.Local() && u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// SetPassword replaces a password. With mustChange the user is forced to
// pick a new one at next login (admin resets); otherwise the policy
// applies. Every session of the user is ended.
func (s *Store) SetPassword(name, password string, mustChange bool) error {
	if !mustChange {
		if err := CheckPassword(name, password); err != nil {
			return err
		}
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(name)
	if u == nil {
		return ErrNotFound
	}
	if !u.Local() {
		return ErrSSOAccount
	}
	u.PasswordHash = hash
	u.MustChange = mustChange
	u.UpdatedAt = s.Now()
	s.dropSessions(u.Name)
	return s.saveUsers()
}

// DeleteUser removes an account, its sessions and its tokens.
func (s *Store) DeleteUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(name)
	if u == nil {
		return ErrNotFound
	}
	if u.Local() && u.Role == RoleAdmin && !u.Disabled && s.activeAdmins() <= 1 {
		return ErrLastAdmin
	}
	kept := s.users[:0]
	for _, x := range s.users {
		if x.Name != u.Name {
			kept = append(kept, x)
		}
	}
	s.users = kept
	s.dropSessions(name)
	s.lock.forgetAccount(name)
	tokens := s.tokens[:0]
	for _, t := range s.tokens {
		if t.User != name {
			tokens = append(tokens, t)
		}
	}
	s.tokens = tokens
	if err := s.saveUsers(); err != nil {
		return err
	}
	return s.saveTokens()
}

// EnsureAdmin creates the first admin with a generated password when no
// account exists. It returns the password once; it is never stored in the
// clear. The account must change it at first login.
func (s *Store) EnsureAdmin() (password string, created bool, err error) {
	if s.Count() > 0 {
		return "", false, nil
	}
	password, err = RandomPassword()
	if err != nil {
		return "", false, err
	}
	if _, err := s.CreateUser("admin", "Administrator", RoleAdmin, password, true); err != nil {
		return "", false, err
	}
	return password, true, nil
}

// ---- login and lockout ---------------------------------------------------

// Authenticate checks a password and applies the lockout policy, keyed by
// username and by client address (and an IPv6 client's /64) so one
// attacker cannot lock everyone out and one victim cannot be targeted
// from many addresses. An SSO account has no password here: for it the
// check fails like a wrong password, so the answer does not say which
// kind of account a name is.
//
// The store's lock is held only to read the account and, after a right
// password, to record the sign-in: the hashing in between runs through a
// slot (signin.go), so a flood of sign-ins never stalls the requests of
// the accounts already signed in. ErrBusy when no slot frees up in time.
func (s *Store) Authenticate(name, password, ip string) (User, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	s.mu.Lock()
	s.refresh()
	var snap User
	u := s.find(name)
	found := u != nil
	if found {
		snap = *u
	}
	s.mu.Unlock()
	now := s.Now()
	hash, stamp := dummyHash, ""
	local := found && snap.Local()
	if local {
		hash, stamp = snap.PasswordHash, snap.PasswordHash
	}
	if s.lock.locked(name, stamp, ip, now) {
		return User{}, ErrLocked
	}
	ok, err := verifyPassword(hash, password)
	if err != nil {
		return User{}, err
	}
	if !local || !ok {
		s.lock.fail(name, stamp, ip, now, s.MaxFailures, s.Lockout)
		return User{}, ErrBadCredentials
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u = s.find(name)
	if u == nil || !u.Local() || u.PasswordHash != snap.PasswordHash {
		// The account changed while its password was checked (a new
		// password, or the account gone): the one checked is not its
		// password any more.
		return User{}, ErrBadCredentials
	}
	if u.Disabled {
		return User{}, ErrDisabled
	}
	s.lock.succeed(name, ip, now)
	u.LastLogin = now
	s.report("saving the last login time", s.saveUsers())
	return u.Public(), nil
}

// stamp is a local account's password hash, which the lockout table
// keeps with the account's failures so that a new password lifts its
// lock; "" for any other name.
func (s *Store) stamp(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.find(name); u != nil && u.Local() {
		return u.PasswordHash
	}
	return ""
}

// CheckLockout is the lockout policy for a sign-in the store does not
// check itself (a password bound against an LDAP directory): it answers
// ErrLocked while the username or the address is locked out.
func (s *Store) CheckLockout(name, ip string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if s.lock.locked(name, s.stamp(name), ip, s.Now()) {
		return ErrLocked
	}
	return nil
}

// RecordFailure counts a failed sign-in against the username and the
// address, as Authenticate does for a wrong password.
func (s *Store) RecordFailure(name, ip string) {
	name = strings.ToLower(strings.TrimSpace(name))
	s.lock.fail(name, s.stamp(name), ip, s.Now(), s.MaxFailures, s.Lockout)
}

// LockedUntil reports when a username or address may try again; zero when
// it is not locked.
func (s *Store) LockedUntil(name, ip string) time.Time {
	name = strings.ToLower(strings.TrimSpace(name))
	return s.lock.lockedUntil(name, s.stamp(name), ip, s.Now())
}

// ---- sessions --------------------------------------------------------------

// CreateSession starts a browser session and returns the cookie value.
func (s *Store) CreateSession(user, ip, userAgent string) (string, error) {
	return s.CreateSessionSSO(user, ip, userAgent, nil)
}

// CreateSessionSSO is CreateSession for a SAML sign-in, recording what
// single logout needs.
func (s *Store) CreateSessionSSO(user, ip, userAgent string, sso *SessionSSO) (string, error) {
	secret, err := randomSecret(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	now := s.Now()
	sess := &Session{Hash: hashSecret(secret), User: user, CreatedAt: now, ExpiresAt: now.Add(s.SessionTTL), LastSeen: now, IP: ip, UserAgent: userAgent, SSO: sso}
	if err := s.saveSession(sess); err != nil {
		return "", err
	}
	s.sessions[sess.Hash] = sess
	s.versions[sessionDoc(sess.Hash)], _ = s.st.Stat(sessionDoc(sess.Hash)) // best effort: a miss only costs a read on the next lookup
	s.gcSessions(now)
	return secret, nil
}

// Session resolves a cookie value to its user, refreshing the idle timer.
func (s *Store) Session(secret string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	sess := s.lookupSession(hashSecret(secret))
	now := s.Now()
	if sess == nil || !sess.ExpiresAt.After(now) || now.Sub(sess.LastSeen) > s.SessionIdle {
		if sess != nil {
			s.report("removing an expired session", s.removeSession(sess.Hash))
		}
		return User{}, ErrNoSession
	}
	u := s.find(sess.User)
	if u == nil || u.Disabled {
		s.report("removing a session of a gone or disabled account", s.removeSession(sess.Hash))
		return User{}, ErrNoSession
	}
	if now.Sub(sess.LastSeen) > time.Minute {
		sess.LastSeen = now
		s.report("saving the session's last-seen time", s.saveSession(sess))
	}
	return u.Public(), nil
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(secret string) { s.EndSession(secret) }

// EndSession removes a session after a logout and returns what it was,
// for single logout; nil when there was none.
func (s *Store) EndSession(secret string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	hash := hashSecret(secret)
	sess := s.lookupSession(hash)
	s.report("removing a session after a logout", s.removeSession(hash))
	if sess == nil {
		return nil
	}
	out := *sess
	return &out
}

// EndSSOSessions ends every session, on every engine, that a SAML sign-in
// through provider as nameID made, limited to the session indexes when
// any are given (a provider's LogoutRequest), and returns how many.
func (s *Store) EndSSOSessions(provider, nameID string, indexes []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	all, err := s.allSessions()
	s.report("listing sessions for a single logout", err)
	n := 0
	for _, sess := range all {
		if sess.SSO == nil || sess.SSO.Provider != provider || sess.SSO.NameID != nameID {
			continue
		}
		if len(indexes) > 0 && !slices.Contains(indexes, sess.SSO.SessionIndex) {
			continue
		}
		s.report("ending a session for a single logout", s.removeSession(sess.Hash))
		n++
	}
	return n
}

// dropSessions ends every session of a user, on every engine.
func (s *Store) dropSessions(user string) {
	all, err := s.allSessions()
	s.report("listing sessions to end "+user+"'s", err)
	for _, sess := range all {
		if sess.User == user {
			s.report("ending "+user+"'s session", s.removeSession(sess.Hash))
		}
	}
	for h, sess := range s.sessions {
		if sess.User == user {
			delete(s.sessions, h)
		}
	}
}

// gcSessions removes the sessions that have expired or idled out,
// including those another engine created and never ended.
func (s *Store) gcSessions(now time.Time) {
	all, err := s.allSessions()
	s.report("listing sessions to remove the expired", err)
	for _, sess := range all {
		if !sess.ExpiresAt.After(now) || now.Sub(sess.LastSeen) > s.SessionIdle {
			s.report("removing an expired session", s.removeSession(sess.Hash))
		}
	}
}

// ---- API tokens ------------------------------------------------------------

// TokenPrefix marks API tokens so they are easy to spot in leaks and logs.
const TokenPrefix = "ll_"

// CreateToken mints a token for a user. ttl zero means no expiry. The
// returned secret is the only copy.
// CreateToken makes a token for user, returning the secret once with the
// token's public record. indexes, when given, must each be covered by
// the owner's access at this moment; an empty list means all the owner
// may read.
func (s *Store) CreateToken(user, name, scope string, ttl time.Duration, indexes []string) (string, Token, error) {
	return s.CreateTokenWith(user, TokenOptions{Name: name, Scope: scope, TTL: ttl, Indexes: indexes})
}

// TokenOptions describe a token to make.
type TokenOptions struct {
	Name  string
	Scope string // search or full
	TTL   time.Duration
	// Indexes and Capabilities narrow the token within its owner's
	// access; SavedSearch limits it to one saved search's results (the
	// caller checks the owner may see it).
	Indexes      []string
	Capabilities []Capability
	SavedSearch  string
	// SharedResults, when set, says whether the token reads search
	// jobs shared by link; nil takes SharedResultsDefault.
	SharedResults *bool
}

// MaxTokenTTL bounds a token's lifetime: ten years, far past any expiry
// the Account page offers, and well inside what a time.Duration holds.
const MaxTokenTTL = 10 * 365 * 24 * time.Hour

var savedIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// CreateTokenWith makes a token for user and returns its secret, shown
// once. Each capability must be one the owner holds now, and the index
// patterns within the owner's indexes.
func (s *Store) CreateTokenWith(user string, o TokenOptions) (string, Token, error) {
	name, scope, ttl, indexes := o.Name, o.Scope, o.TTL, o.Indexes
	if scope != "search" && scope != "full" {
		return "", Token{}, errors.New(`scope must be "search" or "full"`)
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return "", Token{}, errors.New("token needs a name of at most 100 characters")
	}
	if ttl < 0 || ttl > MaxTokenTTL {
		return "", Token{}, errors.New("the expiry must be no expiry (0) or a lifetime of at most ten years")
	}
	indexes, err := CleanIndexes(indexes)
	if err != nil {
		return "", Token{}, err
	}
	if len(indexes) == 0 {
		indexes = nil
	}
	raw, err := randomSecret(32)
	if err != nil {
		return "", Token{}, err
	}
	secret := TokenPrefix + raw
	id, err := randomSecret(6)
	if err != nil {
		return "", Token{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(user)
	if u == nil {
		return "", Token{}, ErrNotFound
	}
	owner := s.accessOf(*u)
	if !IndexesCover(owner.Indexes, indexes) {
		return "", Token{}, fmt.Errorf("token indexes must be within the account's own (%s)", strings.Join(owner.Indexes, ", "))
	}
	var caps []Capability
	for _, c := range o.Capabilities {
		c = Capability(strings.TrimSpace(string(c)))
		if c == "" || slices.Contains(caps, c) {
			continue
		}
		if !ValidCapability(c) {
			return "", Token{}, fmt.Errorf("unknown capability %q", c)
		}
		if !owner.Can(c) {
			return "", Token{}, fmt.Errorf("the token cannot hold %s: the account does not", c)
		}
		caps = append(caps, c)
	}
	sv := strings.TrimSpace(o.SavedSearch)
	if sv != "" && !savedIDRe.MatchString(sv) {
		return "", Token{}, fmt.Errorf("saved search %q: not a saved search id", sv)
	}
	if sv != "" && len(caps) > 0 && !slices.Contains(caps, CapSearch) {
		return "", Token{}, errors.New("a token for a saved search's results needs the search capability: add search to its capabilities, or leave them all")
	}
	if len(caps) > 0 && scope == "search" && !slices.Contains(caps, CapSearch) && sv == "" {
		return "", Token{}, errors.New("a search token needs the search capability: add search to its capabilities, or make it a full token")
	}
	// The setting is stored as it applies at creation, so a later change
	// of the default never moves a token made with it.
	shared := SharedResultsDefault(indexes)
	if o.SharedResults != nil {
		shared = *o.SharedResults
	}
	now := s.Now()
	t := Token{ID: id, Name: name, User: user, Hash: hashSecret(secret), Scope: scope, Indexes: indexes, Capabilities: caps, SavedSearch: sv, SharedResults: &shared, CreatedAt: now}
	if ttl > 0 {
		t.ExpiresAt = now.Add(ttl)
	}
	if err := s.noteLiteral("token", t.ID, t.Capabilities); err != nil {
		return "", Token{}, err
	}
	s.tokens = append(s.tokens, t)
	if err := s.saveTokens(); err != nil {
		s.tokens = s.tokens[:len(s.tokens)-1]
		return "", Token{}, err
	}
	return secret, t.Public(), nil
}

// TokenAuth resolves a bearer secret to its token and user.
func (s *Store) TokenAuth(secret string) (Token, User, error) {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return Token{}, User{}, ErrNoSession
	}
	h := hashSecret(secret)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	now := s.Now()
	for i := range s.tokens {
		t := &s.tokens[i]
		if t.Hash != h {
			continue
		}
		if !t.ExpiresAt.IsZero() && !t.ExpiresAt.After(now) {
			return Token{}, User{}, ErrNoSession
		}
		u := s.find(t.User)
		if u == nil {
			return Token{}, User{}, ErrNoSession
		}
		if u.Disabled {
			// Named, so the refusal can be audited against the account.
			return Token{ID: t.ID, User: t.User}, User{Name: u.Name}, ErrDisabled
		}
		if now.Sub(t.LastUsed) > time.Minute {
			t.LastUsed = now
			s.report("saving the token's last-used time", s.saveTokens())
		}
		return t.Public(), u.Public(), nil
	}
	return Token{}, User{}, ErrNoSession
}

// Tokens lists a user's tokens, or everyone's when user is empty.
func (s *Store) Tokens(user string) []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	var out []Token
	for _, t := range s.tokens {
		if user == "" || t.User == user {
			out = append(out, t.Public())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// RevokeToken deletes a token. When user is set the token must belong to
// that user.
func (s *Store) RevokeToken(id, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	for i, t := range s.tokens {
		if t.ID == id && (user == "" || t.User == user) {
			s.tokens = append(s.tokens[:i], s.tokens[i+1:]...)
			return s.saveTokens()
		}
	}
	return ErrNotFound
}
