// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package deploy is the engine's deployment server for the collection
// agents (docs/AGENT.md, docs/decisions/AGENT.md): the registry of
// enrolled agents, the groups that configure them, the enrollment keys
// they enroll with, and the rules that turn a group's inputs and an
// agent's events into what the engine runs and stores. It keeps hashes of
// keys and secrets, never their values.
package deploy

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/state"
)

// The documents, in the state store (shared on a cluster).
const (
	agentsDoc = "agents.json"
	groupsDoc = "agent-groups.json"
	keysDoc   = "agent-keys.json"
)

// Limits.
const (
	MaxAgents      = 50000
	MaxGroups      = 200
	MaxKeys        = 500
	MaxGroupInput  = 100
	KeyLifeMax     = 366 * 24 * time.Hour
	KeyLifeDefault = 7 * 24 * time.Hour
)

// Errors.
var (
	ErrNotFound  = errors.New("not found")
	ErrBadKey    = errors.New("the enrollment key is not valid: unknown, expired, revoked or used up")
	ErrBadSecret = errors.New("unknown agent or wrong secret")
)

// ValidationError is a request the registry refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Agent is one enrolled agent.
type Agent struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	SecretHash string      `json:"secret_hash"`
	Facts      agent.Facts `json:"facts"`
	Tags       []string    `json:"tags,omitempty"` // the key's and the agent's own
	Key        string      `json:"key,omitempty"`  // the enrollment key's name
	Enrolled   time.Time   `json:"enrolled"`
	// Upgrade is set when an operator asks this agent to upgrade at its
	// next check-in; it clears once the agent reports the version.
	Upgrade string `json:"upgrade,omitempty"`
	// Cert is the client certificate the agent holds (certs.go); PrevCert
	// the one before a rotation, accepted until the new one is seen.
	// CertRevoked holds back a new one until an operator allows it.
	Cert        *CertRecord `json:"cert,omitempty"`
	PrevCert    *CertRecord `json:"prev_cert,omitempty"`
	CertRevoked bool        `json:"cert_revoked,omitempty"`

	// What operators set on the agent (fleet.go; docs/AGENT.md,
	// "Managing collectors"). Group is the group it was moved to: it takes
	// that group and the groups that match every agent, whatever the
	// other groups' rules say. Pin holds it at a version: no upgrade,
	// automatic or a group's, until it is unpinned. Collection is
	// "stopped" while an operator has stopped its reading. Revoked
	// refuses its credential, as a removal does, but keeps the record;
	// Decommissioned is when the agent confirmed it stopped for good,
	// after which it is refused too. RotateCert has the engine issue a
	// new certificate at its next check-in. Actions are the actions
	// waiting for it (jobs.go), and LastAction the last one asked, so the
	// configuration history shows every action.
	Group          string          `json:"group,omitempty"`
	Pin            string          `json:"pin,omitempty"`
	Collection     string          `json:"collection,omitempty"`
	Revoked        bool            `json:"revoked,omitempty"`
	Decommissioned time.Time       `json:"decommissioned,omitzero"`
	RotateCert     bool            `json:"rotate_cert,omitempty"`
	Actions        []PendingAction `json:"actions,omitempty"`
	LastAction     *LastAction     `json:"last_action,omitempty"`
}

// Refused says whether the agent's credential is refused although its
// record is kept: revoked, or decommissioned.
func (a *Agent) Refused() bool { return a.Revoked || !a.Decommissioned.IsZero() }

// Match is which agents a group applies to: every list that is set must
// match (names as globs, operating systems, tags); a group with none
// matches every agent.
type Match struct {
	Names []string `json:"names,omitempty"`
	OS    []string `json:"os,omitempty"`
	Tags  []string `json:"tags,omitempty"`
}

// Group is the deployment server's class (D118-7).
type Group struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Match       Match          `json:"match"`
	Inputs      []agent.Input  `json:"inputs"`
	Settings    agent.Settings `json:"settings"`
	// Configs are the versioned configurations the group's agents run
	// (configs.go), each at the version deployed to the group; a staged
	// rollout (configrollout.go) moves its agents to another.
	Configs   []ConfigRef `json:"configs,omitempty"`
	Updated   time.Time   `json:"updated"`
	UpdatedBy string      `json:"updated_by,omitempty"`
}

// ConfigRef is a configuration assigned to a group, at the version
// deployed to it; 0 while its first rollout runs.
type ConfigRef struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Empty says whether the match has no rule: the group matches every agent.
func (m Match) Empty() bool { return len(m.Names) == 0 && len(m.OS) == 0 && len(m.Tags) == 0 }

// Key is an enrollment key (D118-8).
type Key struct {
	Name      string    `json:"name"`
	Hash      string    `json:"hash"`
	Prefix    string    `json:"prefix"` // the first characters, to tell keys apart on the page
	Tags      []string  `json:"tags,omitempty"`
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"created_by,omitempty"`
	Expires   time.Time `json:"expires"`
	MaxUses   int       `json:"max_uses,omitempty"` // 0: any number
	Uses      int       `json:"uses"`
	Revoked   bool      `json:"revoked,omitempty"`
}

// Valid says whether the key can enroll an agent now.
func (k *Key) Valid(now time.Time) bool {
	return !k.Revoked && now.Before(k.Expires) && (k.MaxUses == 0 || k.Uses < k.MaxUses)
}

// State is what the Agents page says of a key: revoked, expired, used
// up or valid, in that order.
func (k *Key) State(now time.Time) string {
	switch {
	case k.Revoked:
		return "revoked"
	case !now.Before(k.Expires):
		return "expired"
	case k.MaxUses > 0 && k.Uses >= k.MaxUses:
		return "used up"
	}
	return "valid"
}

// UsesLeft is how many more agents the key may enroll; -1 for any
// number.
func (k *Key) UsesLeft() int {
	if k.MaxUses == 0 {
		return -1
	}
	return max(k.MaxUses-k.Uses, 0)
}

// CheckKey finds a key by its value without using it up: the one-line
// install's package download (docs/AGENT.md, "Enrollment keys") carries
// the key, and only enrolling counts as a use.
func (r *Registry) CheckKey(value string) (Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys, err := r.keys()
	if err != nil {
		return Key{}, err
	}
	h := hashOf(value)
	for i := range keys {
		if subtle.ConstantTimeCompare([]byte(keys[i].Hash), []byte(h)) == 1 && keys[i].Valid(r.Now()) {
			return keys[i], nil
		}
	}
	return Key{}, ErrBadKey
}

// Registry keeps the documents.
type Registry struct {
	st  state.Store
	mu  sync.Mutex
	Now func() time.Time

	caMu sync.Mutex
	ca   *agentsCA // loaded once (certs.go)

	// cache holds documents as last read, by name, for the readers that
	// only look (a check-in's authentication and configuration, the
	// fleet's pages); a version that moved reads the document again.
	cacheMu sync.Mutex
	cache   map[string]docCache
}

type docCache struct {
	version string
	value   any
}

// New opens the registry on a state store.
func New(st state.Store) *Registry {
	return &Registry{st: st, Now: time.Now, cache: map[string]docCache{}}
}

// cached reads a document through the registry's cache. The value is
// shared: the caller must not change it, nor anything it points to. A
// document is parsed again only when its version moved, which at a
// fleet's check-in rate is the difference between parsing agents.json a
// few times a minute and several times a second (D310-1).
func cached[T any](r *Registry, doc string) (T, error) {
	var zero T
	ver, err := r.st.Stat(doc)
	if err != nil {
		return zero, err
	}
	r.cacheMu.Lock()
	c, ok := r.cache[doc]
	r.cacheMu.Unlock()
	if ok && c.version == ver {
		return c.value.(T), nil
	}
	var v T
	got, err := state.ReadJSON(r.st, doc, &v)
	if err != nil {
		return zero, err
	}
	r.cacheMu.Lock()
	r.cache[doc] = docCache{version: got, value: v}
	r.cacheMu.Unlock()
	return v, nil
}

// put writes a document and forgets what the cache held of it.
func (r *Registry) put(doc string, v any) error {
	r.cacheMu.Lock()
	delete(r.cache, doc)
	r.cacheMu.Unlock()
	err := state.Put(r.st, doc, v)
	r.cacheMu.Lock()
	delete(r.cache, doc)
	r.cacheMu.Unlock()
	return err
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // cannot fail: crypto/rand panics rather than return short
	return hex.EncodeToString(b)
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	tagRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$`)
)

// getJSON reads a document fresh from the store, for a caller that
// changes it.
func getJSON(r *Registry, doc string, v any) error { return state.Get(r.st, doc, v) }

// getJSONVersion is getJSON with the document's version, "" when there
// is none.
func getJSONVersion(r *Registry, doc string, v any) (string, error) {
	return state.ReadJSON(r.st, doc, v)
}

func (r *Registry) agents() ([]Agent, error) {
	var all []Agent
	err := state.Get(r.st, agentsDoc, &all)
	return all, err
}

func (r *Registry) groups() ([]Group, error) {
	var all []Group
	err := state.Get(r.st, groupsDoc, &all)
	return all, err
}

func (r *Registry) keys() ([]Key, error) {
	var all []Key
	err := state.Get(r.st, keysDoc, &all)
	return all, err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Agents lists the agents by name. The records' slices are shared with
// the cache: a caller changes none of them in place.
func (r *Registry) Agents() ([]Agent, error) {
	all, err := cached[[]Agent](r, agentsDoc)
	if err != nil {
		return nil, err
	}
	out := append([]Agent{}, all...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].ID < out[j].Name+out[j].ID })
	return out, nil
}

// Agent is one agent's record, ErrNotFound when there is none.
func (r *Registry) Agent(id string) (Agent, error) {
	all, err := cached[[]Agent](r, agentsDoc)
	if err != nil {
		return Agent{}, err
	}
	for _, a := range all {
		if a.ID == id {
			return a, nil
		}
	}
	return Agent{}, ErrNotFound
}

// Groups lists the groups in their order. Like Agents, the records'
// slices are shared with the cache.
func (r *Registry) Groups() ([]Group, error) {
	all, err := cached[[]Group](r, groupsDoc)
	return append([]Group{}, all...), err
}

// Keys lists the enrollment keys, newest first.
func (r *Registry) Keys() ([]Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.keys()
	sort.Slice(all, func(i, j int) bool { return all[i].Created.After(all[j].Created) })
	return nonNil(all), err
}

// CreateKey makes an enrollment key and returns its value, which is not
// kept: the caller shows it once (in a download).
func (r *Registry) CreateKey(name string, tags []string, life time.Duration, maxUses int, by string) (Key, string, error) {
	if !nameRe.MatchString(name) {
		return Key{}, "", invalid("a key's name is 1 to 63 of a-z, 0-9, _ and -")
	}
	if life <= 0 {
		life = KeyLifeDefault
	}
	if life > KeyLifeMax {
		return Key{}, "", invalid("a key lasts at most %d days", int(KeyLifeMax.Hours()/24))
	}
	if maxUses < 0 || maxUses > 100000 {
		return Key{}, "", invalid("max_uses is 0 (any) to 100000")
	}
	for _, t := range tags {
		if !tagRe.MatchString(t) {
			return Key{}, "", invalid("%q is not a tag", t)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.keys()
	if err != nil {
		return Key{}, "", err
	}
	for _, k := range all {
		if k.Name == name {
			return Key{}, "", invalid("a key named %s exists", name)
		}
	}
	if len(all) >= MaxKeys {
		return Key{}, "", invalid("there are %d keys, the most; revoke and delete old ones", MaxKeys)
	}
	value := "lle_" + randomHex(24)
	now := r.Now().UTC().Truncate(time.Second)
	k := Key{Name: name, Hash: hashOf(value), Prefix: value[:10], Tags: tags, Created: now, CreatedBy: by, Expires: now.Add(life), MaxUses: maxUses}
	all = append(all, k)
	return k, value, r.put(keysDoc, all)
}

// RevokeKey stops a key from enrolling more agents; the agents it
// enrolled are not touched.
func (r *Registry) RevokeKey(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.keys()
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].Name == name {
			all[i].Revoked = true
			return r.put(keysDoc, all)
		}
	}
	return ErrNotFound
}

// DeleteKey removes a key from the list.
func (r *Registry) DeleteKey(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.keys()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, k := range all {
		if k.Name == name {
			found = true
			continue
		}
		kept = append(kept, k)
	}
	if !found {
		return ErrNotFound
	}
	return r.put(keysDoc, kept)
}

// CleanName makes a name an agent can have from a host name.
func CleanName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !hostRe.MatchString(s) {
		s = strings.Map(func(c rune) rune {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' {
				return c
			}
			return '-'
		}, s)
		s = strings.Trim(s, "-._")
		if len(s) > 253 {
			s = s[:253]
		}
		if s == "" {
			s = "agent"
		}
	}
	return s
}

// Enroll trades a valid key for a new agent and its secret.
func (r *Registry) Enroll(keyValue string, req agent.EnrollRequest) (Agent, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys, err := r.keys()
	if err != nil {
		return Agent{}, "", err
	}
	h := hashOf(keyValue)
	now := r.Now().UTC().Truncate(time.Second)
	idx := -1
	for i := range keys {
		if subtle.ConstantTimeCompare([]byte(keys[i].Hash), []byte(h)) == 1 {
			idx = i
		}
	}
	if idx < 0 || !keys[idx].Valid(now) {
		return Agent{}, "", ErrBadKey
	}
	all, err := r.agents()
	if err != nil {
		return Agent{}, "", err
	}
	if len(all) >= MaxAgents {
		return Agent{}, "", invalid("there are %d agents, the most", MaxAgents)
	}
	name := req.Name
	if name == "" {
		name = req.Facts.Hostname
	}
	tags := append([]string(nil), keys[idx].Tags...)
	for _, t := range req.Facts.Tags {
		if tagRe.MatchString(t) && !contains(tags, t) {
			tags = append(tags, t)
		}
	}
	secret := randomHex(32)
	a := Agent{ID: randomHex(8), Name: CleanName(name), SecretHash: hashOf(secret), Facts: cleanFacts(req.Facts), Tags: tags, Key: keys[idx].Name, Enrolled: now}
	keys[idx].Uses++
	if err := r.put(keysDoc, keys); err != nil {
		return Agent{}, "", err
	}
	all = append(all, a)
	if err := r.put(agentsDoc, all); err != nil {
		return Agent{}, "", err
	}
	return a, secret, nil
}

// cleanFacts bounds what an agent says of itself before it is stored.
func cleanFacts(f agent.Facts) agent.Facts {
	cut := func(s string, n int) string {
		s = strings.ToValidUTF8(strings.TrimSpace(s), "")
		if len(s) > n {
			s = s[:n]
		}
		return s
	}
	f.Hostname, f.OS, f.Arch = cut(f.Hostname, 253), cut(f.OS, 16), cut(f.Arch, 16)
	f.OSVersion, f.Kernel, f.Version = cut(f.OSVersion, 120), cut(f.Kernel, 120), cut(f.Version, 40)
	if len(f.Addresses) > 8 {
		f.Addresses = f.Addresses[:8]
	}
	for i := range f.Addresses {
		f.Addresses[i] = cut(f.Addresses[i], 64)
	}
	var tags []string
	for _, t := range f.Tags {
		if tagRe.MatchString(t) && len(tags) < 32 {
			tags = append(tags, t)
		}
	}
	f.Tags = tags
	var caps []string
	for _, c := range f.Capabilities {
		if len(caps) < 32 && len(c) <= 32 && tagRe.MatchString(c) {
			caps = append(caps, c)
		}
	}
	f.Capabilities = caps
	p := &f.Proxy
	for _, s := range []*string{&p.Using.Mode, &p.Using.From, &p.Wanted.Mode, &p.Wanted.From, &p.RetryAt} {
		*s = cut(*s, 32)
	}
	for _, s := range []*string{&p.Using.Via, &p.Using.Source, &p.Wanted.Via, &p.Wanted.Source} {
		*s = cut(*s, 300)
	}
	p.Error, p.Note = cut(p.Error, 500), cut(p.Note, 300)
	return f
}

// Authenticate checks an agent's bearer credential, "<id>.<secret>".
func (r *Registry) Authenticate(bearer string) (Agent, error) {
	id, secret, ok := strings.Cut(bearer, ".")
	if !ok || id == "" || secret == "" {
		return Agent{}, ErrBadSecret
	}
	all, err := cached[[]Agent](r, agentsDoc)
	if err != nil {
		return Agent{}, err
	}
	h := hashOf(secret)
	for _, a := range all {
		if a.ID == id {
			if subtle.ConstantTimeCompare([]byte(a.SecretHash), []byte(h)) == 1 {
				return a, nil
			}
			return Agent{}, ErrBadSecret
		}
	}
	return Agent{}, ErrBadSecret
}

// UpdateFacts keeps what an agent last said of itself, when it changed
// (a new version, a new address), and clears an upgrade it has done.
func (r *Registry) UpdateFacts(id string, f agent.Facts) error {
	f = cleanFacts(f)
	// Most check-ins change nothing: the cache answers that without a
	// write or a fresh read.
	if a, err := r.Agent(id); err == nil && fmt.Sprint(a.Facts) == fmt.Sprint(f) && (a.Upgrade == "" || a.Upgrade != f.Version) {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.agents()
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].ID != id {
			continue
		}
		changed := fmt.Sprint(all[i].Facts) != fmt.Sprint(f)
		if all[i].Upgrade != "" && all[i].Upgrade == f.Version {
			all[i].Upgrade, changed = "", true
		}
		if !changed {
			return nil
		}
		all[i].Facts = f
		return r.put(agentsDoc, all)
	}
	return ErrNotFound
}

// UpdateAgent renames an agent or asks it to upgrade (version, "" for
// none).
func (r *Registry) UpdateAgent(id string, name *string, upgrade *string) (Agent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.agents()
	if err != nil {
		return Agent{}, err
	}
	for i := range all {
		if all[i].ID != id {
			continue
		}
		if name != nil {
			n := strings.TrimSpace(*name)
			if !hostRe.MatchString(n) {
				return Agent{}, invalid("a name is a host name: letters, digits, '.', '_' and '-'")
			}
			all[i].Name = n
		}
		if upgrade != nil {
			all[i].Upgrade = *upgrade
		}
		return all[i], r.put(agentsDoc, all)
	}
	return Agent{}, ErrNotFound
}

// RemoveAgent forgets an agent: its secret is refused from then on.
func (r *Registry) RemoveAgent(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if hexID(id) {
		r.st.Remove(historyPrefix + id + ".json") // best effort: its events go with it
	}
	all, err := r.agents()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, a := range all {
		if a.ID == id {
			found = true
			continue
		}
		kept = append(kept, a)
	}
	if !found {
		return ErrNotFound
	}
	return r.put(agentsDoc, kept)
}

// CheckGroup validates a group as given.
func CheckGroup(g *Group) error {
	if !nameRe.MatchString(g.Name) {
		return invalid("a group's name is 1 to 63 of a-z, 0-9, _ and -")
	}
	if len(g.Description) > 2000 {
		return invalid("the description is at most 2000 characters")
	}
	if len(g.Inputs) > MaxGroupInput {
		return invalid("a group has at most %d inputs", MaxGroupInput)
	}
	for _, p := range g.Match.Names {
		if _, err := path.Match(p, "x"); err != nil || p == "" {
			return invalid("%q is not a name glob", p)
		}
	}
	for _, o := range g.Match.OS {
		if o != "linux" && o != "windows" && o != "darwin" {
			return invalid("os is linux, windows or darwin, not %q", o)
		}
	}
	for _, t := range g.Match.Tags {
		if !tagRe.MatchString(t) {
			return invalid("%q is not a tag", t)
		}
	}
	// A proxy setting of inherit is no setting: the agents keep their
	// own (agent.Settings.Proxy).
	if p := g.Settings.Proxy; p != nil && (p.Mode == "" || p.Mode == agent.ProxyInherit) {
		g.Settings.Proxy = nil
	}
	// The inputs as an agent will run them, prefixed with the group.
	cfg := agent.Config{Settings: g.Settings}
	for _, in := range g.Inputs {
		if strings.Contains(in.ID, "/") {
			return invalid("input %s: an input's id has no '/'; the group's name is put in front", in.ID)
		}
		in.ID = g.Name + "/" + in.ID
		cfg.Inputs = append(cfg.Inputs, in)
	}
	if err := cfg.Validate(); err != nil {
		return invalid("%v", err)
	}
	for _, in := range g.Inputs {
		if in.Index != "" && len(g.Settings.Indexes) > 0 && !contains(g.Settings.Indexes, in.Index) {
			return invalid("input %s writes to %s, which is not among the group's indexes", in.ID, in.Index)
		}
	}
	if g.Settings.DefaultIndex != "" && len(g.Settings.Indexes) > 0 && !contains(g.Settings.Indexes, g.Settings.DefaultIndex) {
		return invalid("the default index %s is not among the group's indexes", g.Settings.DefaultIndex)
	}
	return nil
}

// PutGroup creates or replaces a group; a new one goes last in the order.
func (r *Registry) PutGroup(g Group, by string) (Group, error) {
	if err := CheckGroup(&g); err != nil {
		return Group{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.groups()
	if err != nil {
		return Group{}, err
	}
	configs, err := r.configs()
	if err != nil {
		return Group{}, err
	}
	if slices.ContainsFunc(configs, func(c Configuration) bool { return c.Name == g.Name }) {
		return Group{}, invalid("a configuration is named %s; a group takes another name", g.Name)
	}
	g.Updated, g.UpdatedBy = r.Now().UTC().Truncate(time.Second), by
	if g.Inputs == nil {
		g.Inputs = []agent.Input{}
	}
	for i := range all {
		if all[i].Name == g.Name {
			// A group saved without its configurations keeps them: they
			// change through a rollout (configrollout.go).
			if g.Configs == nil {
				g.Configs = all[i].Configs
			}
			if err := r.checkConfigRefs(&g); err != nil {
				return Group{}, err
			}
			all[i] = g
			return g, r.put(groupsDoc, all)
		}
	}
	if err := r.checkConfigRefs(&g); err != nil {
		return Group{}, err
	}
	if len(all) >= MaxGroups {
		return Group{}, invalid("there are %d groups, the most", MaxGroups)
	}
	all = append(all, g)
	return g, r.put(groupsDoc, all)
}

// DeleteGroup removes a group. The agents moved to it go back to the
// groups' rules.
func (r *Registry) DeleteGroup(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.groups()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, g := range all {
		if g.Name == name {
			found = true
			continue
		}
		kept = append(kept, g)
	}
	if !found {
		return ErrNotFound
	}
	if err := r.put(groupsDoc, kept); err != nil {
		return err
	}
	agents, err := r.agents()
	if err != nil {
		return err
	}
	moved := false
	for i := range agents {
		if agents[i].Group == name {
			agents[i].Group, moved = "", true
		}
	}
	if moved {
		return r.put(agentsDoc, agents)
	}
	return nil
}

// OrderGroups sets the groups' order (the first matching group's
// settings win); names not given keep their place after the ones given.
// ReplaceGroups sets every group at once, in this order: a configuration
// restore (internal/confgit). Each is checked as PutGroup checks it.
func (r *Registry) ReplaceGroups(groups []Group, by string) error {
	if len(groups) > MaxGroups {
		return invalid("there are %d groups, the most is %d", len(groups), MaxGroups)
	}
	now := r.Now().UTC().Truncate(time.Second)
	seen := map[string]bool{}
	out := make([]Group, len(groups))
	for i, g := range groups {
		if err := CheckGroup(&g); err != nil {
			return fmt.Errorf("group %s: %w", g.Name, err)
		}
		if seen[g.Name] {
			return invalid("the group %s is there twice", g.Name)
		}
		seen[g.Name] = true
		if g.Inputs == nil {
			g.Inputs = []agent.Input{}
		}
		g.Updated, g.UpdatedBy = now, by
		out[i] = g
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.put(groupsDoc, out)
}

func (r *Registry) OrderGroups(names []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.groups()
	if err != nil {
		return err
	}
	pos := map[string]int{}
	for i, n := range names {
		pos[n] = i
	}
	sort.SliceStable(all, func(i, j int) bool {
		pi, iok := pos[all[i].Name]
		pj, jok := pos[all[j].Name]
		switch {
		case iok && jok:
			return pi < pj
		case iok:
			return true
		}
		return false
	})
	return r.put(groupsDoc, all)
}

// AppliesTo says whether a group applies to an agent: an agent moved to a
// group takes that group and the groups that match every agent; any
// other takes the groups whose match it meets (D310-6).
func (g *Group) AppliesTo(a *Agent) bool {
	if a.Group != "" {
		return g.Name == a.Group || g.Match.Empty()
	}
	return g.Matches(a)
}

// Matches says whether a group's match takes an agent, by its rules
// alone.
func (g *Group) Matches(a *Agent) bool {
	if len(g.Match.Names) > 0 {
		ok := false
		for _, p := range g.Match.Names {
			if m, _ := path.Match(strings.ToLower(p), strings.ToLower(a.Name)); m { // cannot fail: checked by CheckGroup
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if len(g.Match.OS) > 0 && !contains(g.Match.OS, a.Facts.OS) {
		return false
	}
	for _, t := range g.Match.Tags {
		if !contains(a.Tags, t) {
			return false
		}
	}
	return true
}

// ConfigFor is an agent's configuration: the inputs of every group that
// applies to it (each id prefixed with its group) and of the
// configurations those groups run (each prefixed with the
// configuration), and the settings of the first group, the one it was
// moved to before the rest. It also returns the groups' names.
func (r *Registry) ConfigFor(a *Agent) (agent.Config, []string, error) {
	cfg, ex, err := r.resolve(a)
	return cfg, ex.GroupNames(), err
}

// Explanation is where an agent's configuration comes from, for its page.
type Explanation struct {
	Groups  []GroupUse  `json:"groups"`
	Configs []ConfigUse `json:"configs"`
}

// GroupUse is a group that applies to an agent, and why.
type GroupUse struct {
	Name string `json:"name"`
	Why  string `json:"why"` // "moved", "every agent", "its match"
}

// ConfigUse is a configuration an agent runs: from which group, at which
// version, and the rollout that decides it when one runs.
type ConfigUse struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
	Group   string `json:"group"`
	Rollout string `json:"rollout,omitempty"`
	Missing bool   `json:"missing,omitempty"` // the version is not there any more
}

// GroupNames are the groups' names in order.
func (e Explanation) GroupNames() []string {
	out := make([]string, 0, len(e.Groups))
	for _, g := range e.Groups {
		out = append(out, g.Name)
	}
	return out
}

// Explain is ConfigFor with where each part came from.
func (r *Registry) Explain(a *Agent) (agent.Config, Explanation, error) { return r.resolve(a) }

func (r *Registry) resolve(a *Agent) (agent.Config, Explanation, error) {
	ex := Explanation{Groups: []GroupUse{}, Configs: []ConfigUse{}}
	groups, err := cached[[]Group](r, groupsDoc)
	if err != nil {
		return agent.Config{}, ex, err
	}
	configs, err := cached[[]Configuration](r, configsDoc)
	if err != nil {
		return agent.Config{}, ex, err
	}
	rolls, err := cached[[]ConfigRollout](r, configRolloutsDoc)
	if err != nil {
		return agent.Config{}, ex, err
	}
	// The group an agent was moved to comes first: its settings win.
	var ordered []*Group
	for i := range groups {
		if a.Group != "" && groups[i].Name == a.Group {
			ordered = append(ordered, &groups[i])
		}
	}
	for i := range groups {
		if groups[i].AppliesTo(a) && !(a.Group != "" && groups[i].Name == a.Group) {
			ordered = append(ordered, &groups[i])
		}
	}
	cfg := agent.Config{Inputs: []agent.Input{}}
	require := false
	took := map[string]bool{}
	skip := func(in agent.Input) bool {
		// An input for another OS is left out rather than failing on
		// the agent.
		return in.Type == agent.InputJournald && a.Facts.OS != "linux" || in.Type == agent.InputWinEventLog && a.Facts.OS != "windows"
	}
	for i, g := range ordered {
		if i == 0 {
			cfg.Settings = g.Settings
		}
		// A client certificate is required when any applying group says
		// so, not only the first: a security setting does not depend on
		// the groups' order.
		require = require || g.Settings.RequireCert
		cfg.Settings.RequireCert = require
		why := "its match"
		switch {
		case a.Group == g.Name:
			why = "moved"
		case g.Match.Empty():
			why = "every agent"
		}
		ex.Groups = append(ex.Groups, GroupUse{Name: g.Name, Why: why})
		for _, in := range g.Inputs {
			if skip(in) {
				continue
			}
			in.ID = g.Name + "/" + in.ID
			cfg.Inputs = append(cfg.Inputs, in)
		}
		// A configuration two groups run is taken once, from the first.
		for _, ref := range g.Configs {
			if took[ref.Name] {
				continue
			}
			took[ref.Name] = true
			use := ConfigUse{Name: ref.Name, Version: ref.Version, Group: g.Name}
			if ro := runningConfigRollout(rolls, g.Name, ref.Name); ro != nil {
				use.Version, use.Rollout = ro.versionFor(a.ID), ro.ID
			}
			if use.Version == 0 {
				continue // assigned, nothing deployed to this agent yet
			}
			v := findVersion(configs, ref.Name, use.Version)
			if v == nil {
				use.Missing = true
				ex.Configs = append(ex.Configs, use)
				continue
			}
			ex.Configs = append(ex.Configs, use)
			for _, in := range v.Inputs {
				if skip(in) {
					continue
				}
				in.ID = ref.Name + "/" + in.ID
				cfg.Inputs = append(cfg.Inputs, in)
			}
		}
	}
	// An agent that does not take a group's proxy (before 1.6) is not
	// sent one: it would drop it, and its configuration's hash would
	// never be the engine's.
	if !a.Facts.Has(agent.CapProxy) {
		cfg.Settings.Proxy = nil
	}
	return cfg, ex, nil
}

// SettingsReach is how many agents take their settings, the proxy among
// them, from a group: those whose first group it is.
func (r *Registry) SettingsReach(name string) (int, error) {
	agents, err := cached[[]Agent](r, agentsDoc)
	if err != nil {
		return 0, err
	}
	groups, err := cached[[]Group](r, groupsDoc)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range agents {
		a := &agents[i]
		if a.Refused() {
			continue
		}
		first := ""
		if a.Group != "" && slices.ContainsFunc(groups, func(g Group) bool { return g.Name == a.Group }) {
			first = a.Group
		} else {
			for j := range groups {
				if groups[j].AppliesTo(a) {
					first = groups[j].Name
					break
				}
			}
		}
		if first == name {
			n++
		}
	}
	return n, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
