// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package firewall decides who may connect to Logline's own listeners
// (docs/FIREWALL.md). It governs the engine's listeners and the
// configuration the engine writes for Vector, never the host's firewall
// (D-FW-1).
//
// The rules are one document, firewall.json in the state store, so
// every engine of a cluster reads the same ones (D-FW-3). It holds a
// scope per listener: "all" (a deny list checked first everywhere, and
// an always-allowed list that every listener's allow list takes too),
// "ui" (the main listener but the agent API), "agents" (the agent API)
// and "input:<id>" per network input. Each scope has a mode (off,
// monitor or enforce), allow and deny entries (addresses, networks, DNS
// names and the named sets @private, @cluster and @trusted-proxies) and,
// where the listener supports them, a TLS minimum and a connection
// limit.
//
// The package parses and validates the document (this file), compiles
// it to address prefixes and evaluates an address against a scope
// (compile.go), keeps it in the state store (store.go) and runs it in an
// engine (guard.go): the store read every ten seconds with a cache for
// outages, the names resolved, the trial that reverts a change to the
// UI's own rules nobody confirmed, the counts, the peers each scope saw
// (peers.go) and the rate-limited lines about refusals (logline.go).
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Doc is the document's name in the state store.
const Doc = "firewall.json"

// Mode is how a scope's rules apply.
type Mode string

const (
	// Off evaluates nothing: everyone gets in. It is the default.
	Off Mode = "off"
	// Monitor evaluates the rules and counts and logs the addresses they
	// would refuse, and refuses none.
	Monitor Mode = "monitor"
	// Enforce refuses what the rules refuse.
	Enforce Mode = "enforce"
)

// The engine-owned scopes, and the prefix of a network input's.
const (
	ScopeAll    = "all"
	ScopeUI     = "ui"
	ScopeAgents = "agents"
	InputPrefix = "input:"
)

// The named sets an entry may be.
const (
	SetPrivate        = "@private"
	SetCluster        = "@cluster"
	SetTrustedProxies = "@trusted-proxies"
)

// Limits on a document.
const (
	// MaxEntries is the most allow and deny entries one scope holds.
	MaxEntries = 512
	// MaxNames is the most distinct DNS names the document names.
	MaxNames = 64
	// MaxNote is the longest note on an entry.
	MaxNote = 200
	// MaxConnectionsCeiling bounds a scope's connection limit.
	MaxConnectionsCeiling = 1_000_000
	// TrialLength is how long a change that tightens the UI's rules runs
	// before it reverts without a confirm (D-FW-13).
	TrialLength = 3 * time.Minute
)

// TLS minimums a scope may ask for; "" is the default, 1.2.
const (
	TLS12 = "1.2"
	TLS13 = "1.3"
)

// Entry is one allow or deny entry.
type Entry struct {
	// Match is an address (10.0.0.5, 2001:db8::1), a network
	// (10.0.0.0/8), a DNS name (vpn.example.com) or a named set
	// (@private, @cluster, @trusted-proxies).
	Match string `json:"match"`
	Note  string `json:"note,omitempty"`
}

// Disabled records a scope turned off from the host
// (`logline firewall disable`), for Health to name who and when.
type Disabled struct {
	By  string    `json:"by"`
	At  time.Time `json:"at"`
	Via string    `json:"via,omitempty"`
}

// Scope is one listener's rules.
type Scope struct {
	Mode  Mode    `json:"mode,omitempty"`
	Allow []Entry `json:"allow,omitempty"`
	Deny  []Entry `json:"deny,omitempty"`
	// TLSMin is "1.2" (the default) or "1.3", on ui and on the inputs.
	TLSMin string `json:"tls_min,omitempty"`
	// MaxConnections bounds the open connections of a network input's
	// listener; 0 is no limit.
	MaxConnections int `json:"max_connections,omitempty"`
	// Disabled is set when the host's command turned the scope off, and
	// cleared by the next change of its mode.
	Disabled *Disabled `json:"disabled,omitempty"`
}

// Trial is a change to ui or all that runs until a confirm or until,
// whichever comes first; past until every engine enforces Previous
// (D-FW-13).
type Trial struct {
	Until    time.Time        `json:"until"`
	By       string           `json:"by,omitempty"`
	Previous map[string]Scope `json:"previous"`
}

// Document is firewall.json.
type Document struct {
	// Version counts the writes; a write naming an older one is refused
	// (ErrStale).
	Version   int              `json:"version"`
	Scopes    map[string]Scope `json:"scopes"`
	Trial     *Trial           `json:"trial,omitempty"`
	Updated   time.Time        `json:"updated,omitzero"`
	UpdatedBy string           `json:"updated_by,omitempty"`
}

var (
	// ErrStale is a write that names a version other than the current
	// one: someone changed the rules since the writer read them.
	ErrStale = errors.New("the firewall rules changed since they were read; reload them and make the change again")
	inputRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	labelRe  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$`)
)

// ModeOf is a scope's mode with the default filled in.
func (s Scope) ModeOf() Mode {
	if s.Mode == "" {
		return Off
	}
	return s.Mode
}

// TLSMinOf is a scope's TLS minimum with the default filled in.
func (s Scope) TLSMinOf() string {
	if s.TLSMin == "" {
		return TLS12
	}
	return s.TLSMin
}

// IsInput says a scope is a network input's and returns the input's id.
func IsInput(scope string) (string, bool) {
	id, ok := strings.CutPrefix(scope, InputPrefix)
	return id, ok && id != ""
}

// ValidScope checks a scope's name.
func ValidScope(name string) error {
	switch name {
	case ScopeAll, ScopeUI, ScopeAgents:
		return nil
	}
	if id, ok := IsInput(name); ok {
		if !inputRe.MatchString(id) {
			return fmt.Errorf("scope %q: %q is not an input id", name, id)
		}
		return nil
	}
	return fmt.Errorf("scope %q: the scopes are all, ui, agents and input:<id>", name)
}

// Kind is what an entry is.
type Kind int

// The kinds of entry.
const (
	KindAddr Kind = iota
	KindPrefix
	KindName
	KindSet
)

// ParseEntry reads an entry's match and returns it normalized (an
// IPv4-mapped IPv6 address as IPv4, a network masked, a name in lower
// case without a final dot) with its kind, and the network it denotes
// when it is an address or a network.
func ParseEntry(match string) (string, Kind, netip.Prefix, error) {
	m := strings.TrimSpace(match)
	if m == "" {
		return "", 0, netip.Prefix{}, errors.New("an entry is empty")
	}
	if strings.HasPrefix(m, "@") {
		switch strings.ToLower(m) {
		case SetPrivate, SetCluster, SetTrustedProxies:
			return strings.ToLower(m), KindSet, netip.Prefix{}, nil
		}
		return "", 0, netip.Prefix{}, fmt.Errorf("%q: the named sets are @private, @cluster and @trusted-proxies", m)
	}
	if strings.Contains(m, "/") {
		p, err := netip.ParsePrefix(m)
		if err != nil {
			return "", 0, netip.Prefix{}, fmt.Errorf("%q is not a network (10.0.0.0/8, 2001:db8::/32)", m)
		}
		p = unmapPrefix(p).Masked()
		return p.String(), KindPrefix, p, nil
	}
	if strings.Contains(m, ":") || isDottedNumbers(m) {
		a, err := netip.ParseAddr(m)
		if err != nil || a.Zone() != "" {
			return "", 0, netip.Prefix{}, fmt.Errorf("%q is not an address (10.0.0.5, 2001:db8::1, without a zone)", m)
		}
		a = a.Unmap()
		return a.String(), KindAddr, netip.PrefixFrom(a, a.BitLen()), nil
	}
	name := strings.TrimSuffix(strings.ToLower(m), ".")
	if strings.Contains(name, "*") {
		return "", 0, netip.Prefix{}, fmt.Errorf("%q: a DNS name is matched by the addresses it resolves to, so it cannot have a wildcard", m)
	}
	if len(name) > 253 || name == "" {
		return "", 0, netip.Prefix{}, fmt.Errorf("%q is not a DNS name", m)
	}
	for _, label := range strings.Split(name, ".") {
		if !labelRe.MatchString(label) {
			return "", 0, netip.Prefix{}, fmt.Errorf("%q is not an address, a network, a DNS name or a named set", m)
		}
	}
	return name, KindName, netip.Prefix{}, nil
}

// isDottedNumbers says a string looks like an IPv4 address (digits and
// dots only), so a malformed one is reported as an address rather than
// read as a DNS name.
func isDottedNumbers(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && s[i] != '.' {
			return false
		}
	}
	return true
}

// unmapPrefix turns an IPv4-mapped IPv6 network (::ffff:10.0.0.0/104)
// into the IPv4 network it is, so it matches unmapped addresses.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p
}

// Normalize validates the document and puts it in its stored form:
// scopes and entries checked, entries normalized and de-duplicated, an
// empty mode left empty (off). It returns the first problem, naming the
// scope and the entry.
func (d *Document) Normalize() error {
	if d.Scopes == nil {
		d.Scopes = map[string]Scope{}
	}
	names := map[string]bool{}
	for _, name := range sortedScopes(d.Scopes) {
		s := d.Scopes[name]
		if err := ValidScope(name); err != nil {
			return err
		}
		if err := s.normalize(name, names); err != nil {
			return err
		}
		d.Scopes[name] = s
	}
	if len(names) > MaxNames {
		return fmt.Errorf("the rules name %d DNS names; at most %d", len(names), MaxNames)
	}
	if d.Trial != nil {
		// The previous rules were valid when they were saved; they are
		// normalized again so a hand-edited document cannot carry a bad
		// one past the check.
		if d.Trial.Previous == nil {
			d.Trial.Previous = map[string]Scope{}
		}
		for _, name := range sortedScopes(d.Trial.Previous) {
			s := d.Trial.Previous[name]
			if err := ValidScope(name); err != nil {
				return fmt.Errorf("trial.previous: %w", err)
			}
			if err := s.normalize(name, map[string]bool{}); err != nil {
				return fmt.Errorf("trial.previous: %w", err)
			}
			d.Trial.Previous[name] = s
		}
	}
	return nil
}

func sortedScopes(m map[string]Scope) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Scope) normalize(name string, names map[string]bool) error {
	switch s.Mode {
	case "", Off, Monitor, Enforce:
	default:
		return fmt.Errorf("scope %s: mode %q is not off, monitor or enforce", name, s.Mode)
	}
	_, input := IsInput(name)
	switch s.TLSMin {
	case "", TLS12, TLS13:
	default:
		return fmt.Errorf("scope %s: tls_min %q is not 1.2 or 1.3", name, s.TLSMin)
	}
	if s.TLSMin != "" && name != ScopeUI && !input {
		return fmt.Errorf("scope %s: tls_min is set on ui (the main listener, agents included) and on the inputs", name)
	}
	if s.MaxConnections < 0 || s.MaxConnections > MaxConnectionsCeiling {
		return fmt.Errorf("scope %s: max_connections is between 0 (no limit) and %d", name, MaxConnectionsCeiling)
	}
	if s.MaxConnections > 0 && !input {
		return fmt.Errorf("scope %s: max_connections is set on the inputs", name)
	}
	if n := len(s.Allow) + len(s.Deny); n > MaxEntries {
		return fmt.Errorf("scope %s: %d entries; at most %d", name, n, MaxEntries)
	}
	var err error
	if s.Allow, err = normalizeEntries(name, "allow", s.Allow, names); err != nil {
		return err
	}
	if s.Deny, err = normalizeEntries(name, "deny", s.Deny, names); err != nil {
		return err
	}
	return nil
}

func normalizeEntries(scope, list string, in []Entry, names map[string]bool) ([]Entry, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]Entry, 0, len(in))
	seen := map[string]bool{}
	for _, e := range in {
		m, kind, _, err := ParseEntry(e.Match)
		if err != nil {
			return nil, fmt.Errorf("scope %s, %s: %w", scope, list, err)
		}
		note := strings.TrimSpace(e.Note)
		if len(note) > MaxNote {
			return nil, fmt.Errorf("scope %s, %s: the note on %s is longer than %d characters", scope, list, m, MaxNote)
		}
		if kind == KindName {
			names[m] = true
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, Entry{Match: m, Note: note})
	}
	return out, nil
}

// Names are the DNS names the document's scopes and its trial's
// previous scopes name, sorted.
func (d *Document) Names() []string {
	if d == nil {
		return nil
	}
	set := map[string]bool{}
	add := func(scopes map[string]Scope) {
		for _, s := range scopes {
			for _, list := range [][]Entry{s.Allow, s.Deny} {
				for _, e := range list {
					if m, kind, _, err := ParseEntry(e.Match); err == nil && kind == KindName {
						set[m] = true
					}
				}
			}
		}
	}
	add(d.Scopes)
	if d.Trial != nil {
		add(d.Trial.Previous)
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Clone is a deep copy.
func (d *Document) Clone() *Document {
	if d == nil {
		return nil
	}
	c := *d
	c.Scopes = cloneScopes(d.Scopes)
	if d.Trial != nil {
		t := *d.Trial
		t.Previous = cloneScopes(d.Trial.Previous)
		c.Trial = &t
	}
	return &c
}

func cloneScopes(in map[string]Scope) map[string]Scope {
	out := make(map[string]Scope, len(in))
	for k, s := range in {
		s.Allow = slices.Clone(s.Allow)
		s.Deny = slices.Clone(s.Deny)
		if s.Disabled != nil {
			d := *s.Disabled
			s.Disabled = &d
		}
		out[k] = s
	}
	return out
}

// TrialState says where a document's trial stands.
type TrialState int

// The states of a trial.
const (
	NoTrial TrialState = iota
	TrialRunning
	TrialExpired
)

// TrialAt says where the trial stands at now.
func (d *Document) TrialAt(now time.Time) TrialState {
	if d == nil || d.Trial == nil {
		return NoTrial
	}
	if now.Before(d.Trial.Until) {
		return TrialRunning
	}
	return TrialExpired
}

// Effective are the scopes in force at now: the trial's previous ones
// once it expired without a confirm, else the document's.
func (d *Document) Effective(now time.Time) map[string]Scope {
	if d == nil {
		return nil
	}
	if d.TrialAt(now) == TrialExpired {
		return d.Trial.Previous
	}
	return d.Scopes
}

// Settled is the document with its trial resolved at now: an expired
// trial's previous scopes put back, a running one's new scopes kept.
// reverted says the scopes went back.
func (d *Document) Settled(now time.Time) (out *Document, reverted bool) {
	out = d.Clone()
	if out == nil {
		out = &Document{Scopes: map[string]Scope{}}
	}
	switch d.TrialAt(now) {
	case TrialExpired:
		out.Scopes = out.Trial.Previous
		out.Trial = nil
		return out, true
	case TrialRunning:
		out.Trial = nil
	}
	return out, false
}

// Tightens says whether going from old to new could refuse someone the
// old rules let in on ui or all: a mode turned to enforce with rules in
// it, a deny entry added, an allow list started or an entry taken out
// of one, or the TLS minimum raised. all's allow entries only ever let
// addresses in (AlwaysAllowed), so on all it is taking one away, or
// turning all off, that tightens, and only while ui's own enforced allow
// list is what they let addresses past. Such a change runs as a trial
// (D-FW-13). Changes to agents and the inputs never do: a mistake there
// does not lock the administrator out of the page that undoes it.
func Tightens(old, new map[string]Scope) bool {
	if tightens(old[ScopeUI], new[ScopeUI]) || tightensDeny(old[ScopeAll], new[ScopeAll]) {
		return true
	}
	if ui := new[ScopeUI]; ui.ModeOf() == Enforce && len(ui.Allow) > 0 {
		return !subset(AlwaysAllowed(old[ScopeAll]), AlwaysAllowed(new[ScopeAll]))
	}
	return false
}

func tightens(o, n Scope) bool {
	if n.TLSMinOf() > o.TLSMinOf() {
		return true
	}
	if n.ModeOf() != Enforce {
		return false
	}
	if o.ModeOf() != Enforce {
		return len(n.Allow) > 0 || len(n.Deny) > 0
	}
	if !subset(n.Deny, o.Deny) {
		return true
	}
	if len(n.Allow) == 0 {
		return false
	}
	return len(o.Allow) == 0 || !subset(o.Allow, n.Allow)
}

// tightensDeny is tightens for all's deny list, the only list of all
// that refuses anyone.
func tightensDeny(o, n Scope) bool {
	if n.ModeOf() != Enforce {
		return false
	}
	if o.ModeOf() != Enforce {
		return len(n.Deny) > 0
	}
	return !subset(n.Deny, o.Deny)
}

// AlwaysAllowed are the allow entries of all that hold: every one while
// all is on (monitor or enforce), none while it is off. They are
// allowed on every listener whose own allow list leaves them out; a
// listener with no allow list lets everyone in anyway, and a deny entry
// still refuses them.
func AlwaysAllowed(all Scope) []Entry {
	if all.ModeOf() == Off {
		return nil
	}
	return all.Allow
}

// subset says every entry of a is in b, by its match.
func subset(a, b []Entry) bool {
	in := map[string]bool{}
	for _, e := range b {
		in[e.Match] = true
	}
	for _, e := range a {
		if !in[e.Match] {
			return false
		}
	}
	return true
}

// Changed are the scopes whose rules differ between old and new,
// sorted.
func Changed(old, new map[string]Scope) []string {
	var out []string
	for name, n := range new {
		if !SameScope(old[name], n) {
			out = append(out, name)
		}
	}
	for name, o := range old {
		if _, ok := new[name]; !ok && !SameScope(o, Scope{}) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// SameScope says two scopes hold the same rules (the record of who
// disabled one aside).
func SameScope(a, b Scope) bool {
	if a.ModeOf() != b.ModeOf() || a.TLSMinOf() != b.TLSMinOf() || a.MaxConnections != b.MaxConnections {
		return false
	}
	return slices.Equal(a.Allow, b.Allow) && slices.Equal(a.Deny, b.Deny)
}
