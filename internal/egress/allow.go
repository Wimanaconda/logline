// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The outbound allow-list (#405, docs/OUTBOUND.md): the hosts the
// engine and its commands may reach. It is matched against the host a
// URL or a server setting names, never a reverse lookup or the address
// it resolves to (D-PX-16): behind a proxy the engine never learns the
// address, and the name is what the administrator writes and what the
// proxy's own policy uses. It is checked in the round tripper every
// purpose's client goes through, on every request and so on every
// redirect hop, before any connection, through a proxy or not; and by
// Check, which the dialers that are not HTTP (SMTP, LDAP, SFTP, the
// configuration history's push) call before they dial. Internal traffic
// is never checked (D-PX-13): Direct's transport, and the always-direct
// hosts (loopback, the cluster's nodes, the ClickHouse host), which are
// inside the deployment.
//
// It is one decision of two: the outbound address policy (#416,
// policy.go) sits beside it and judges the address a call reaches. The allow-list
// answers "may this feature leave for this name", the policy "may any
// feature reach this address"; a call goes only when both let it.

// The allow-list's modes.
const (
	// AllowOff is the default: nothing is checked.
	AllowOff = "off"
	// AllowMonitor logs and counts a call to a host not on the list and
	// lets it through.
	AllowMonitor = "monitor"
	// AllowEnforce refuses it.
	AllowEnforce = "enforce"
)

// AllowModes lists the modes in the order the page shows them.
var AllowModes = []string{AllowOff, AllowMonitor, AllowEnforce}

// Limits of the allow-list.
const (
	MaxAllow     = 512
	MaxAllowNote = 200
)

// AllowEntry is one host the list allows: Match is an exact host name,
// "*.suffix" (any name below the suffix, at any depth, not the suffix
// itself), an address or a CIDR.
type AllowEntry struct {
	Match string `json:"match"`
	Note  string `json:"note,omitempty"`
}

// Allow is the allow-list part of the setting.
type Allow struct {
	Mode  string       `json:"mode"`
	Hosts []AllowEntry `json:"hosts,omitempty"`
}

// Validate normalizes the list: the mode in lower case ("" is off),
// each entry in its canonical form (a name in lower case and ASCII,
// "*.suffix", an address, a masked CIDR), a repeat dropped with the
// first one's note kept. It refuses an entry it cannot read, a note with
// a control character or over MaxAllowNote, and more than MaxAllow.
func (a *Allow) Validate() error {
	a.Mode = strings.ToLower(strings.TrimSpace(a.Mode))
	if a.Mode == "" {
		a.Mode = AllowOff
	}
	switch a.Mode {
	case AllowOff, AllowMonitor, AllowEnforce:
	default:
		return fmt.Errorf("the allow-list's mode is %s", strings.Join(AllowModes, ", "))
	}
	seen := map[string]bool{}
	var out []AllowEntry
	for _, e := range a.Hosts {
		m, err := normalizeAllowMatch(e.Match)
		if err != nil {
			return fmt.Errorf("allow-list %q: %v", strings.TrimSpace(e.Match), err)
		}
		note := strings.TrimSpace(e.Note)
		if len(note) > MaxAllowNote {
			return fmt.Errorf("allow-list %s: the note is over %d characters", m, MaxAllowNote)
		}
		if strings.IndexFunc(note, unicode.IsControl) >= 0 {
			return fmt.Errorf("allow-list %s: the note holds a control character", m)
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, AllowEntry{Match: m, Note: note})
	}
	if len(out) > MaxAllow {
		return fmt.Errorf("the allow-list holds more than %d entries", MaxAllow)
	}
	a.Hosts = out
	return nil
}

// ResolveAllow is the list a change stores: an empty mode keeps the
// stored one, except that a first list (the stored mode off) starts in
// monitor, so a list is seen working before it refuses anything; a mode
// the change names is kept.
func ResolveAllow(cur, next Allow) Allow {
	if strings.TrimSpace(next.Mode) != "" {
		return next
	}
	switch cur.Mode {
	case AllowMonitor, AllowEnforce:
		next.Mode = cur.Mode
	default:
		if len(next.Hosts) > 0 {
			next.Mode = AllowMonitor
		} else {
			next.Mode = AllowOff
		}
	}
	return next
}

// normalizeAllowMatch is an entry's canonical form.
func normalizeAllowMatch(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty")
	}
	if s == "*" || s == "*." {
		return "", errors.New("* would allow everything: use the off mode")
	}
	if strings.ContainsAny(s, " /\\@?#:") {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			return pfx.Masked().String(), nil
		}
		if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			return a.Unmap().String(), nil
		}
		return "", errors.New("a host name, *.suffix, an address or a CIDR, without a scheme, a port or a path")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), nil
	}
	wild := false
	switch {
	case strings.HasPrefix(s, "*."):
		wild, s = true, s[2:]
	case strings.HasPrefix(s, "."):
		wild, s = true, s[1:]
	}
	if strings.Contains(s, "*") {
		return "", errors.New("a wildcard is only *. at the start")
	}
	name, ok := asciiHost(s)
	if !ok || !validName(name) {
		return "", fmt.Errorf("%q is not a host name", s)
	}
	if wild {
		return "*." + name, nil
	}
	return name, nil
}

// allowList is a compiled Allow.
type allowList struct {
	mode     string
	names    map[string]bool
	suffixes []string // ".example.com"
	addrs    map[netip.Addr]bool
	prefixes []netip.Prefix
}

// compileAllow compiles a list that was validated when stored; an entry
// that does not read is skipped.
func compileAllow(a Allow) allowList {
	l := allowList{mode: a.Mode, names: map[string]bool{}, addrs: map[netip.Addr]bool{}}
	if l.mode == "" {
		l.mode = AllowOff
	}
	for _, e := range a.Hosts {
		m, err := normalizeAllowMatch(e.Match)
		if err != nil {
			continue
		}
		if pfx, err := netip.ParsePrefix(m); err == nil {
			l.prefixes = append(l.prefixes, pfx)
			continue
		}
		if ad, err := netip.ParseAddr(m); err == nil {
			l.addrs[ad] = true
			continue
		}
		if strings.HasPrefix(m, "*.") {
			l.suffixes = append(l.suffixes, m[1:])
			continue
		}
		l.names[m] = true
	}
	return l
}

// allows says the list names host (a name or an address, a URL's
// Hostname()).
func (l allowList) allows(host string) bool {
	h, isAddr, ok := normalizeHost(host)
	if !ok {
		return false
	}
	if isAddr {
		a := netip.MustParseAddr(h)
		if l.addrs[a] {
			return true
		}
		for _, p := range l.prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if l.names[h] {
		return true
	}
	for _, s := range l.suffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

// normalizeHost is a host as the list matches it: an address in its
// canonical form, or a name in lower case and ASCII without a trailing
// dot. ok is false for something that is neither.
func normalizeHost(host string) (h string, isAddr, ok bool) {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return "", false, false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String(), true, true
	}
	name, ok := asciiHost(host)
	return name, false, ok
}

// hostOnly is the host of host:port, or s when it has no port.
func hostOnly(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

// BlockedError is a call the allow-list refused.
type BlockedError struct {
	Purpose string
	Host    string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("egress: %s is not in the outbound allow-list (Settings, Outbound and proxy)", e.Host)
}

// IsBlocked says err is, or wraps, the allow-list's refusal.
func IsBlocked(err error) bool {
	var b *BlockedError
	return errors.As(err, &b)
}

// verdict of the allow-list on one call.
type allowVerdict int

const (
	allowPass allowVerdict = iota
	allowWould
	allowBlock
)

// judge decides for a host under c, without counting it.
func (c *config) judge(host string) allowVerdict {
	if c.allow.mode == AllowOff || c.allow.mode == "" {
		return allowPass
	}
	if alwaysDirect(hostOnly(host), c.m.extraHosts()) {
		return allowPass
	}
	if c.allow.allows(host) {
		return allowPass
	}
	if c.allow.mode == AllowEnforce {
		return allowBlock
	}
	return allowWould
}

// decide is the allow-list's decision on a call, counted and logged
// when the host is not on the list.
func (m *Manager) decide(c *config, purpose, host string) error {
	v := c.judge(host)
	if v == allowPass {
		return nil
	}
	h, _, ok := normalizeHost(host)
	if !ok {
		h = host
	}
	now := m.now()
	m.blocks.note(purpose, h, v == allowWould, now)
	m.blockLog.note(purpose, h, v == allowWould, now)
	if v == allowWould {
		return nil
	}
	return &BlockedError{Purpose: purpose, Host: h}
}

// Check asks the allow-list and the address policy about a call that
// does not go through an HTTP client of this package: SMTP, LDAP, SFTP
// and the configuration history's push call it before they dial. host
// is a name or an address, with or without a port (the policy's own-port
// rule needs the port). In the allow-list's monitor mode a host not on
// the list is counted and logged and nil comes back; in the enforce mode
// the error is a *BlockedError. The policy resolves a name and judges
// every address (a name that does not resolve is the dialer's to fail);
// its refusal is a *PolicyError.
func Check(purpose, host string) error { return Default.Check(purpose, host) }

// Check is the package function on m.
func (m *Manager) Check(purpose, host string) error {
	c := m.current()
	if err := m.decide(c, purpose, hostOnly(host)); err != nil {
		return err
	}
	name, port := hostOnly(host), 0
	if _, ps, err := net.SplitHostPort(host); err == nil {
		port, _ = strconv.Atoi(ps) // best effort: a port that does not read is no port, and the own-port rule needs one
	}
	return m.checkPolicy(context.Background(), c, purpose, name, port, false)
}

// Allows says a list would let a call to host through (its mode aside):
// the host is on it, or always direct. The page's would-block check
// asks it about each destination the configuration names.
func (m *Manager) Allows(a Allow, host string) bool {
	host = hostOnly(host)
	if alwaysDirect(host, m.extraHosts()) {
		return true
	}
	return compileAllow(a).allows(host)
}

// AllowedNow says the list in force lets a call to host through, its
// mode aside: what the destinations list shows per host.
func (m *Manager) AllowedNow(host string) bool {
	return m.Allows(m.current().settings.Allow, host)
}

// HostBlocks is what the allow-list refused (or, in the monitor mode,
// would have refused) for one host over the last day.
type HostBlocks struct {
	Host       string    `json:"host"`
	Purposes   []string  `json:"purposes"`
	Rules      []string  `json:"rules,omitempty"`
	Blocked    int64     `json:"blocked,omitempty"`
	WouldBlock int64     `json:"would_block,omitempty"`
	Last       time.Time `json:"last"`
}

// Blocks are the hosts refused or would-be refused in the last day,
// the most refused first.
func (m *Manager) Blocks() []HostBlocks {
	return m.blocks.list(m.now())
}

// BlocksFor is one host's entry, zero when it has none.
func (m *Manager) BlocksFor(host string) HostBlocks {
	h, _, ok := normalizeHost(hostOnly(host))
	if !ok {
		return HostBlocks{}
	}
	for _, b := range m.blocks.list(m.now()) {
		if b.Host == h {
			return b
		}
	}
	return HostBlocks{}
}

// sortBlocks puts the most refused first, then by host.
func sortBlocks(out []HostBlocks) {
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Blocked+out[i].WouldBlock, out[j].Blocked+out[j].WouldBlock
		if a != b {
			return a > b
		}
		return out[i].Host < out[j].Host
	})
}
