// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// The outbound address policy (#416, D-SEC-8, docs/OUTBOUND.md): which
// addresses an outbound call may reach, whatever its name. The
// allow-list (allow.go) answers "may this feature leave for this name";
// the policy answers "may any feature reach this address". It is judged
// on the address actually dialed (after DNS, on every connection and so
// on every redirect hop), by the round tripper every purpose's client
// goes through; through a proxy, which resolves the name itself, the
// round tripper resolves it first and judges every address before the
// proxy is asked (D-PX-9); and by Check, which the dialers that are not
// HTTP call before they dial. Direct (internal traffic) is never judged.
//
// Always refused, for every purpose: the cloud metadata addresses,
// link-local, unspecified (0.0.0.0 reaches this host), multicast and
// broadcast, and this deployment's own addresses (loopback, this host's
// interfaces, the cluster's nodes, the ClickHouse host) on the ports of
// its own services (the engine, ClickHouse, Keeper, Vector's API).
//
// By purpose: the features a user points at an address and whose answer
// comes back (webhook actions, chat and paging destinations, the apps'
// connectors) may not reach loopback, and private addresses (RFC 1918,
// fc00::/7, 100.64.0.0/10) are judged by the Private mode: monitor (the
// default: logged and counted, let through), enforce or allow. A host
// the administrator names as an internal service, a destination marked
// as one, and a connector whose app was installed with its internal
// endpoints acknowledged are exempt from both. URL lookups, intel feeds
// and rule URLs keep their own loopback guard (lookup.SafeAddr) and may
// reach private addresses. Every other purpose (SMTP, LDAP, SSO, S3, SFTP, the
// configuration history's push, the release server) may
// reach loopback and private addresses: a local mail relay, an
// identity provider or a bucket inside the organisation are ordinary.

// The Private modes.
const (
	// PrivateMonitor is the default: a call to a private address is
	// logged and counted, and goes.
	PrivateMonitor = "monitor"
	// PrivateEnforce refuses it.
	PrivateEnforce = "enforce"
	// PrivateAllow lets it through without a count.
	PrivateAllow = "allow"
)

// PrivateModes lists the modes in the order the page shows them.
var PrivateModes = []string{PrivateMonitor, PrivateEnforce, PrivateAllow}

// MaxInternal bounds the internal services list.
const MaxInternal = 256

// The policy's rules, as the refusals, the counts and the logs name them.
const (
	RuleMetadata    = "metadata"
	RuleLinkLocal   = "link-local"
	RuleUnspecified = "unspecified"
	RuleMulticast   = "multicast"
	RuleOwnPort     = "own-port"
	RuleLoopback    = "loopback"
	RulePrivate     = "private"
)

// Policy is the address policy part of the setting.
type Policy struct {
	// Private is the Private mode; "" is the default, PrivateMonitor.
	Private string `json:"private,omitempty"`
	// Internal are the internal services: an exact name, *.suffix, an
	// address or a CIDR, as the allow-list's entries, or a name or an
	// address with a port (relay.corp:8080, 127.0.0.1:9000, [::1]:9000),
	// which covers calls to that port only (D416-17). A name matches the
	// host a URL names; an address or a CIDR also matches the address
	// dialed.
	Internal []AllowEntry `json:"internal,omitempty"`
	// Kept are the internal services the first start of 1.6.0 added so
	// the webhooks, destinations and connectors it found reaching
	// loopback keep working (D416-15), until an administrator reviews
	// them: removing the entry, or a change that names fewer (an empty
	// list marks them all reviewed), drops the mark. Only that start
	// adds one.
	Kept []string `json:"kept,omitempty"`
}

// keptOf is the mark a change leaves: the stored one when the change
// names none (nil), else only the entries both name. A change cannot
// mark an entry kept.
func keptOf(cur, req []string) []string {
	if req == nil {
		return slices.Clone(cur)
	}
	out := []string{}
	for _, k := range req {
		if m, err := normalizeInternalMatch(k); err == nil && slices.Contains(cur, m) && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// MigrationLoopbackKept is the one-time change of the first start of
// 1.6.0 (D416-15), which MigrationsFile records.
const MigrationLoopbackKept = "loopback-kept"

// KeptNote begins the note of an internal service that start added.
const KeptNote = "kept from before 1.6; review"

// PrivateMode is the mode in force.
func (p Policy) PrivateMode() string {
	if p.Private == "" {
		return PrivateMonitor
	}
	return p.Private
}

// Validate normalizes the policy as Allow.Validate does its list.
func (p *Policy) Validate() error {
	p.Private = strings.ToLower(strings.TrimSpace(p.Private))
	switch p.Private {
	case "", PrivateMonitor, PrivateEnforce, PrivateAllow:
	default:
		return fmt.Errorf("the address policy's private mode is %s", strings.Join(PrivateModes, ", "))
	}
	seen := map[string]bool{}
	var out []AllowEntry
	for _, e := range p.Internal {
		m, err := normalizeInternalMatch(e.Match)
		if err != nil {
			return fmt.Errorf("internal service %q: %v", strings.TrimSpace(e.Match), err)
		}
		note := strings.TrimSpace(e.Note)
		if len(note) > MaxAllowNote {
			return fmt.Errorf("internal service %s: the note is over %d characters", m, MaxAllowNote)
		}
		if strings.IndexFunc(note, unicode.IsControl) >= 0 {
			return fmt.Errorf("internal service %s: the note holds a control character", m)
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, AllowEntry{Match: m, Note: note})
	}
	if len(out) > MaxInternal {
		return fmt.Errorf("the internal services list holds more than %d entries", MaxInternal)
	}
	p.Internal = out
	// A mark stays only on an entry still listed.
	var kept []string
	for _, k := range p.Kept {
		if m, err := normalizeInternalMatch(k); err == nil && seen[m] && !slices.Contains(kept, m) {
			kept = append(kept, m)
		}
	}
	p.Kept = kept
	return nil
}

// normalizeInternalMatch is an internal service's canonical form: an
// allow-list entry's (normalizeAllowMatch), or a name or an address with
// a port, which goes with neither *.suffix nor a CIDR.
func normalizeInternalMatch(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	h, ps, err := net.SplitHostPort(s)
	if err != nil || strings.Contains(s, "/") {
		return normalizeAllowMatch(s)
	}
	port, perr := strconv.Atoi(ps)
	if perr != nil || port < 1 || port > 65535 {
		return "", errors.New("a port is a number from 1 to 65535")
	}
	m, err := normalizeAllowMatch(h)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(m, "*.") {
		return "", errors.New("a port goes with a name or an address, not with *.suffix or a CIDR")
	}
	return net.JoinHostPort(m, strconv.Itoa(port)), nil
}

// internalList is the compiled internal services: the entries without a
// port, matched as the allow-list's, and the name:port and address:port
// ones in at.
type internalList struct {
	allowList
	at map[string]bool
}

// compileInternal compiles a list that was validated when stored; an
// entry that does not read is skipped.
func compileInternal(entries []AllowEntry) internalList {
	l := internalList{at: map[string]bool{}}
	var rest []AllowEntry
	for _, e := range entries {
		m, err := normalizeInternalMatch(e.Match)
		if err != nil {
			continue
		}
		if _, _, err := net.SplitHostPort(m); err == nil && !strings.Contains(m, "/") {
			l.at[m] = true
			continue
		}
		rest = append(rest, AllowEntry{Match: m})
	}
	l.allowList = compileAllow(Allow{Mode: AllowEnforce, Hosts: rest})
	return l
}

// allowsAt says the list names host (a name or an address), or host at
// port.
func (l internalList) allowsAt(host string, port int) bool {
	if l.allows(host) {
		return true
	}
	if port <= 0 || len(l.at) == 0 {
		return false
	}
	h, _, ok := normalizeHost(host)
	return ok && l.at[net.JoinHostPort(h, strconv.Itoa(port))]
}

// metadataAddrs are the cloud metadata services: AWS, GCP, Azure, OCI
// and most others on 169.254.169.254, ECS task metadata on
// 169.254.170.2, AWS's IPv6 endpoint, Alibaba Cloud's.
var metadataAddrs = map[netip.Addr]bool{
	netip.MustParseAddr("169.254.169.254"): true,
	netip.MustParseAddr("169.254.170.2"):   true,
	netip.MustParseAddr("fd00:ec2::254"):   true,
	netip.MustParseAddr("100.100.100.200"): true,
}

// metadataNames are names of metadata services, refused before any
// lookup: through a proxy the proxy would resolve them in its network.
var metadataNames = map[string]bool{
	"metadata.google.internal":   true,
	"metadata.goog":              true,
	"instance-data.ec2.internal": true,
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	zero4 = netip.MustParsePrefix("0.0.0.0/8")
	bcast = netip.MustParseAddr("255.255.255.255")
)

// Ports are the ports of the deployment's own services, by where they
// listen.
type Ports struct {
	// Local listen on loopback only: on a single host ClickHouse's HTTP
	// and native ports and Vector's API. They are protected on loopback.
	Local []int
	// Node listen on the host's own addresses too: the engine's, and on
	// a cluster every ClickHouse and Keeper port. They are protected on
	// loopback, this host's interfaces, the cluster's nodes and the
	// ClickHouse host.
	Node []int
}

// DefaultPorts are what a process that names none protects:
// ClickHouse's HTTP and native ports and Vector's API, on loopback. The
// engine and its commands name their own (cmd/logline,
// SetProtectedPorts): the engine's port, and on a cluster ClickHouse's
// and Keeper's on every node.
var DefaultPorts = Ports{Local: []int{8123, 9000, 8686}}

// SetProtectedPorts names the ports of this deployment's own services;
// fn is called at most once a minute.
func SetProtectedPorts(fn func() Ports) { Default.SetProtectedPorts(fn) }

// SetProtectedPorts is the package function on m.
func (m *Manager) SetProtectedPorts(fn func() Ports) {
	m.own.mu.Lock()
	defer m.own.mu.Unlock()
	m.own.portsFn = fn
	m.own.at = time.Time{}
}

// ownSet is this deployment's addresses and its services' ports, read
// again at most once a minute.
type ownSet struct {
	mu      sync.Mutex
	portsFn func() Ports
	at      time.Time
	local   map[int]bool // Local and Node
	node    map[int]bool
	addrs   map[netip.Addr]bool
}

// interfaceAddrs are this host's addresses; tests replace it.
var interfaceAddrs = func() []netip.Addr {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// owns says a:port is one of this deployment's own services.
func (m *Manager) owns(a netip.Addr, port int) bool {
	if port <= 0 {
		return false
	}
	o := &m.own
	o.mu.Lock()
	stale := o.at.IsZero() || m.now().Sub(o.at) >= time.Minute
	fn := o.portsFn
	o.mu.Unlock()
	if stale {
		ports := DefaultPorts
		if fn != nil {
			ports = fn()
		}
		local, node := map[int]bool{}, map[int]bool{}
		for _, p := range ports.Local {
			local[p] = true
		}
		for _, p := range ports.Node {
			local[p], node[p] = true, true
		}
		am := map[netip.Addr]bool{}
		for _, x := range interfaceAddrs() {
			am[x] = true
		}
		for _, h := range m.extraHosts() {
			h = strings.Trim(h, "[]")
			if x, err := netip.ParseAddr(h); err == nil {
				am[x.Unmap()] = true
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			xs, err := lookupIP(ctx, h)
			cancel()
			if err == nil {
				for _, x := range xs {
					am[x.Unmap()] = true
				}
			}
		}
		o.mu.Lock()
		o.local, o.node, o.addrs, o.at = local, node, am, m.now()
		o.mu.Unlock()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if a.IsLoopback() || a.IsUnspecified() {
		return o.local[port]
	}
	return o.node[port] && o.addrs[a]
}

// LoopbackForTests lets every purpose of the process's manager reach
// loopback addresses, the deployment's own ports aside, until the
// function it returns is called: the tests of the packages whose
// webhooks, destinations and connectors are served by httptest on
// 127.0.0.1 call it. Nothing else does.
func LoopbackForTests() (restore func()) { return Default.LoopbackForTests() }

// LoopbackForTests is the package function on m.
func (m *Manager) LoopbackForTests() (restore func()) {
	m.loopTest.Add(1)
	var once sync.Once
	return func() { once.Do(func() { m.loopTest.Add(-1) }) }
}

// guarded says which of the per-purpose rules hold for a purpose:
// loopback refused, private addresses judged by the Private mode.
func guarded(purpose string) (loopback, private bool) {
	switch purpose {
	case PurposeWebhook, PurposeDestinations, PurposeConnectors:
		return true, true
	}
	// URL lookups, intel feeds and rule URLs refuse loopback with their
	// own guard (lookup.SafeAddr), which the transport asks first.
	return false, false
}

// alwaysRule is the rule that refuses a for every purpose, "" for none.
func alwaysRule(a netip.Addr) string {
	a = a.Unmap()
	if nat64.Contains(a) {
		// 64:ff9b::a9fe:a9fe reaches 169.254.169.254 through a NAT64
		// gateway: judged as the address it embeds.
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	switch {
	case metadataAddrs[a]:
		return RuleMetadata
	case a.IsUnspecified() || (a.Is4() && zero4.Contains(a)):
		return RuleUnspecified
	case a.IsLinkLocalUnicast():
		return RuleLinkLocal
	case a.IsMulticast() || a == bcast:
		return RuleMulticast
	}
	return ""
}

// isPrivate says a is in a private range: RFC 1918, fc00::/7 or the
// shared address space 100.64.0.0/10.
func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || cgnat.Contains(a)
}

// judgement of the policy on one address.
type judgement struct {
	rule   string // "" lets it through
	refuse bool   // false with a rule: the monitor mode lets it through
}

// judgeAddr is the policy's decision for a call of purpose to host
// (the name or address the URL names) at a:port; internal is the call's
// own exemption (a destination marked as an internal service).
func (c *config) judgeAddr(purpose, host string, a netip.Addr, port int, internal bool) judgement {
	a = a.Unmap()
	if r := alwaysRule(a); r != "" {
		return judgement{rule: r, refuse: true}
	}
	if c.m.owns(a, port) {
		return judgement{rule: RuleOwnPort, refuse: true}
	}
	loop, private := guarded(purpose)
	if !loop && !private {
		return judgement{}
	}
	if a.IsLoopback() && c.m.loopTest.Load() > 0 {
		return judgement{}
	}
	isInternal := internal || c.internal.allowsAt(host, port) || c.internal.allowsAt(a.String(), port)
	switch {
	case a.IsLoopback():
		if loop && !isInternal {
			return judgement{rule: RuleLoopback, refuse: true}
		}
	case isPrivate(a):
		if private && !isInternal {
			switch c.settings.Policy.PrivateMode() {
			case PrivateEnforce:
				return judgement{rule: RulePrivate, refuse: true}
			case PrivateMonitor:
				return judgement{rule: RulePrivate}
			}
		}
	}
	return judgement{}
}

// PolicyError is a call the address policy refused.
type PolicyError struct {
	Purpose string
	// Host is the name or address the call named; Addr the address it
	// would have reached.
	Host string
	Addr netip.Addr
	Port int
	Rule string
}

// what names a purpose's callers in a refusal.
func what(purpose string) string {
	switch purpose {
	case PurposeWebhook:
		return "webhooks"
	case PurposeDestinations:
		return "chat and paging destinations"
	case PurposeConnectors:
		return "connectors"
	case PurposeLookups:
		return "URL lookups"
	case PurposeIntel:
		return "threat intelligence feeds"
	case PurposeRules:
		return "rule URLs"
	}
	return "outbound calls"
}

// fixOf is how to allow a refused call of a purpose.
func fixOf(purpose string) string {
	switch purpose {
	case PurposeDestinations:
		return "mark the destination as an internal service on its page, or name the host as one under Settings, Outbound and proxy"
	case PurposeConnectors:
		return "name the host as an internal service under Settings, Outbound and proxy, or install the app with its internal endpoints acknowledged"
	}
	return "mark it as an internal service under Settings, Outbound and proxy"
}

func (e *PolicyError) Error() string {
	at := e.Addr.String()
	if e.Rule == RuleOwnPort && e.Port > 0 {
		at = net.JoinHostPort(at, strconv.Itoa(e.Port))
	}
	name := at
	if h, _, ok := normalizeHost(e.Host); ok && h != e.Addr.String() && e.Addr.IsValid() {
		name = h + " (" + at + ")"
	} else if !e.Addr.IsValid() {
		name = e.Host
	}
	switch e.Rule {
	case RuleMetadata:
		return fmt.Sprintf("egress: %s is a cloud metadata service, which no outbound call may reach (the address policy's metadata rule; it has no exception)", name)
	case RuleLinkLocal:
		return fmt.Sprintf("egress: %s is a link-local address, which no outbound call may reach (the address policy's link-local rule; it has no exception)", name)
	case RuleUnspecified:
		return fmt.Sprintf("egress: %s is an unspecified address, which reaches this host; no outbound call may use it (the address policy's unspecified rule; it has no exception)", name)
	case RuleMulticast:
		return fmt.Sprintf("egress: %s is a multicast or broadcast address, which no outbound call may reach (the address policy's multicast rule; it has no exception)", name)
	case RuleOwnPort:
		return fmt.Sprintf("egress: %s is a port of this deployment's own services (the engine, ClickHouse, Keeper or Vector), which no outbound call may reach (the address policy's own-port rule; it has no exception)", name)
	case RuleLoopback:
		return fmt.Sprintf("egress: %s is a loopback address and %s may not reach it; %s", name, what(e.Purpose), fixOf(e.Purpose))
	case RulePrivate:
		return fmt.Sprintf("egress: %s is a private address and %s may not reach it; %s", name, what(e.Purpose), fixOf(e.Purpose))
	}
	return fmt.Sprintf("egress: %s is refused by the address policy (%s)", name, e.Rule)
}

// IsPolicy says err is, or wraps, the address policy's refusal.
func IsPolicy(err error) bool {
	var p *PolicyError
	return errors.As(err, &p)
}

// AsPolicy is the policy's refusal err wraps, nil when it wraps none.
func AsPolicy(err error) *PolicyError {
	var p *PolicyError
	if errors.As(err, &p) {
		return p
	}
	return nil
}

// enforce judges one address, counts and logs what the policy refuses
// (or would, in the monitor mode), and answers the refusal.
func (m *Manager) enforce(c *config, purpose, host string, a netip.Addr, port int, internal bool) error {
	j := c.judgeAddr(purpose, host, a, port, internal)
	if j.rule == "" {
		return nil
	}
	key := a.Unmap().String()
	if j.rule == RuleOwnPort {
		key = net.JoinHostPort(key, strconv.Itoa(port))
	}
	now := m.now()
	m.pblocks.noteRule(purpose, key, j.rule, !j.refuse, now)
	m.pblockLog.noteRule(purpose, key, j.rule, !j.refuse, now)
	if !j.refuse {
		return nil
	}
	return &PolicyError{Purpose: purpose, Host: host, Addr: a.Unmap(), Port: port, Rule: j.rule}
}

// refuseName refuses a metadata service's name before any lookup.
func (m *Manager) refuseName(purpose, host string) error {
	h, isAddr, ok := normalizeHost(host)
	if !ok || isAddr || !metadataNames[h] {
		return nil
	}
	now := m.now()
	m.pblocks.noteRule(purpose, h, RuleMetadata, false, now)
	m.pblockLog.noteRule(purpose, h, RuleMetadata, false, now)
	return &PolicyError{Purpose: purpose, Host: h, Rule: RuleMetadata}
}

// resolveWait bounds the lookups the policy makes itself (through a
// proxy, and for Check): a host that cannot resolve in time is left to
// the proxy or the dialer.
const resolveWait = 3 * time.Second

// checkPolicy judges every address host resolves to; an address host
// is judged as it is. A name that does not resolve is let through: the
// proxy resolves it in its own network, or the dial fails.
func (m *Manager) checkPolicy(ctx context.Context, c *config, purpose, host string, port int, internal bool) error {
	if err := m.refuseName(purpose, host); err != nil {
		return err
	}
	h := strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(h); err == nil {
		return m.enforce(c, purpose, host, a, port, internal)
	}
	lctx, cancel := context.WithTimeout(ctx, resolveWait)
	defer cancel()
	addrs, err := lookupIP(lctx, h)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		return nil
	}
	for _, a := range addrs {
		if err := m.enforce(c, purpose, host, a, port, internal); err != nil {
			return err
		}
	}
	return nil
}

// internalKey marks a request's context as a call to an internal service.
type internalKey struct{}

// Internal marks a request's context as a call to a service the
// administrator named as internal (a destination marked as one, a
// connector of an app installed with its internal endpoints
// acknowledged): the policy's loopback and private rules do not apply
// to it. Such requests use connections of their own.
func Internal(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalKey{}, true)
}

// IsInternal says a request's context is marked by Internal.
func IsInternal(ctx context.Context) bool {
	v, _ := ctx.Value(internalKey{}).(bool)
	return v
}

// PolicyBlocks are the addresses the policy refused (Blocked) or, in
// the monitor mode, would have (WouldBlock) in the last day, the most
// refused first; Rules names the rules.
func (m *Manager) PolicyBlocks() []HostBlocks {
	return m.pblocks.list(m.now())
}

// Verdict is what the policy says about a destination, for the
// destinations list.
type Verdict struct {
	// Result is "allowed", "refused", "monitor" (would be refused in the
	// enforce mode, let through now) or "unresolved" (the name does not
	// resolve here; a proxy resolves it).
	Result string   `json:"result"`
	Rule   string   `json:"rule,omitempty"`
	Reason string   `json:"reason,omitempty"`
	Addrs  []string `json:"addrs,omitempty"`
	// Internal says the host is named as an internal service.
	Internal bool `json:"internal,omitempty"`
}

// Judge is the policy's answer for a call of purpose to host (with an
// optional port) as it would be made now, without counting it; internal
// is the call's own exemption.
func (m *Manager) Judge(ctx context.Context, purpose, host string, internal bool) Verdict {
	c := m.current()
	name, ps, err := net.SplitHostPort(host)
	if err != nil {
		name, ps = strings.Trim(host, "[]"), ""
	}
	port, _ := strconv.Atoi(ps) // best effort: no port, or one that does not read, is judged without the own-port rule
	v := Verdict{Result: "allowed", Internal: c.internal.allowsAt(name, port)}
	if h, isAddr, ok := normalizeHost(name); ok && !isAddr && metadataNames[h] {
		e := &PolicyError{Purpose: purpose, Host: h, Rule: RuleMetadata}
		return Verdict{Result: "refused", Rule: RuleMetadata, Reason: e.Error()}
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(name); err == nil {
		addrs = []netip.Addr{a}
	} else {
		lctx, cancel := context.WithTimeout(ctx, resolveWait)
		addrs, err = lookupIP(lctx, name)
		cancel()
		if err != nil {
			v.Result = "unresolved"
			v.Reason = "the name does not resolve on this host; the policy judges the address when a call is made"
			return v
		}
	}
	for _, a := range addrs {
		v.Addrs = append(v.Addrs, a.Unmap().String())
		j := c.judgeAddr(purpose, name, a, port, internal)
		if j.rule == "" {
			continue
		}
		e := &PolicyError{Purpose: purpose, Host: name, Addr: a.Unmap(), Port: port, Rule: j.rule}
		if j.refuse {
			return Verdict{Result: "refused", Rule: j.rule, Reason: e.Error(), Addrs: v.Addrs, Internal: v.Internal}
		}
		v.Result, v.Rule = "monitor", j.rule
		v.Reason = "the private mode is monitor: the call goes and is counted; enforcing it would refuse it (" + e.Error() + ")"
	}
	return v
}
