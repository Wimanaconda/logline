// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
	"github.com/Wimanaconda/logline/internal/state"
)

const (
	// EnvVar is the switch of a node whose store cannot be written:
	// LOGLINE_FIREWALL=off in engine.env turns enforcement off on that
	// node alone (break-glass, safeguard 5).
	EnvVar = "LOGLINE_FIREWALL"
	// RefreshEvery is how often an engine reads the rules from the store,
	// the inputs follower's cadence.
	RefreshEvery = 10 * time.Second
	// ResolveEvery is how often the DNS names are looked up again.
	ResolveEvery = 5 * time.Minute
	// CacheFile is the last good document's copy in the data directory,
	// used when the store cannot be read (D-FW-12).
	CacheFile = "firewall.cache.json"
	// lookupWait bounds one round of lookups.
	lookupWait = 5 * time.Second
	// membershipDoc is the cluster's membership in the store; @cluster is
	// its nodes' addresses.
	membershipDoc = "cluster/membership.json"
)

// Resolver looks names up; net.DefaultResolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options configure a Guard.
type Options struct {
	// State is the store the rules and the peers files live in.
	State state.Store
	// CacheFile is where the last good document is kept for a store
	// outage; "" keeps none.
	CacheFile string
	// Node names this engine in the peers files and the lines; "" is
	// "local", a single host.
	Node   string
	Logger *slog.Logger
	// Proxies are the trusted proxies (sso.json, D-FW-14): their
	// addresses and networks.
	Proxies func() []string
	// Resolver looks the DNS names up; nil is net.DefaultResolver.
	Resolver Resolver
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Off is LOGLINE_FIREWALL=off: the rules are evaluated and counted
	// as in monitor mode, and nothing is refused on this node.
	Off bool
	// Audit records the revert of a trial nobody confirmed, as the
	// system; nil leaves it to the log.
	Audit func(event string, details map[string]any)
	// ReadOnly evaluates without writing: no expired trial written back,
	// no cache, no peers file (the host's `logline firewall check`).
	ReadOnly bool
}

// NameState is what a DNS name resolved to.
type NameState struct {
	Addresses []string `json:"addresses"`
	// Error is the last lookup's failure; the last good answer is kept
	// (Resolved says when it came).
	Error    string    `json:"error,omitempty"`
	Resolved time.Time `json:"resolved,omitzero"`
	Tried    time.Time `json:"tried,omitzero"`
	addrs    []netip.Addr
}

// Status is a node's view of its rules.
type Status struct {
	Node string `json:"node"`
	// Loaded says rules are in force: from the store, or from the cache
	// when CacheInUse.
	Loaded     bool `json:"loaded"`
	CacheInUse bool `json:"cache_in_use,omitempty"`
	// Error is why the store's rules could not be read last time.
	Error string `json:"error,omitempty"`
	// Off is LOGLINE_FIREWALL=off on this node.
	Off   bool                 `json:"off,omitempty"`
	Names map[string]NameState `json:"names,omitempty"`
	At    time.Time            `json:"at"`
}

// Count is how many requests and connections a scope allowed, refused
// and, in monitor mode, would have refused.
type Count struct {
	Allowed     int64 `json:"allowed"`
	Refused     int64 `json:"refused"`
	WouldRefuse int64 `json:"would_refuse"`
}

type minuteCount struct {
	minute int64
	Count
}

// Guard runs the rules in an engine: the server and the HEC front ask
// it about every connection and request.
type Guard struct {
	o     Options
	rules atomic.Pointer[Rules]
	peers *recorder
	lines *denyLog

	mu       sync.Mutex
	doc      *Document
	ver      string
	have     bool // a document was read once, from the store or the cache
	status   Status
	names    map[string]*NameState
	sets     Sets
	expiry   time.Time // the trial expiry last logged
	resolved time.Time

	cmu    sync.Mutex
	counts map[string]*Count
	hour   map[string]*[60]minuteCount
}

// New makes a guard with no rules; Load reads them.
func New(o Options) *Guard {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Node == "" {
		o.Node = "local"
	}
	g := &Guard{o: o, peers: newRecorder(), lines: newDenyLog(o.Logger, o.Node), names: map[string]*NameState{},
		counts: map[string]*Count{}, hour: map[string]*[60]minuteCount{}}
	g.status = Status{Node: o.Node, Off: o.Off}
	g.rules.Store(Compile(nil, Sets{}))
	return g
}

// Node is the name this guard reports under.
func (g *Guard) Node() string { return g.o.Node }

// Off says LOGLINE_FIREWALL=off is set on this node.
func (g *Guard) Off() bool { return g.o.Off }

// Load reads the rules now and resolves their names, so the listeners
// start with them.
func (g *Guard) Load(ctx context.Context) {
	g.refresh(ctx, true)
	if g.o.Off {
		g.o.Logger.Warn("firewall: off on this node (" + EnvVar + "=off); the rules are counted and nothing is refused here")
	}
}

// Run refreshes the rules every RefreshEvery, the names every
// ResolveEvery and writes the peers file every PeersEvery until ctx
// ends; the peers are written once more on the way out.
func (g *Guard) Run(ctx context.Context) {
	t := time.NewTicker(RefreshEvery)
	defer t.Stop()
	lastPeers := g.o.Now()
	for {
		select {
		case <-ctx.Done():
			g.FlushPeers() // best effort: the next start begins a new file
			return
		case <-t.C:
			now := g.o.Now()
			g.mu.Lock()
			due := now.Sub(g.resolved) >= ResolveEvery
			g.mu.Unlock()
			g.refresh(ctx, due)
			g.lines.tick(now)
			if now.Sub(lastPeers) >= PeersEvery {
				lastPeers = now
				g.FlushPeers() // best effort: FlushPeers logs a failure
			}
		}
	}
}

// Refresh reads the rules from the store now (tests, and a page that
// wants the latest).
func (g *Guard) Refresh(ctx context.Context) { g.refresh(ctx, false) }

// refresh reads the store, settles an expired trial, follows the sets
// and compiles. With resolve, every name is looked up again; otherwise
// only the names never looked up.
func (g *Guard) refresh(ctx context.Context, resolve bool) {
	now := g.o.Now()
	doc, ver, err := g.read()
	g.mu.Lock()
	switch {
	case err == nil:
		if g.status.Error != "" {
			g.o.Logger.Info("firewall: the rules are read from the store again")
		}
		g.doc, g.ver, g.have = doc, ver, true
		g.status.Loaded, g.status.CacheInUse, g.status.Error = true, false, ""
	case g.have && !g.status.CacheInUse:
		// The last good rules stay (D-FW-12).
		if g.status.Error == "" {
			g.o.Logger.Warn("firewall: the rules cannot be read from the store; the last good ones stay in force", "err", err.Error())
		}
		g.status.Error = err.Error()
	default:
		// Logged once a streak: the outage, not every read of it.
		first := g.status.Error == ""
		g.status.Error = err.Error()
		if cached, cerr := g.readCache(); cerr == nil {
			if !g.status.CacheInUse {
				g.o.Logger.Error("firewall: the rules cannot be read from the store; enforcing the cached copy", "err", err.Error(), "cache", g.o.CacheFile)
			}
			g.doc, g.have = cached, true
			g.status.Loaded, g.status.CacheInUse = true, true
		} else if !g.have {
			if first {
				g.o.Logger.Error("firewall: no rules: the store cannot be read and there is no cached copy; every address gets in until the store answers", "err", err.Error())
			}
			g.status.Loaded = false
		}
	}
	doc, ver = g.doc, g.ver
	fromStore := err == nil
	g.mu.Unlock()

	if fromStore && !g.o.ReadOnly && doc.TrialAt(now) == TrialExpired {
		doc, ver = g.revert(doc, ver, now)
	}
	g.follow()
	names := doc.Names()
	g.resolve(ctx, names, resolve)
	g.compile(doc)
	if fromStore && !g.o.ReadOnly {
		g.writeCache(doc)
	}
}

// read is the store's document.
func (g *Guard) read() (*Document, string, error) {
	if g.o.State == nil {
		return &Document{Scopes: map[string]Scope{}}, state.Absent, nil
	}
	return Read(g.o.State)
}

// revert writes an expired trial's previous rules back (the first
// engine to see it wins; the others find the document changed), and
// logs the expiry once per trial on every engine.
func (g *Guard) revert(doc *Document, ver string, now time.Time) (*Document, string) {
	g.mu.Lock()
	first := !g.expiry.Equal(doc.Trial.Until)
	g.expiry = doc.Trial.Until
	g.mu.Unlock()
	if first {
		g.o.Logger.Warn("firewall: a change to the UI's rules was not confirmed within its trial; the previous rules are in force again", "by", doc.Trial.By, "until", doc.Trial.Until.UTC().Format(time.RFC3339), "node", g.o.Node)
	}
	next, _ := doc.Settled(now)
	next.Version = doc.Version + 1
	next.Updated, next.UpdatedBy = now.UTC(), "system"
	nver, err := Write(g.o.State, next, ver)
	if err != nil {
		if !errors.Is(err, ErrStale) {
			g.o.Logger.Warn("firewall: the expired trial could not be written back; the previous rules are in force here all the same", "err", err.Error())
		}
		return doc, ver
	}
	g.mu.Lock()
	g.doc, g.ver = next, nver
	g.mu.Unlock()
	if g.o.Audit != nil {
		changes := map[string]any{}
		for _, name := range Changed(doc.Scopes, next.Scopes) {
			changes[name] = map[string]any{"before": doc.Scopes[name], "after": next.Scopes[name]}
		}
		g.o.Audit("firewall.revert", map[string]any{"changes": changes, "trial_by": doc.Trial.By, "until": doc.Trial.Until.UTC(), "node": g.o.Node})
	}
	return next, nver
}

// follow reads the sets that come from elsewhere: the trusted proxies
// and the cluster's node addresses.
func (g *Guard) follow() {
	var proxies []netip.Prefix
	if g.o.Proxies != nil {
		for _, p := range g.o.Proxies() {
			if pf, err := parsePrefixOrAddr(p); err == nil {
				proxies = append(proxies, pf)
			}
		}
	}
	var cluster []netip.Addr
	if g.o.State != nil {
		var m struct {
			Nodes []struct {
				Addr string `json:"addr"`
			} `json:"nodes"`
		}
		if err := state.Get(g.o.State, membershipDoc, &m); err == nil {
			for _, n := range m.Nodes {
				if a, err := netip.ParseAddr(n.Addr); err == nil {
					cluster = append(cluster, a.Unmap())
				}
			}
		}
	}
	g.mu.Lock()
	g.sets.TrustedProxies, g.sets.Cluster = proxies, cluster
	g.mu.Unlock()
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return unmapPrefix(p).Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// resolve looks names up (A and AAAA, never reverse, D-FW-11): all of
// them with all, else the ones never looked up. A failure keeps the
// last good answer and is reported; names no longer in the rules are
// forgotten.
func (g *Guard) resolve(ctx context.Context, names []string, all bool) {
	g.mu.Lock()
	want := map[string]bool{}
	var todo []string
	for _, n := range names {
		want[n] = true
		if ns := g.names[n]; all || ns == nil {
			todo = append(todo, n)
		}
	}
	for n := range g.names {
		if !want[n] {
			delete(g.names, n)
		}
	}
	if all {
		g.resolved = g.o.Now()
	}
	g.mu.Unlock()
	if len(todo) == 0 {
		g.publishNames()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, lookupWait)
	defer cancel()
	type answer struct {
		name  string
		addrs []netip.Addr
		err   error
	}
	out := make(chan answer, len(todo))
	for _, n := range todo {
		go func() {
			addrs, err := g.o.Resolver.LookupNetIP(ctx, "ip", n)
			out <- answer{n, addrs, err}
		}()
	}
	answers := make([]answer, 0, len(todo))
	for range todo {
		answers = append(answers, <-out)
	}
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, a := range answers {
		ns := g.names[a.name]
		if ns == nil {
			ns = &NameState{}
			g.names[a.name] = ns
		}
		ns.Tried = now
		if a.err != nil || len(a.addrs) == 0 {
			msg := "no addresses"
			if a.err != nil {
				msg = a.err.Error()
			}
			if ns.Error != msg {
				g.o.Logger.Warn("firewall: a DNS name in the rules did not resolve; its last good answer stays", "name", a.name, "err", msg, "last_good", strings.Join(ns.Addresses, ","))
			}
			ns.Error = msg
			continue
		}
		var addrs []netip.Addr
		for _, x := range a.addrs {
			addrs = append(addrs, x.Unmap())
		}
		slices.SortFunc(addrs, func(x, y netip.Addr) int { return x.Compare(y) })
		addrs = slices.Compact(addrs)
		ns.addrs, ns.Error, ns.Resolved = addrs, "", now
		ns.Addresses = ns.Addresses[:0]
		for _, x := range addrs {
			ns.Addresses = append(ns.Addresses, x.String())
		}
	}
	g.publishNamesLocked()
}

func (g *Guard) publishNames() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.publishNamesLocked()
}

func (g *Guard) publishNamesLocked() {
	m := make(map[string][]netip.Addr, len(g.names))
	for n, ns := range g.names {
		m[n] = ns.addrs
	}
	g.sets.Names = m
}

// ResolveNames looks up the names of a document about to be saved that
// were never looked up, so its check and its first enforcement see
// them (D-FW-11: resolved when saved).
func (g *Guard) ResolveNames(ctx context.Context, d *Document) {
	g.resolve(ctx, d.Names(), false)
}

// compile makes the rules in force from doc and the sets.
func (g *Guard) compile(doc *Document) {
	g.mu.Lock()
	sets := g.sets
	g.mu.Unlock()
	r := Compile(doc, sets)
	if g.o.Off {
		r.Current = Relaxed(r.Current)
		if r.Previous != nil {
			r.Previous = Relaxed(r.Previous)
		}
	}
	g.rules.Store(r)
}

// Apply puts a document this engine just wrote in force at once ("and
// on every write through this engine"), without waiting for the next
// read.
func (g *Guard) Apply(doc *Document, ver string) {
	g.mu.Lock()
	g.doc, g.ver, g.have = doc, ver, true
	g.status.Loaded, g.status.CacheInUse, g.status.Error = true, false, ""
	g.mu.Unlock()
	g.compile(doc)
	g.writeCache(doc)
}

func (g *Guard) readCache() (*Document, error) {
	if g.o.CacheFile == "" {
		return nil, errors.New("no cache")
	}
	data, err := os.ReadFile(g.o.CacheFile)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func (g *Guard) writeCache(doc *Document) {
	if g.o.CacheFile == "" {
		return
	}
	data, err := state.Marshal(doc)
	if err != nil {
		return // cannot fail: a document marshals
	}
	if old, err := os.ReadFile(g.o.CacheFile); err == nil && string(old) == string(data) {
		return
	}
	if err := fsutil.WriteAtomic(g.o.CacheFile, data, 0o640); err != nil {
		g.o.Logger.Warn("firewall: the rules' cached copy could not be written; a store outage would find an older one", "file", g.o.CacheFile, "err", err.Error())
	}
}

// Document is the document in force here and the store's version of
// it.
func (g *Guard) Document() (*Document, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.doc == nil {
		return &Document{Scopes: map[string]Scope{}}, state.Absent
	}
	return g.doc.Clone(), g.ver
}

// Sets are the sets as this engine sees them now.
func (g *Guard) Sets() Sets {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sets
	s.Names = maps.Clone(s.Names)
	return s
}

// Status is this node's view of its rules.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.status
	st.At = g.o.Now().UTC()
	st.Names = make(map[string]NameState, len(g.names))
	for n, ns := range g.names {
		c := *ns
		c.Addresses = slices.Clone(ns.Addresses)
		if c.Addresses == nil {
			c.Addresses = []string{}
		}
		st.Names[n] = c
	}
	return st
}

// Scopes are the compiled scopes in force now (as this node runs them,
// relaxed when LOGLINE_FIREWALL=off).
func (g *Guard) Scopes() map[string]*CompiledScope {
	return g.rules.Load().At(g.o.Now())
}

// TrustedProxy says an address is a trusted proxy.
func (g *Guard) TrustedProxy(a netip.Addr) bool {
	a = a.Unmap()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, p := range g.sets.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Evaluate is the verdict for an address on a scope, with nothing
// counted or logged.
func (g *Guard) Evaluate(scope string, a netip.Addr) Verdict {
	return Evaluate(g.Scopes(), scope, a)
}

// Check is the verdict for a request's client on a scope, counted,
// recorded among the scope's peers and, for a refusal, logged.
// forwarded says the request carried a forwarding header.
func (g *Guard) Check(scope string, a netip.Addr, forwarded bool) Verdict {
	a = a.Unmap()
	v := Evaluate(g.Scopes(), scope, a)
	g.note(scope, a, v.Action, forwarded)
	return v
}

// RefuseAtAccept says a new connection is to be closed before its TLS
// handshake (D-FW-6): its peer is on an enforced deny list of all (or
// of the listener's scope) and is not a trusted proxy, whose clients
// are judged by their requests.
func (g *Guard) RefuseAtAccept(scope string, a netip.Addr) bool {
	a = a.Unmap()
	v, refuse := RefuseAtAccept(g.Scopes(), scope, a)
	if !refuse || g.TrustedProxy(a) {
		return false
	}
	g.note(v.Scope, a, Refuse, false)
	return true
}

func (g *Guard) note(scope string, a netip.Addr, act Action, forwarded bool) {
	now := g.o.Now()
	g.peers.note(scope, a, act, forwarded, now)
	g.count(scope, act, now)
	switch act {
	case Refuse:
		g.lines.note(scope, a, false, now)
	case WouldRefuse:
		g.lines.note(scope, a, true, now)
	}
}

func (g *Guard) count(scope string, act Action, now time.Time) {
	g.cmu.Lock()
	defer g.cmu.Unlock()
	c := g.counts[scope]
	if c == nil {
		c = &Count{}
		g.counts[scope] = c
		g.hour[scope] = &[60]minuteCount{}
	}
	minute := now.Unix() / 60
	b := &g.hour[scope][minute%60]
	if b.minute != minute {
		*b = minuteCount{minute: minute}
	}
	switch act {
	case Allow:
		c.Allowed++
		b.Allowed++
	case Refuse:
		c.Refused++
		b.Refused++
	case WouldRefuse:
		c.WouldRefuse++
		b.WouldRefuse++
	}
}

// Counts are each scope's counts since the engine started, for the
// _metrics samples.
func (g *Guard) Counts() map[string]Count {
	g.cmu.Lock()
	defer g.cmu.Unlock()
	out := make(map[string]Count, len(g.counts))
	for k, c := range g.counts {
		out[k] = *c
	}
	return out
}

// LastHour are each scope's counts of the last hour on this node.
func (g *Guard) LastHour() map[string]Count {
	now := g.o.Now().Unix() / 60
	g.cmu.Lock()
	defer g.cmu.Unlock()
	out := make(map[string]Count, len(g.hour))
	for k, h := range g.hour {
		var c Count
		for _, b := range h {
			if b.minute > now-60 {
				c.Allowed += b.Allowed
				c.Refused += b.Refused
				c.WouldRefuse += b.WouldRefuse
			}
		}
		out[k] = c
	}
	return out
}

// Peers are this node's peers in memory, per scope, the most frequent
// first, at most limit per scope (0 is all).
func (g *Guard) Peers(limit int) map[string][]Peer {
	return g.peers.snapshot(g.o.Now(), limit)
}

// PeersFile is this node's peers file as it would be written now.
func (g *Guard) PeersFile() PeersFile {
	st := g.Status()
	return PeersFile{Node: g.o.Node, Written: g.o.Now().UTC(), Scopes: g.Peers(MaxPeersWritten), Status: &st}
}

// FlushPeers writes this node's peers file.
func (g *Guard) FlushPeers() error {
	if g.o.State == nil || g.o.ReadOnly {
		return nil
	}
	err := state.Put(g.o.State, PeersName(g.o.Node), g.PeersFile())
	if err != nil {
		g.o.Logger.Debug("firewall: the peers file could not be written", "err", err.Error())
	}
	return err
}

// TLSMin is a scope's TLS minimum in force here.
func (g *Guard) TLSMin(scope string) string {
	if s := g.Scopes()[scope]; s != nil {
		return s.TLSMin
	}
	return TLS12
}

// MaxConnections is a scope's connection limit in force here; 0 is
// none.
func (g *Guard) MaxConnections(scope string) int {
	if s := g.Scopes()[scope]; s != nil {
		return s.MaxConnections
	}
	return 0
}

// Client is the client behind a request as the HEC front sees it
// (D-FW-8), by the main listener's rule: from a trusted proxy, the
// rightmost X-Forwarded-For hop that is not itself a trusted proxy
// (X-Real-IP without X-Forwarded-For); from anyone else, the peer.
// forwarded says the request carried a forwarding header, believed or
// not.
func (g *Guard) Client(peer netip.Addr, h http.Header) (client netip.Addr, forwarded bool) {
	peer = peer.Unmap()
	xff := h.Values("X-Forwarded-For")
	real := strings.TrimSpace(h.Get("X-Real-IP"))
	forwarded = len(xff) > 0 || real != ""
	if !forwarded || !g.TrustedProxy(peer) {
		return peer, forwarded
	}
	var hops []string
	for _, v := range xff {
		for _, hop := range strings.Split(v, ",") {
			if hop = strings.TrimSpace(hop); hop != "" {
				hops = append(hops, hop)
			}
		}
	}
	client = peer
	if len(hops) > 0 {
		for i := len(hops) - 1; i >= 0; i-- {
			a, ok := hopAddr(hops[i])
			if !ok {
				break
			}
			client = a
			if !g.TrustedProxy(a) {
				break
			}
		}
		return client, true
	}
	if a, ok := hopAddr(real); ok {
		client = a
	}
	return client, true
}

// hopAddr reads one forwarded hop: an address, with or without a port
// or brackets.
func hopAddr(h string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(h); err == nil {
		return ap.Addr().Unmap(), true
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// AddrOf is the address of a net.Addr or a "host:port" string, the zero
// address when there is none.
func AddrOf(addr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap()
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return a.WithZone("").Unmap()
}
