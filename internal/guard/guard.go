// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// Every is how often the guard samples.
const Every = 5 * time.Second

// settleHold is how long a change of the hold waits before Vector's
// inputs follow it.
var settleHold = 3 * time.Second

// RetryAfter is the seconds a halted HEC front and the agents' endpoint
// tell senders to wait before trying again.
const RetryAfter = 30

// statusEvery is how often a node's status is written to the store with
// nothing changed, so the other nodes can tell a node that stopped
// writing from one that is fine.
const statusEvery = 30 * time.Second

// StaleAfter is how old a node's status may be before the other nodes
// call it unknown.
const StaleAfter = 2 * time.Minute

// ErrNoRoom is a Resume while a resource is still at or past critical.
var ErrNoRoom = errors.New("there is no room yet")

// ErrBusy is a roll-off asked for while one runs.
var ErrBusy = errors.New("a roll-off is running")

// Hold is what the guard holds back now: the halt that the HEC front,
// the agents' endpoint, Vector's inputs and the connectors follow.
type Hold struct {
	Halted bool      `json:"halted"`
	Kinds  []string  `json:"kinds,omitempty"`
	Reason string    `json:"reason,omitempty"`
	Since  time.Time `json:"since,omitzero"`
}

// RollOffState is the last or running roll-off of a node.
type RollOffState struct {
	Running bool      `json:"running"`
	FS      string    `json:"fs,omitempty"`
	Mount   string    `json:"mount,omitempty"`
	Started time.Time `json:"started,omitzero"`
	Ended   time.Time `json:"ended,omitzero"`
	By      string    `json:"by,omitempty"`
	Days    []string  `json:"days,omitempty"`
	Freed   int64     `json:"freed,omitempty"`
	Rows    int64     `json:"rows,omitempty"`
	Result  string    `json:"result,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// Status is a node's guard as it stands: what it measured, what it
// holds and what it does.
type Status struct {
	Node      string     `json:"node"`
	Checked   time.Time  `json:"checked"`
	Off       bool       `json:"off,omitempty"`
	Resources []Resource `json:"resources"`
	Hold
	// Held says what is held back where while halted, for the banner.
	Held []string `json:"held,omitempty"`
	// UDPDropped is how many UDP events were dropped since the halt
	// began (they cannot be held); UDPCounted says the figure is read.
	UDPDropped int64 `json:"udp_dropped,omitempty"`
	UDPCounted bool  `json:"udp_counted,omitempty"`
	// Shedding is on while memory is critical and its action is to shed
	// load; Shed lists what it did last.
	Shedding bool     `json:"shedding,omitempty"`
	Shed     []string `json:"shed,omitempty"`
	// RollOff is the running or last roll-off; NoRollOff says why a
	// critical filesystem could not be rolled off (the fallback halt).
	RollOff   *RollOffState `json:"rolloff,omitempty"`
	NoRollOff string        `json:"no_rolloff,omitempty"`
	// Vector says how Vector's inputs follow the hold: "" when they do,
	// else why not (Vector not available, a refused configuration).
	Vector string `json:"vector,omitempty"`
	// Grace are the resources watched only since the guard first started
	// on this node, because they were already past critical (D448-21).
	Grace []Grace `json:"grace,omitempty"`
}

// FirstVersion is the first release with resource protection: an
// upgrade from an older one is the start of the guard on its node.
const FirstVersion = "1.7.0"

// graceWindow is how long after the guard's first start on a node a
// resource first measured at or past critical is taken into the grace.
const graceWindow = 5 * time.Minute

// Grace is a resource the guard watches without acting on (D448-21): it
// was at or past critical when the guard first measured it on its
// node's first start (an upgrade from a release without resource
// protection, or a fresh install), so the upgrade does not halt what
// ran before. It ends when the resource is back at its resume point,
// when an administrator saves the settings, or, for a disk, when at
// the rate it fills it would be full within the forecast's minutes.
type Grace struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	Name  string    `json:"name"`
	Since time.Time `json:"since"`
	// Pct is the share it was at when the grace began.
	Pct float64 `json:"pct"`
}

// GraceSentence says what a resource in its grace is at and why nothing
// is done, for the health check, doctor and the banner.
func (r Resource) GraceSentence() string {
	return fmt.Sprintf("%s; it was past critical when resource protection first started on this node, so it is watched only and ingestion goes on as before the upgrade, until it is back at %g%%, fills to full within the forecast's minutes, or an administrator saves the settings",
		r.Sentence(), r.Thresholds.Resume)
}

// graceEnds says why a resource's grace ends now, "" while it goes on.
func graceEnds(r Resource, s Settings, x Grace) string {
	switch {
	case r.Level != LevelCritical:
		return fmt.Sprintf("it is back at %.1f%%, at or under its resume point (%g%%)", r.Pct, r.Thresholds.Resume)
	case s.UpdatedAt.After(x.Since):
		return "an administrator saved the settings"
	case r.Kind == KindDisk && s.EarlyMinutes > 0 && r.FullInMin != nil && *r.FullInMin <= float64(s.EarlyMinutes):
		return fmt.Sprintf("at the rate it fills it would be full in about %.0f minutes", *r.FullInMin)
	}
	return ""
}

// FirstStart says the guard has not run on a node before, so its start
// takes the resources already past critical into the grace (D448-21):
// the node never wrote a status, or it wrote its last before
// unguardedAt, when the node last moved from a release without
// resource protection (an upgrade after a rollback to one).
func FirstStart(st state.Store, node string, unguardedAt time.Time) bool {
	if st == nil {
		return false
	}
	s, ok, err := ReadNodeStatus(st, node)
	if err != nil {
		return false // unknown: the guard acts as it would on any start
	}
	return !ok || (!unguardedAt.IsZero() && s.Checked.Before(unguardedAt))
}

// Worst is the resource with the highest level and share.
func (s Status) Worst() *Resource {
	var w *Resource
	rank := map[Level]int{LevelOK: 0, LevelWarning: 1, LevelCritical: 2}
	for i := range s.Resources {
		r := &s.Resources[i]
		if w == nil || rank[r.Level] > rank[w.Level] || rank[r.Level] == rank[w.Level] && r.Pct > w.Pct {
			w = r
		}
	}
	return w
}

// Critical are the resources at critical.
func (s Status) Critical() []Resource {
	var out []Resource
	for _, r := range s.Resources {
		if r.Level == LevelCritical {
			out = append(out, r)
		}
	}
	return out
}

// Options wire a guard.
type Options struct {
	// Node is this node's name on a cluster, "" on one host.
	Node   string
	State  state.Store
	Prober Prober
	// Planner runs the roll-offs; nil leaves the disks to halting.
	Planner *Planner
	Logger  *slog.Logger
	// Audit records what the guard does on its own (a halt, a resume, a
	// roll-off) as the system.
	Audit func(event string, details map[string]any)
	// OnHold hears every change of the hold, in order, off the guard's
	// loop: the server re-renders Vector's inputs and tells the agents.
	OnHold func(Hold)
	// Shed cancels the heaviest running search, once per call, and says
	// what it did ("" for nothing).
	Shed func(ctx context.Context) string
	// UDPDropped reads how many UDP events Vector dropped while halted.
	UDPDropped func(ctx context.Context) (int64, bool)
	// Exported are the indexes the retention policy exports, which a
	// roll-off keeps.
	Exported func() []string
	// Vector says how Vector's inputs follow the hold ("" when they do).
	Vector func() string
	Now    func() time.Time
	// GraceOnStart is the guard's first start on its node (FirstStart):
	// a resource at or past critical when first measured, within
	// graceWindow, is watched only until its grace ends (D448-21), and
	// a status the node wrote before is not taken up.
	GraceOnStart bool
}

// Guard watches and acts. Create it with New, then Run it.
type Guard struct {
	o Options

	mu       sync.Mutex
	settings Settings
	setVer   string
	trackers map[string]*tracker
	status   Status
	hold     Hold
	written  time.Time
	writtenS string
	// rolling is the running roll-off; lastTry when one last ended
	// without reaching its target, so the next waits a minute.
	rolling *RollOffState
	lastTry time.Time
	shedAt  time.Time
	udpBase int64
	udpAt   time.Time
	holds   chan Hold
	kick    chan struct{}
	loaded  bool
	// graceUntil ends the window in which a resource first measured at
	// or past critical is taken into the grace (zero: no window);
	// measured are the resources measured since the start, and grace
	// those watched only (D448-21).
	graceUntil time.Time
	measured   map[string]bool
	grace      map[string]Grace
}

// New makes a guard. Its first sample is taken by Run; until then the
// status is the one the node last wrote, so a halt survives a restart
// of the engine.
func New(o Options) *Guard {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	g := &Guard{o: o, trackers: map[string]*tracker{}, holds: make(chan Hold, 16), kick: make(chan struct{}, 1), settings: Defaults(),
		measured: map[string]bool{}, grace: map[string]Grace{}}
	g.status.Node = g.node()
	if o.GraceOnStart {
		g.graceUntil = o.Now().UTC().Add(graceWindow)
	}
	if o.State != nil {
		if s, ver, err := ReadSettings(o.State); err == nil {
			g.settings, g.setVer = s, ver
		}
		var prev Status
		// A first start takes up no status written before it: one left
		// from before a rollback to a release without the guard is not
		// what the host is now (D448-21).
		if err := state.Get(o.State, g.statusDoc(), &prev); err == nil && prev.Node != "" && !o.GraceOnStart {
			g.status = prev
			g.hold = prev.Hold
			// A grace goes on across a restart of the engine.
			for _, x := range prev.Grace {
				g.grace[x.ID] = x
			}
			for _, r := range prev.Resources {
				t := &tracker{level: r.Level, since: r.Since}
				if r.Early {
					// The forecast's hold goes on from the last sample
					// that raised it, so a restart does not lift it.
					t.earlyAt = prev.Checked
				}
				g.trackers[r.ID] = t
			}
			g.status.RollOff = prev.RollOff
			if g.status.RollOff != nil && g.status.RollOff.Running {
				g.status.RollOff.Running = false
				g.status.RollOff.Error = "the engine stopped while it ran"
			}
		}
	}
	return g
}

func (g *Guard) node() string {
	if g.o.Node == "" {
		return "local"
	}
	return g.o.Node
}

func (g *Guard) statusDoc() string { return "guard/status/" + g.node() + ".json" }

// Hold is the hold in force now.
func (g *Guard) Hold() Hold {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hold
}

// Halted says new events are held back now, and why.
func (g *Guard) Halted() (bool, string) {
	h := g.Hold()
	return h.Halted, h.Reason
}

// Shedding says memory is critical and load is being shed: the
// scheduled searches and the summaries' backfills wait.
func (g *Guard) Shedding() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.status.Shedding
}

// Status is the node's status now.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.copyStatus()
}

func (g *Guard) copyStatus() Status {
	st := g.status
	st.Resources = append([]Resource(nil), st.Resources...)
	st.Grace = nil
	for _, x := range g.grace {
		st.Grace = append(st.Grace, x)
	}
	sort.Slice(st.Grace, func(i, j int) bool { return st.Grace[i].ID < st.Grace[j].ID })
	if g.rolling != nil {
		r := *g.rolling
		st.RollOff = &r
	} else if st.RollOff != nil {
		r := *st.RollOff
		st.RollOff = &r
	}
	return st
}

// Settings are the settings the guard acts on.
func (g *Guard) Settings() Settings {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.settings
}

// Kick asks for a tick now (after a change of the settings).
func (g *Guard) Kick() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// Run samples every Every and acts, until ctx ends. The changes of the
// hold are handed to OnHold in order by a goroutine of their own, so a
// slow apply never delays a sample.
func (g *Guard) Run(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.deliverHolds(ctx)
	}()
	if g.o.Planner != nil {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		if msg, err := g.o.Planner.Recover(rctx); err != nil {
			g.o.Logger.Error("resource guard: an interrupted roll-off could not be finished; the engine tries again", "err", err.Error())
		} else if msg != "" {
			g.o.Logger.Warn("resource guard: " + msg)
			g.record(Entry{Event: "rolloff", Detail: msg})
		}
		cancel()
	}
	// A halt the node wrote before it stopped is in force until the
	// first sample says otherwise.
	if h := g.Hold(); h.Halted {
		g.holds <- h
	}
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		g.Tick(ctx)
		select {
		case <-ctx.Done():
			<-done
			return
		case <-t.C:
		case <-g.kick:
		}
	}
}

func (g *Guard) deliverHolds(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case h := <-g.holds:
			// A halt a roll-off lifts within a second or two is not worth
			// two reloads of Vector: the HEC front and the agents follow
			// the hold at once, Vector after it settles. Only the latest
			// of several queued matters.
			select {
			case <-ctx.Done():
				return
			case <-time.After(settleHold):
			}
			for more := true; more; {
				select {
				case h = <-g.holds:
				default:
					more = false
				}
			}
			if g.o.OnHold != nil {
				g.o.OnHold(h)
			}
		}
	}
}

// Tick takes one sample and acts on it.
func (g *Guard) Tick(ctx context.Context) {
	g.loadSettings()
	var sample Sample
	if g.o.Prober != nil {
		sample = g.o.Prober.Sample(ctx)
	}
	now := g.o.Now().UTC()
	g.mu.Lock()
	s := g.settings
	var res []Resource
	seen := map[string]bool{}
	for _, f := range sample.FS {
		t := g.trackers[f.Key]
		if t == nil {
			t = &tracker{}
			g.trackers[f.Key] = t
		}
		res = append(res, judgeFS(t, f, s, now))
		seen[f.Key] = true
	}
	if sample.Memory.Total > 0 || sample.Memory.Error != "" {
		t := g.trackers[MemoryID]
		if t == nil {
			t = &tracker{}
			g.trackers[MemoryID] = t
		}
		res = append(res, judgeMemory(t, sample.Memory, s, now))
		seen[MemoryID] = true
	}
	for id := range g.trackers {
		if !seen[id] {
			delete(g.trackers, id)
		}
	}
	// The grace (D448-21): on the guard's first start on this node, a
	// resource already at or past critical when first measured is
	// watched only, so the upgrade does not halt what ran before it.
	var graceBegan []Grace
	var graceEnded []string
	for i := range res {
		r := &res[i]
		first := !g.measured[r.ID]
		g.measured[r.ID] = true
		if _, in := g.grace[r.ID]; first && !in && !g.graceUntil.IsZero() && !now.After(g.graceUntil) &&
			r.Level == LevelCritical && r.Pct >= r.Thresholds.Critical {
			x := Grace{ID: r.ID, Kind: r.Kind, Name: r.Name, Since: now, Pct: r.Pct}
			g.grace[r.ID] = x
			graceBegan = append(graceBegan, x)
		}
		x, in := g.grace[r.ID]
		if !in {
			continue
		}
		if why := graceEnds(*r, s, x); why != "" {
			delete(g.grace, r.ID)
			graceEnded = append(graceEnded, r.Name+": "+why)
			continue
		}
		r.Grace = true
	}
	g.status.Node, g.status.Checked, g.status.Off, g.status.Resources = g.node(), now, s.Off, res
	var diskCrit, memCrit []Resource
	for _, r := range res {
		if r.Level != LevelCritical || r.Grace {
			continue
		}
		if r.Kind == KindDisk {
			diskCrit = append(diskCrit, r)
		} else {
			memCrit = append(memCrit, r)
		}
	}
	// What holds: a critical disk always (a roll-off runs under it and
	// lifts it once there is room), critical memory when its action is
	// to halt.
	var kinds, why []string
	if !s.Off && len(diskCrit) > 0 {
		kinds = append(kinds, KindDisk)
		for _, r := range diskCrit {
			why = append(why, r.Sentence())
		}
	}
	if !s.Off && len(memCrit) > 0 && s.MemoryAction == ActionHalt {
		kinds = append(kinds, KindMemory)
		for _, r := range memCrit {
			why = append(why, r.Sentence())
		}
	}
	want := Hold{Halted: len(kinds) > 0, Kinds: kinds}
	if want.Halted {
		want.Reason = strings.Join(why, "; ")
		want.Since = g.hold.Since
		if !g.hold.Halted {
			want.Since = now
		}
	}
	changed := want.Halted != g.hold.Halted || strings.Join(want.Kinds, ",") != strings.Join(g.hold.Kinds, ",")
	prev := g.hold
	g.hold = want
	g.status.Hold = want
	g.status.Shedding = !s.Off && len(memCrit) > 0 && s.MemoryAction == ActionShed
	if !g.status.Shedding {
		g.status.Shed = nil
	}
	if g.o.Vector != nil && want.Halted {
		g.status.Vector = g.o.Vector()
	} else {
		g.status.Vector = ""
	}
	g.status.Held = heldList(want, g.status.Vector)
	g.status.NoRollOff = ""
	// A roll-off when a critical disk holds events and the action is to
	// roll off; else the halt is the fallback, and says why.
	var start *Resource
	if !s.Off && len(diskCrit) > 0 && s.DiskAction == ActionRollOff {
		for i := range diskCrit {
			r := &diskCrit[i]
			if r.EventsBytes == 0 {
				g.status.NoRollOff = fmt.Sprintf("the filesystem at %s holds no events, so a roll-off cannot free it; ingestion stays halted until there is room", r.Name)
				continue
			}
			if start == nil || r.Pct > start.Pct {
				start = r
			}
		}
		if g.o.Planner == nil {
			g.status.NoRollOff, start = "this engine cannot roll off (no ClickHouse client); ingestion stays halted", nil
		}
		if start != nil && (g.rolling != nil || now.Sub(g.lastTry) < time.Minute) {
			start = nil
		}
	}
	shed := g.status.Shedding && now.Sub(g.shedAt) >= Every/2 // every sample; a tick a moment early still counts
	if shed {
		g.shedAt = now
	}
	g.mu.Unlock()

	for _, x := range graceBegan {
		what := x.Name
		for _, r := range res {
			if r.ID == x.ID {
				what = r.Sentence()
			}
		}
		detail := what + "; it was so when resource protection first started on this node, so it is watched only and ingestion goes on as before; it is guarded once it is back at its resume point or an administrator saves the settings"
		g.o.Logger.Warn("resource guard: watching only a resource already past critical at the first start", "resource", x.Name, "pct", x.Pct)
		g.audit("guard.grace", map[string]any{"resource": x.Name, "kind": x.Kind, "pct": x.Pct, "state": "begin"})
		g.record(Entry{Event: "grace", Kind: x.Kind, Resource: x.Name, Detail: detail})
	}
	for _, e := range graceEnded {
		g.o.Logger.Info("resource guard: a resource watched only since the first start is guarded again", "why", e)
		g.audit("guard.grace", map[string]any{"detail": e, "state": "end"})
		g.record(Entry{Event: "grace-end", Detail: "guarded again: " + e})
	}
	if changed {
		g.announce(prev, want, now, res)
		select {
		case g.holds <- want:
		default:
			g.o.Logger.Warn("resource guard: the hold's listeners are behind; the latest hold is delivered next")
		}
	}
	if start != nil {
		g.startRollOff(ctx, *start, rollTarget(*start, s), "system", s)
	}
	if shed && g.o.Shed != nil {
		if did := g.o.Shed(ctx); did != "" {
			g.mu.Lock()
			g.status.Shed = append([]string{did}, g.status.Shed...)
			if len(g.status.Shed) > 5 {
				g.status.Shed = g.status.Shed[:5]
			}
			g.mu.Unlock()
			g.o.Logger.Warn("resource guard: memory is critical; shed load", "did", did)
			g.audit("guard.shed", map[string]any{"did": did})
			g.record(Entry{Event: "shed", Kind: KindMemory, Detail: did})
		}
	}
	g.countUDP(ctx, want, now)
	g.takeRequest(ctx)
	g.writeStatus(now)
}

// rollTarget is the share an automatic roll-off brings a filesystem to:
// its resume point, or, when the forecast raised it to critical before
// the threshold, under its warning (the forecast acts only past the
// warning, so the resume point would leave it held).
func rollTarget(r Resource, s Settings) float64 {
	if r.Early && r.Pct < s.Disk.Critical {
		return max(min(s.Disk.Resume, s.Disk.Warn-5), 5)
	}
	return s.Disk.Resume
}

// heldList says what is held back where while halted.
func heldList(h Hold, vector string) []string {
	if !h.Halted {
		return nil
	}
	out := []string{
		fmt.Sprintf("HEC: senders are answered 503 with Retry-After %d s and keep their events", RetryAfter),
		"agents: told to pause; they keep their file positions and send when ingestion resumes",
		"connector inputs: not polled; they resume from where they stopped",
	}
	if vector == "" {
		out = append(out,
			"file and journald inputs: stopped; they resume from their checkpoints",
			"TCP and HTTP inputs: not listening; senders that queue keep their events and reconnect",
			"UDP inputs: listening, but what arrives is dropped and counted (UDP senders cannot be asked to wait)")
	} else {
		out = append(out, "Vector's inputs: still taking events ("+vector+")")
	}
	return out
}

// announce logs, audits and records a change of the hold.
func (g *Guard) announce(prev, now Hold, at time.Time, res []Resource) {
	if now.Halted {
		g.o.Logger.Error("resource guard: ingestion halted", "kinds", strings.Join(now.Kinds, ","), "reason", now.Reason)
		g.audit("guard.halt", map[string]any{"kinds": now.Kinds, "reason": now.Reason})
		g.record(Entry{Event: "halt", Kind: strings.Join(now.Kinds, ","), Detail: now.Reason})
		return
	}
	dur := at.Sub(prev.Since).Round(time.Second)
	g.mu.Lock()
	dropped := g.status.UDPDropped
	g.status.UDPDropped, g.status.UDPCounted = 0, false
	g.udpAt = time.Time{}
	g.mu.Unlock()
	// What the resources that held it are at now, then why it halted.
	var cur []string
	for _, r := range res {
		// The resources that held it: a memory, or a filesystem its
		// reason names.
		if slices.Contains(prev.Kinds, r.Kind) && (r.Kind == KindMemory || strings.Contains(prev.Reason, "filesystem at "+r.Name+" ")) {
			cur = append(cur, r.Sentence())
		}
	}
	detail := fmt.Sprintf("resumed after %s: %s (it halted as %s)", dur, strings.Join(cur, "; "), prev.Reason)
	if dropped > 0 {
		detail += fmt.Sprintf("; %d UDP events were dropped while halted", dropped)
	}
	g.o.Logger.Info("resource guard: ingestion resumed", "halted_for", dur.String(), "udp_dropped", dropped)
	g.audit("guard.resume", map[string]any{"halted_s": int64(dur.Seconds()), "udp_dropped": dropped, "reason": prev.Reason})
	g.record(Entry{Event: "resume", Kind: strings.Join(prev.Kinds, ","), Detail: detail, Rows: dropped})
}

// countUDP reads the UDP events dropped since the halt began, every 15
// seconds while halted.
func (g *Guard) countUDP(ctx context.Context, h Hold, now time.Time) {
	if !h.Halted || g.o.UDPDropped == nil {
		return
	}
	g.mu.Lock()
	due := now.Sub(g.udpAt) >= 15*time.Second
	g.mu.Unlock()
	if !due {
		return
	}
	n, ok := g.o.UDPDropped(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	first := g.udpAt.IsZero()
	g.udpAt = now
	g.status.UDPCounted = ok
	if !ok {
		return
	}
	// Vector's counter goes on across halts (and from before this one,
	// read before its halted configuration is in): what this halt
	// dropped is what it grew by since the halt began.
	if first {
		g.udpBase = n
	}
	if n < g.udpBase {
		g.udpBase = 0 // Vector restarted: its counters began again
	}
	g.status.UDPDropped = n - g.udpBase
}

func (g *Guard) audit(event string, details map[string]any) {
	if g.o.Audit != nil {
		if details == nil {
			details = map[string]any{}
		}
		details["node"] = g.node()
		g.o.Audit(event, details)
	}
}

// writeStatus writes the status to the store when it changed in what
// matters or statusEvery passed, so the other nodes see this one.
func (g *Guard) writeStatus(now time.Time) {
	if g.o.State == nil {
		return
	}
	g.mu.Lock()
	st := g.copyStatus()
	key := statusKey(st)
	due := key != g.writtenS || now.Sub(g.written) >= statusEvery
	g.mu.Unlock()
	if !due {
		return
	}
	if err := state.Put(g.o.State, g.statusDoc(), st); err != nil {
		g.o.Logger.Warn("resource guard: the status was not written to the store; the other nodes see the last one", "err", err.Error())
		return
	}
	g.mu.Lock()
	g.written, g.writtenS = now, key
	g.mu.Unlock()
}

// statusKey is what makes a status worth writing at once: levels, the
// hold and the roll-off.
func statusKey(st Status) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v|%v|%v|%s|", st.Off, st.Halted, st.Shedding, st.Vector)
	for _, r := range st.Resources {
		fmt.Fprintf(&b, "%s=%s;", r.ID, r.Level)
	}
	for _, x := range st.Grace {
		fmt.Fprintf(&b, "|grace %s", x.ID)
	}
	if st.RollOff != nil {
		fmt.Fprintf(&b, "|%v|%s|%d", st.RollOff.Running, st.RollOff.Result, len(st.RollOff.Days))
	}
	return b.String()
}

// loadSettings reads the settings when their document changed.
func (g *Guard) loadSettings() {
	if g.o.State == nil {
		return
	}
	ver, err := g.o.State.Stat(SettingsDoc)
	if err != nil {
		return
	}
	g.mu.Lock()
	same := g.loaded && ver == g.setVer
	g.mu.Unlock()
	if same {
		return
	}
	s, v, err := ReadSettings(g.o.State)
	if err != nil {
		g.o.Logger.Warn("resource guard: the settings were not read; the last ones hold", "err", err.Error())
		return
	}
	g.mu.Lock()
	g.settings, g.setVer, g.loaded = s, v, true
	g.mu.Unlock()
}

// Resume lifts a halt an administrator asks to lift: only when every
// resource is below its critical threshold, so there is room; the
// resources held critical by the hysteresis go back to warning, and the
// next sample judges them afresh.
func (g *Guard) Resume(by string) error {
	g.mu.Lock()
	var full []string
	for _, r := range g.status.Resources {
		// A resource in its grace holds nothing back (D448-21).
		if r.Level == LevelCritical && r.Pct >= r.Thresholds.Critical && !r.Grace {
			full = append(full, r.Sentence())
		}
	}
	if len(full) > 0 {
		g.mu.Unlock()
		return fmt.Errorf("%w: %s; free space or switch the disks to roll off old logs", ErrNoRoom, strings.Join(full, "; "))
	}
	if !g.hold.Halted && !g.status.Shedding {
		g.mu.Unlock()
		return nil
	}
	for id, t := range g.trackers {
		if _, in := g.grace[id]; t.level == LevelCritical && !in {
			t.level, t.since, t.earlyAt = LevelWarning, g.o.Now().UTC(), time.Time{}
			// The forecast's samples go too, so the fill that led here
			// does not raise it again at once.
			t.points = nil
		}
	}
	g.mu.Unlock()
	g.record(Entry{Event: "resume-now", By: by, Detail: "an administrator resumed ingestion"})
	g.Kick()
	return nil
}

// Preview plans a roll-off of a filesystem (the most full critical
// one with events when fs is ""), to targetPct (the resume point when
// 0), without doing it.
func (g *Guard) Preview(ctx context.Context, fs string, targetPct float64) (Plan, error) {
	r, s, err := g.pick(fs)
	if err != nil {
		return Plan{FS: fs}, err
	}
	if targetPct <= 0 {
		targetPct = s.Disk.Resume
	}
	return g.planner(s).Plan(ctx, toFS(r), s, targetPct)
}

// RollOffNow starts a roll-off an administrator asked for: fs ""
// picks the most full filesystem with events, targetPct 0 the resume
// point. It runs in the background; the status follows it.
func (g *Guard) RollOffNow(ctx context.Context, fs string, targetPct float64, by string) (Plan, error) {
	r, s, err := g.pick(fs)
	if err != nil {
		return Plan{FS: fs}, err
	}
	if targetPct <= 0 {
		targetPct = s.Disk.Resume
	}
	g.mu.Lock()
	busy := g.rolling != nil
	g.mu.Unlock()
	if busy {
		return Plan{FS: fs}, ErrBusy
	}
	pl, err := g.planner(s).Plan(ctx, toFS(r), s, targetPct)
	if err != nil {
		return pl, err
	}
	if len(pl.Steps) == 0 {
		return pl, nil
	}
	g.startRollOff(context.WithoutCancel(ctx), r, targetPct, by, s)
	return pl, nil
}

// pick finds the filesystem a roll-off is for.
func (g *Guard) pick(fs string) (Resource, Settings, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.settings
	if g.o.Planner == nil {
		return Resource{}, s, errors.New("this engine cannot roll off: it has no ClickHouse client")
	}
	var best *Resource
	for i := range g.status.Resources {
		r := &g.status.Resources[i]
		if r.Kind != KindDisk || r.EventsBytes == 0 {
			continue
		}
		if fs != "" && r.ID != fs {
			continue
		}
		if best == nil || r.Pct > best.Pct {
			best = r
		}
	}
	if best == nil {
		if fs != "" {
			return Resource{}, s, fmt.Errorf("no filesystem %q with events on this node", fs)
		}
		return Resource{}, s, errors.New("no filesystem on this node holds events")
	}
	return *best, s, nil
}

func toFS(r Resource) FS { return r.FS() }

// FS is a filesystem resource as the sample it was judged from, for a
// plan made outside the guard (the command line's preview).
func (r Resource) FS() FS {
	return FS{Key: r.ID, Mount: r.Name, Uses: r.Uses, Total: r.Total, Used: r.Used, Avail: r.Free, Disks: r.Disks, EventsBytes: r.EventsBytes, LargestDay: r.LargestDay, Pending: r.Pending}
}

// planner is the configured planner with the exported indexes of now.
func (g *Guard) planner(s Settings) *Planner {
	p := *g.o.Planner
	if g.o.Exported != nil {
		p.Exported = g.o.Exported()
	}
	return &p
}

// startRollOff runs a roll-off in the background: step by step, each
// planned afresh on the filesystem as it is after the one before,
// until it is at targetPct or nothing more may go.
func (g *Guard) startRollOff(ctx context.Context, r Resource, targetPct float64, by string, s Settings) {
	now := g.o.Now().UTC()
	ro := &RollOffState{Running: true, FS: r.ID, Mount: r.Name, Started: now, By: by}
	g.mu.Lock()
	if g.rolling != nil {
		g.mu.Unlock()
		return
	}
	g.rolling = ro
	g.mu.Unlock()
	go g.rollOff(ctx, r, targetPct, s, ro)
}

func (g *Guard) rollOff(ctx context.Context, r Resource, targetPct float64, s Settings, ro *RollOffState) {
	p := g.planner(s)
	fs := toFS(r)
	finish := func(result, errText string) {
		g.mu.Lock()
		ro.Running, ro.Ended, ro.Result, ro.Error = false, g.o.Now().UTC(), result, errText
		g.status.RollOff = ro
		g.rolling = nil
		if errText != "" || result != "reached" {
			g.lastTry = g.o.Now()
		}
		g.mu.Unlock()
		g.Kick()
	}
	g.o.Logger.Warn("resource guard: rolling off old days", "filesystem", r.Name, "pct", r.Pct, "target_pct", targetPct, "by", ro.By)
	for i := 0; i < 400; i++ {
		if ctx.Err() != nil {
			finish("stopped", "the engine stopped")
			return
		}
		if p.BackupRunning(ctx) {
			// Waits for the backup: its parts are held until it ends.
			g.mu.Lock()
			ro.Result = "waiting for the backup ClickHouse is writing"
			g.mu.Unlock()
			select {
			case <-ctx.Done():
			case <-time.After(15 * time.Second):
			}
			continue
		}
		pl, err := p.Plan(ctx, fs, s, targetPct)
		if err != nil {
			g.o.Logger.Error("resource guard: the roll-off could not be planned", "err", err.Error())
			finish("failed", err.Error())
			return
		}
		if pl.Need == 0 && pl.Pending > 0 && fs.Used > pl.Target {
			// ClickHouse is about to free enough on its own: nothing is
			// deleted, and the next roll-off waits a minute.
			g.done(ro, "waiting for ClickHouse", pl.Note)
			finish("waiting for ClickHouse to remove the parts merges replaced ("+Human(pl.Pending)+")", "")
			return
		}
		if pl.Need == 0 {
			g.done(ro, "reached", fmt.Sprintf("the filesystem at %s is at or below %g%%", r.Name, targetPct))
			finish("reached", "")
			return
		}
		if len(pl.Steps) == 0 {
			msg := pl.Note
			if len(pl.Blocked) > 0 {
				msg += " (" + strings.Join(pl.Blocked[:min(len(pl.Blocked), 3)], "; ") + ")"
			}
			g.done(ro, "nothing more may go", msg)
			finish("nothing more may go", "")
			return
		}
		st := pl.Steps[0]
		before := fs.Used
		started := g.o.Now()
		deleted, err := p.Run(ctx, st)
		if err != nil {
			g.o.Logger.Error("resource guard: a roll-off step failed", "day", st.Day, "action", st.Action, "err", err.Error())
			g.audit("guard.rolloff", map[string]any{"day": st.Day, "action": st.Action, "ok": false, "error": err.Error(), "by": ro.By})
			g.record(Entry{Event: "rolloff-failed", Kind: KindDisk, Resource: r.Name, Detail: st.Day + ": " + err.Error(), By: ro.By})
			finish("failed", err.Error())
			return
		}
		// The space as the filesystem now reports it.
		fs = g.refresh(ctx, fs)
		freed := max(before-fs.Used, 0)
		g.mu.Lock()
		ro.Days = append(ro.Days, st.Day)
		ro.Freed += freed
		ro.Rows += deleted
		g.mu.Unlock()
		kept := map[string]int64{}
		gone := map[string]int64{}
		for _, ix := range st.Indexes {
			if ix.Keep {
				kept[ix.Index] = ix.Rows
			} else {
				gone[ix.Index] = ix.Rows
			}
		}
		// The events counted as the step ran: on a cluster another replica
		// of the shard may have taken part of the day since it was planned.
		detail := fmt.Sprintf("%s %s on %s: %d events, about %s; the filesystem freed %s", stepVerb(st.Action), st.Day, r.Name, deleted, Human(st.Bytes), Human(freed))
		g.o.Logger.Warn("resource guard: rolled off a day", "day", st.Day, "action", st.Action, "events", deleted, "bytes", st.Bytes, "freed", freed, "kept_events", st.KeptRows, "took_ms", time.Since(started).Milliseconds())
		g.audit("guard.rolloff", map[string]any{"day": st.Day, "action": st.Action, "ok": true, "events": deleted, "bytes": st.Bytes, "freed": freed,
			"deleted": gone, "kept": kept, "filesystem": r.Name, "by": ro.By})
		g.record(Entry{Event: "rolloff", Kind: KindDisk, Resource: r.Name, Detail: detail, Bytes: freed, Rows: deleted, Days: []string{st.Day}, By: ro.By})
	}
	finish("stopped", "too many steps")
}

func stepVerb(action string) string {
	if action == StepMove {
		return "moved to the cold tier"
	}
	return "deleted"
}

func (g *Guard) done(ro *RollOffState, result, msg string) {
	g.o.Logger.Info("resource guard: roll-off ended", "result", result, "days", len(ro.Days), "freed", ro.Freed, "note", msg)
}

// refresh reads a filesystem again after a step.
func (g *Guard) refresh(ctx context.Context, fs FS) FS {
	if g.o.Prober == nil {
		return fs
	}
	// ClickHouse removes a dropped part's files at once; give the
	// filesystem a moment to report it.
	select {
	case <-ctx.Done():
	case <-time.After(500 * time.Millisecond):
	}
	for _, f := range g.o.Prober.Sample(ctx).FS {
		if f.Key == fs.Key {
			return f
		}
	}
	return fs
}

// Entry is one line of a node's history.
type Entry struct {
	At       time.Time `json:"at"`
	Node     string    `json:"node"`
	Event    string    `json:"event"` // halt, resume, resume-now, rolloff, rolloff-failed, shed, settings
	Kind     string    `json:"kind,omitempty"`
	Resource string    `json:"resource,omitempty"`
	Detail   string    `json:"detail"`
	Bytes    int64     `json:"bytes,omitempty"`
	Rows     int64     `json:"rows,omitempty"`
	Days     []string  `json:"days,omitempty"`
	By       string    `json:"by,omitempty"`
}

// HistoryMax is how many entries a node keeps.
const HistoryMax = 300

// record appends an entry to the node's history.
func (g *Guard) record(e Entry) {
	if g.o.State == nil {
		return
	}
	e.At = g.o.Now().UTC()
	if err := AppendHistory(g.o.State, g.o.Node, e); err != nil {
		g.o.Logger.Warn("resource guard: the history was not written", "err", err.Error())
	}
}

// AppendHistory adds an entry to a node's history ("" is the single
// host's), newest first, keeping HistoryMax: the guard's own, and a
// change made from the command line.
func AppendHistory(st state.Store, node string, e Entry) error {
	if node == "" {
		node = "local"
	}
	e.Node = node
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	return state.Update(st, "guard/history/"+node+".json", func(data []byte) ([]byte, error) {
		var list []Entry
		if len(data) > 0 {
			if err := json.Unmarshal(data, &list); err != nil {
				list = nil // a history that does not read starts again
			}
		}
		list = append([]Entry{e}, list...)
		if len(list) > HistoryMax {
			list = list[:HistoryMax]
		}
		return state.Marshal(list)
	})
}

// Record adds an entry made outside the guard's loop (a change of the
// settings) to this node's history.
func (g *Guard) Record(e Entry) { g.record(e) }

// History reads every node's history, newest first, at most limit.
func History(st state.Store, limit int) ([]Entry, error) {
	names, err := st.List("guard/history/")
	if err != nil {
		return nil, err
	}
	var all []Entry
	for _, n := range names {
		var list []Entry
		if err := state.Get(st, n, &list); err != nil {
			continue
		}
		all = append(all, list...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].At.After(all[j].At) })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

// Nodes reads every node's last written status, by node name.
func Nodes(st state.Store) ([]Status, error) {
	names, err := st.List("guard/status/")
	if err != nil {
		return nil, err
	}
	var out []Status
	for _, n := range names {
		var s Status
		if err := state.Get(st, n, &s); err != nil || s.Node == "" {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out, nil
}

// ReadNodeStatus reads one node's last written status ("" is the single
// host's); ok is false when it never wrote one.
func ReadNodeStatus(st state.Store, node string) (Status, bool, error) {
	if node == "" {
		node = "local"
	}
	var s Status
	if err := state.Get(st, "guard/status/"+node+".json", &s); err != nil {
		return s, false, err
	}
	return s, s.Node != "", nil
}
