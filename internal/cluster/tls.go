// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Encrypting the cluster's own traffic (docs/CLUSTER.md, "Encrypting the
// cluster's own traffic"; D414-15 to D414-30 in docs/review/DECISIONS.md):
// the Keepers' clients, the Keepers' Raft traffic and ClickHouse's ports
// between the nodes, moved to TLS with certificates from the cluster's
// own CA in steps the administrator starts, each reversible. Nothing
// changes on an upgrade: a membership without the fields is plain, as
// every cluster was before 1.6.0.
//
// A node's TLSLevel says what its own servers do; the membership's
// TLSState says what every client does (TLSState.Clients) and which step
// is under way. Each node renders its ClickHouse (or witness Keeper)
// configuration from the two, so one write of the membership moves the
// nodes it names, and the step that wrote it waits for each to show the
// change from the outside before it goes on. PlanTLS works out the next
// step; nothing here touches a host but the probes at the end.

// TLSLevel is how far one node's servers are.
type TLSLevel int

const (
	// TLSPlain is a node as before: certificates for the server purpose
	// alone, nothing presented by its ClickHouse as a client, the
	// Keeper's client and Raft ports in plain text.
	TLSPlain TLSLevel = 0
	// TLSCerts: the node's certificate carries the client purpose too
	// and its ClickHouse presents it to the other nodes (harmless while
	// they ask for none). A data or ingest node issues its own from the
	// cluster's CA; a witness installs one made on a data node.
	TLSCerts TLSLevel = 1
	// TLSKeeper: the node's Keeper takes clients on its TLS port beside
	// the plain one, and its Raft traffic is TLS (a Keeper of the other
	// kind cannot talk to it, so the quorum moves side once, at the step's
	// flip). An ingest node has no Keeper and is only marked.
	TLSKeeper TLSLevel = 2
	// TLSStrict: every server of the node (HTTPS, the native port over
	// TLS, the interserver port, the Keeper's ports) asks the client for a
	// certificate from the cluster's CA, and the Keeper's plain client
	// port is closed.
	TLSStrict TLSLevel = 3
)

// String names the level as the status prints it.
func (l TLSLevel) String() string {
	switch l {
	case TLSPlain:
		return "plain"
	case TLSCerts:
		return "certificates"
	case TLSKeeper:
		return "Keeper over TLS"
	case TLSStrict:
		return "certificates required"
	}
	return "level " + strconv.Itoa(int(l))
}

// KeeperSecurePort is the Keeper's client port over TLS.
const KeeperSecurePort = 9281

// MinTLSVersion is the engine every node must run before a TLS step: an
// engine before it drops the fields when it writes the membership, and
// its renderer writes the plain configuration back.
const MinTLSVersion = "1.6.0"

// TLSStepStale is how long a step record may stand before another run
// takes it over: a step that stopped (the command killed, the host
// rebooted) leaves its record behind.
const TLSStepStale = 30 * time.Minute

// TLSState is the cluster's side of the encryption.
type TLSState struct {
	// Clients says every Keeper client uses the Keepers' TLS port: each
	// ClickHouse's <zookeeper> list, the engines' probes and keeper-client.
	Clients bool `json:"clients,omitempty"`
	// Rotated is when `cluster tls rotate` ran: a data or ingest node
	// reissues a certificate issued before it, and a witness's is
	// reported as due.
	Rotated time.Time `json:"rotated,omitzero"`
	// Step is the step under way, nil when none.
	Step *TLSStep `json:"step,omitempty"`
}

// TLSStep is a step under way, for the other nodes and the page.
type TLSStep struct {
	Name    string    `json:"name"`
	By      string    `json:"by"`
	Started time.Time `json:"started"`
	// Batch restart together at At: the phase at which the quorum moves
	// to the other side (TLSPhase.Flip), so its pause is one restart's.
	Batch []string  `json:"batch,omitempty"`
	At    time.Time `json:"at,omitzero"`
	// Flip says the batch is the flip's: a node of it whose Keeper finds
	// no quorum after its restart goes back on its own.
	Flip bool `json:"flip,omitempty"`
	// Avoid are the Keepers the clients keep no session on for the
	// flip: the ones left on the old side, which the quorum leaves. A
	// session there would wait for its timeout after the flip; one on a
	// Keeper that restarts is dropped at once and opened again as soon as
	// the new side has a leader.
	Avoid []string `json:"avoid,omitempty"`
}

// TLSClients says whether the Keepers' clients use the TLS port.
func (m *Membership) TLSClients() bool { return m.TLS != nil && m.TLS.Clients }

// TLSStepUnderWay is the step record, nil when none.
func (m *Membership) TLSStepUnderWay() *TLSStep {
	if m.TLS == nil {
		return nil
	}
	return m.TLS.Step
}

// TLSRotated is when the certificates were last rotated, zero when never.
func (m *Membership) TLSRotated() time.Time {
	if m.TLS == nil {
		return time.Time{}
	}
	return m.TLS.Rotated
}

// KeeperClientAddr is where a client reaches a node's Keeper: the TLS
// port once the clients moved to it, the plain one before.
func (m *Membership) KeeperClientAddr(n Node) string {
	if m.TLSClients() {
		return net.JoinHostPort(n.Addr, strconv.Itoa(KeeperSecurePort))
	}
	return KeeperAddr(n)
}

// ClientKeepers are the Keepers a client keeps its session on: every one
// but those a flip has the clients avoid, all of them when that would
// leave none.
func (m *Membership) ClientKeepers() []Node {
	all := m.Keepers()
	st := m.TLSStepUnderWay()
	if st == nil || len(st.Avoid) == 0 {
		return all
	}
	avoid := map[string]bool{}
	for _, a := range st.Avoid {
		avoid[a] = true
	}
	var out []Node
	for _, k := range all {
		if !avoid[k.Name] {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

// KeeperSecureAddr is a node's Keeper TLS client endpoint.
func KeeperSecureAddr(n Node) string {
	return net.JoinHostPort(n.Addr, strconv.Itoa(KeeperSecurePort))
}

// TLSStage names where the whole cluster is.
type TLSStage string

const (
	StagePlain   TLSStage = "plain"
	StageCerts   TLSStage = "certs"
	StageKeeper  TLSStage = "keeper"
	StageClients TLSStage = "clients"
	StageStrict  TLSStage = "strict"
)

// The steps, by name. Each enable step has its way back.
const (
	StepCerts      = "certs"
	StepKeeper     = "keeper"
	StepClients    = "clients"
	StepStrict     = "strict"
	StepStrictOff  = "strict-off"
	StepClientsOff = "clients-off"
	StepKeeperOff  = "keeper-off"
	StepCertsOff   = "certs-off"
)

// TLSSummary is the cluster's encryption in a few words.
type TLSSummary struct {
	Stage TLSStage `json:"stage"`
	// Mixed says the nodes are not all at the stage: a step is under way
	// or stopped part way (the next enable or disable goes on from there).
	Mixed bool `json:"mixed,omitempty"`
	// Encrypted says the Keepers' client and Raft traffic is TLS; the
	// ClickHouse ports between nodes always were.
	Encrypted bool `json:"encrypted"`
	// Authenticated says every node asks for a client certificate.
	Authenticated bool `json:"authenticated"`
	// Next and Back are the step enable and disable would take, "" when
	// there is none.
	Next string `json:"next,omitempty"`
	Back string `json:"back,omitempty"`
}

// TLSSummary works out the stage from the levels and the clients' flag.
func (m *Membership) TLSSummary() TLSSummary {
	lo, hi := TLSStrict, TLSPlain
	klo := TLSStrict
	for _, n := range m.Nodes {
		lo, hi = min(lo, n.TLS), max(hi, n.TLS)
		if n.KeeperID != 0 {
			klo = min(klo, n.TLS)
		}
	}
	if len(m.Nodes) == 0 {
		lo, klo = TLSPlain, TLSPlain
	}
	if len(m.Keepers()) == 0 {
		klo = lo
	}
	s := TLSSummary{Stage: StagePlain}
	level := TLSPlain
	switch {
	case m.TLSClients() && lo >= TLSStrict:
		s.Stage, level = StageStrict, TLSStrict
	case m.TLSClients() && lo >= TLSKeeper:
		s.Stage, level = StageClients, TLSKeeper
	case klo >= TLSKeeper && lo >= TLSKeeper:
		s.Stage, level = StageKeeper, TLSKeeper
	case lo >= TLSCerts:
		s.Stage, level = StageCerts, TLSCerts
	}
	s.Mixed = hi > level || (m.TLSClients() && s.Stage != StageClients && s.Stage != StageStrict) || m.TLSStepUnderWay() != nil
	s.Encrypted = m.TLSClients() && klo >= TLSKeeper
	s.Authenticated = s.Stage == StageStrict
	s.Next, s.Back = m.nextTLSStep(true), m.nextTLSStep(false)
	return s
}

// nextTLSStep is the step enable (or disable) takes from here.
func (m *Membership) nextTLSStep(enable bool) string {
	any := func(f func(Node) bool) bool {
		for _, n := range m.Nodes {
			if f(n) {
				return true
			}
		}
		return false
	}
	if enable {
		switch {
		case any(func(n Node) bool { return n.TLS < TLSCerts }):
			return StepCerts
		case any(func(n Node) bool { return n.TLS < TLSKeeper }):
			return StepKeeper
		case !m.TLSClients():
			return StepClients
		case any(func(n Node) bool { return n.TLS < TLSStrict }):
			return StepStrict
		}
		return ""
	}
	switch {
	case any(func(n Node) bool { return n.TLS >= TLSStrict }):
		return StepStrictOff
	case m.TLSClients():
		return StepClientsOff
	case any(func(n Node) bool { return n.TLS >= TLSKeeper }):
		return StepKeeperOff
	case any(func(n Node) bool { return n.TLS >= TLSCerts }):
		return StepCertsOff
	}
	return ""
}

// JoinLevel is the level a node that joins now takes: the cluster's
// stage, so it is encrypted from its first start (D414-25). ok is false
// while a step is under way or the nodes are at different levels: a join
// then waits for the step to finish.
func (m *Membership) JoinLevel() (TLSLevel, bool) {
	s := m.TLSSummary()
	if s.Mixed {
		return 0, false
	}
	switch s.Stage {
	case StageCerts:
		return TLSCerts, true
	case StageKeeper, StageClients:
		return TLSKeeper, true
	case StageStrict:
		return TLSStrict, true
	}
	return TLSPlain, true
}

// TLSKeeperFact is one Keeper as a TLS step found it.
type TLSKeeperFact struct {
	// InQuorum: leader, follower or standalone; Leader: the leader.
	InQuorum bool   `json:"in_quorum"`
	Leader   bool   `json:"leader,omitempty"`
	State    string `json:"state,omitempty"`
	// Reachable says the Keeper took the connection (it may be out of
	// the quorum: a Keeper on the other side of a flip says it is not
	// serving).
	Reachable bool `json:"reachable"`
	// Secure says its TLS port answered.
	Secure bool   `json:"secure,omitempty"`
	Error  string `json:"error,omitempty"`
}

// CertFact is a node's certificate as a step found it.
type CertFact struct {
	NotAfter time.Time `json:"not_after"`
	// Client says it carries the client purpose.
	Client bool `json:"client"`
	// Issued is its NotBefore, to tell whether a rotation reached it.
	Issued time.Time `json:"issued,omitzero"`
}

// TLSFacts is what a TLS step found before it plans.
type TLSFacts struct {
	Membership Membership
	This       string
	// Keepers by node name.
	Keepers map[string]TLSKeeperFact
	// Replicas are the data and ingest nodes' ClickHouse, by name (a data
	// node's events replica, an ingest node's answer).
	Replicas map[string]ReplicaFact
	// Versions are the engines' versions from the records (a witness's
	// from its record in Keeper), by name.
	Versions map[string]string
	// Certs are the certificates the step could read: a witness's from
	// its record in Keeper, a data or ingest node's from its HTTPS port.
	Certs map[string]CertFact
	// ClientCerts says each engine presents its client certificate (its
	// record says so).
	ClientCerts map[string]bool
	Round       *UpgradeRound
	Now         time.Time
	// Less orders two versions; nil compares them as text.
	Less func(a, b string) bool
}

// TLSPhase is a set of nodes that go to a level together.
type TLSPhase struct {
	Nodes []string `json:"nodes"`
	To    TLSLevel `json:"to"`
	// Restart says the nodes' ClickHouse (a witness's Keeper) restarts;
	// false is a reload.
	Restart bool `json:"restart"`
	// Flip says the quorum moves to the other side at this phase: no
	// quorum, so no writes, from the first restart until enough Keepers
	// of the new kind are back.
	Flip bool   `json:"flip,omitempty"`
	Says string `json:"says"`
}

// TLSPlan is a step worked out.
type TLSPlan struct {
	Step    string         `json:"step"`
	Enable  bool           `json:"enable"`
	Summary TLSSummary     `json:"summary"`
	Says    []string       `json:"says"`
	Pause   string         `json:"pause"`
	Phases  []TLSPhase     `json:"phases,omitempty"`
	Clients *bool          `json:"clients,omitempty"`
	Bundles []string       `json:"bundles,omitempty"`
	Refuse  []Refusal      `json:"refusals,omitempty"`
	Warn    []string       `json:"warnings,omitempty"`
	Levels  map[string]int `json:"levels,omitempty"`
}

// Refused says whether the plan has a refusal.
func (p TLSPlan) Refused() bool { return len(p.Refuse) > 0 }

// Title names the step.
func (p TLSPlan) Title() string {
	switch p.Step {
	case StepCerts:
		return "TLS step 1 of 4, certificates: every node gets a certificate with the client purpose and presents it"
	case StepKeeper:
		return "TLS step 2 of 4, Keeper: each Keeper opens its TLS port and speaks TLS to the others (one flip)"
	case StepClients:
		return "TLS step 3 of 4, clients: every Keeper client moves to the TLS port"
	case StepStrict:
		return "TLS step 4 of 4, strict: every node asks for a certificate and closes the Keeper's plain port"
	case StepStrictOff:
		return "TLS back from step 4: certificates no longer asked for, the Keeper's plain port open again"
	case StepClientsOff:
		return "TLS back from step 3: the Keeper clients move to the plain port"
	case StepKeeperOff:
		return "TLS back from step 2: the Keepers speak plain text again (one flip)"
	case StepCertsOff:
		return "TLS back from step 1: ClickHouse presents no client certificate"
	case "":
		return "Nothing to do"
	}
	return p.Step
}

// Text is the plan as the CLI prints it.
func (p TLSPlan) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", p.Title())
	fmt.Fprintf(&b, "  now: %s%s\n", p.Summary.Stage, map[bool]string{true: " (a step is under way or stopped part way)", false: ""}[p.Summary.Mixed])
	if len(p.Refuse) > 0 {
		b.WriteString("\nRefused:\n")
		for _, r := range p.Refuse {
			fmt.Fprintf(&b, "  - %s\n    First: %s\n", r.Why, r.First)
		}
	}
	if len(p.Says) > 0 {
		b.WriteString("\nWhat it does:\n")
		for _, s := range p.Says {
			fmt.Fprintf(&b, "  %s\n", s)
		}
	}
	if len(p.Phases) > 0 {
		b.WriteString("\nIn order:\n")
		for i, ph := range p.Phases {
			how := "reload"
			if ph.Restart {
				how = "restart"
			}
			if ph.Flip {
				how = "restart together: the flip"
			}
			fmt.Fprintf(&b, "  %d. %s (%s)\n", i+1, ph.Says, how)
		}
	}
	if p.Pause != "" {
		fmt.Fprintf(&b, "\nWrites may pause: %s\n", p.Pause)
	}
	if len(p.Warn) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, w := range p.Warn {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}
	if len(p.Bundles) > 0 {
		fmt.Fprintf(&b, "\nWitnesses without a certificate: %s (the step writes each a file to install there)\n", strings.Join(p.Bundles, ", "))
	}
	return b.String()
}

// PlanTLS works out the next step one way (enable or disable) from the
// facts: what it does, in what order, how long writes may pause, and
// what it refuses.
func PlanTLS(f TLSFacts, enable bool) TLSPlan {
	m := f.Membership
	sum := m.TLSSummary()
	step := sum.Next
	if !enable {
		step = sum.Back
	}
	p := TLSPlan{Step: step, Enable: enable, Summary: sum, Levels: map[string]int{}}
	for _, n := range m.Nodes {
		p.Levels[n.Name] = int(n.TLS)
	}
	if step == "" {
		if enable {
			p.Says = []string{"The cluster's own traffic is encrypted and every node asks for a certificate from the cluster's CA: nothing left to enable."}
		} else {
			p.Says = []string{"The cluster's own traffic is as before 1.6.0 (plain Keeper traffic): nothing left to turn off."}
		}
		p.Pause = "none"
		return p
	}
	p.refusals(f)
	switch step {
	case StepCerts:
		p.planCerts(f)
	case StepCertsOff:
		p.planCertsOff(f)
	case StepKeeper:
		p.planKeeper(f, TLSKeeper)
	case StepKeeperOff:
		p.planKeeper(f, TLSCerts)
	case StepClients, StepClientsOff:
		p.planClients(f, step == StepClients)
	case StepStrict:
		p.planStrict(f, TLSStrict)
	case StepStrictOff:
		p.planStrict(f, TLSKeeper)
	}
	return p
}

func (p *TLSPlan) refuse(why, first string) {
	p.Refuse = append(p.Refuse, Refusal{Why: why, First: first})
}

// refusals are the checks every step makes first: every node on a
// version that knows the fields, nothing else under way, every node up.
func (p *TLSPlan) refusals(f TLSFacts) {
	m := f.Membership
	less := f.Less
	if less == nil {
		less = func(a, b string) bool { return a < b }
	}
	for _, n := range m.Nodes {
		v := f.Versions[n.Name]
		switch {
		case v == "":
			p.refuse(fmt.Sprintf("node %s has no version record, so it may run an engine before %s, which writes the membership without the TLS fields", n.Name, MinTLSVersion), "sudo logline upgrade on "+n.Name+" (a witness: sudo logline upgrade --witness there, or Upgrade on its row)")
		case less(v, MinTLSVersion) && !strings.HasPrefix(v, MinTLSVersion):
			p.refuse(fmt.Sprintf("node %s runs %s; the TLS steps need %s or later on every node", n.Name, v, MinTLSVersion), "upgrade every node first (docs/CLUSTER.md, \"Upgrading a cluster\")")
		}
	}
	if f.Round != nil {
		p.refuse(fmt.Sprintf("an upgrade to %s is under way", f.Round.Target), "finish the upgrade on every node, or roll it back")
	}
	if len(m.Joins) > 0 {
		p.refuse(fmt.Sprintf("a join bundle for %s is not used yet: a node joining during a step would take the wrong configuration", m.Joins[0].Addr), "let the join finish, or cancel the bundle (logline cluster bundle-cancel)")
	}
	if len(m.Retiring) > 0 {
		p.refuse(fmt.Sprintf("shard %d is being removed", m.Retiring[0].Shard), "let the shard's removal finish")
	}
	for _, n := range m.Nodes {
		if n.Moving != "" {
			p.refuse(fmt.Sprintf("node %s is moving to %s", n.Name, n.Moving), "let the address change finish, or take it back")
		}
	}
	if st := m.TLSStepUnderWay(); st != nil && st.By != f.This && f.Now.Sub(st.Started) < TLSStepStale {
		p.refuse(fmt.Sprintf("node %s runs the step %q since %s", st.By, st.Name, st.Started.UTC().Format("15:04:05 UTC")), "wait for it to finish; a step that stopped is taken over after "+TLSStepStale.String())
	} else if st != nil {
		p.Warn = append(p.Warn, fmt.Sprintf("the step %q started on %s at %s did not finish; this one goes on from where it stopped", st.Name, st.By, st.Started.UTC().Format("2006-01-02 15:04 UTC")))
	}
	for _, n := range m.Nodes {
		if !n.Has(RoleData) && !n.Has(RoleIngest) {
			continue
		}
		r, ok := f.Replicas[n.Name]
		switch {
		case !ok || !r.Answering:
			why := "does not answer"
			if r.Error != "" {
				why += ": " + r.Error
			}
			p.refuse(fmt.Sprintf("node %s's ClickHouse %s", n.Name, why), "start it, or remove the node if it is gone for good; every node takes part in the step")
		case n.Has(RoleData) && r.ReadOnly:
			p.refuse(fmt.Sprintf("node %s's events replica is read-only", n.Name), "bring the Keepers' quorum back first (logline cluster status)")
		case n.Has(RoleData) && r.Delay > LagMax:
			p.refuse(fmt.Sprintf("node %s's events replica is %d s behind", n.Name, r.Delay), "wait until it catches up")
		}
	}
	// The Keepers: the side that holds the quorum must be whole, and a
	// Keeper on the other side of a flip that stopped must at least take
	// the connection.
	for _, k := range m.Keepers() {
		kf, ok := f.Keepers[k.Name]
		switch {
		case !ok || !kf.Reachable:
			why := "does not answer"
			if kf.Error != "" {
				why += ": " + kf.Error
			}
			p.refuse(fmt.Sprintf("Keeper %d (%s) %s", k.KeeperID, k.Name, why), "start it first: a step restarts the Keepers one at a time and needs every one")
		case !kf.InQuorum && !p.otherSide(m, k):
			p.refuse(fmt.Sprintf("Keeper %d (%s) is out of the quorum (%s)", k.KeeperID, k.Name, orState(kf.State)), "wait until it follows again (logline cluster status)")
		}
	}
}

func orState(s string) string {
	if s == "" {
		return "not serving"
	}
	return s
}

// otherSide says whether a Keeper is on the minority side of a Raft
// kind: of the Keepers, the ones at Keeper level or more speak TLS, the
// others plain, and the side with fewer is cut off until the flip.
func (p *TLSPlan) otherSide(m Membership, k Node) bool {
	secure, plain := 0, 0
	for _, x := range m.Keepers() {
		if x.TLS >= TLSKeeper {
			secure++
		} else {
			plain++
		}
	}
	if secure == 0 || plain == 0 {
		return false
	}
	maj := len(m.Keepers())/2 + 1
	mine := plain
	if k.TLS >= TLSKeeper {
		mine = secure
	}
	return mine < maj
}

func (p *TLSPlan) planCerts(f TLSFacts) {
	m := f.Membership
	var nodes, witnesses []string
	for _, n := range m.Nodes {
		if n.TLS >= TLSCerts {
			continue
		}
		if n.Has(RoleWitness) && !n.Has(RoleEngine) {
			c, ok := f.Certs[n.Name]
			if !ok || !c.Client || !c.NotAfter.After(f.Now) {
				p.Bundles = append(p.Bundles, n.Name)
				continue
			}
			witnesses = append(witnesses, n.Name)
			continue
		}
		nodes = append(nodes, n.Name)
	}
	p.Says = append(p.Says, "Every data and ingest node issues itself a certificate with the server and client purposes from the cluster's CA (it has the CA's key since its join), and its ClickHouse and engine present it to the other nodes. ClickHouse reloads its files: nothing restarts, nothing pauses, and no server asks for the certificates yet.")
	if len(nodes) > 0 {
		p.Phases = append(p.Phases, TLSPhase{Nodes: nodes, To: TLSCerts, Says: "certificates with both purposes on " + strings.Join(nodes, ", ")})
	}
	if len(witnesses) > 0 {
		p.Phases = append(p.Phases, TLSPhase{Nodes: witnesses, To: TLSCerts, Says: "the witness's installed certificate taken up on " + strings.Join(witnesses, ", ")})
	}
	if len(p.Bundles) > 0 {
		p.Says = append(p.Says, "A witness has no CA key: this step writes it a file with its certificate (/root/tls-<name>.json, root's alone) to copy there and install with `logline cluster tls install --bundle FILE`; the next enable takes it up once it is installed.")
	}
	p.Pause = "none: ClickHouse reloads its files"
}

func (p *TLSPlan) planCertsOff(f TLSFacts) {
	var nodes []string
	for _, n := range f.Membership.Nodes {
		if n.TLS >= TLSCerts {
			nodes = append(nodes, n.Name)
		}
	}
	p.Says = append(p.Says, "ClickHouse stops presenting its certificate as a client on every node (the certificates stay; nothing asks for them). ClickHouse reloads its files: nothing restarts.")
	p.Phases = append(p.Phases, TLSPhase{Nodes: nodes, To: TLSPlain, Says: "no client certificate presented by " + strings.Join(nodes, ", ")})
	p.Pause = "none: ClickHouse reloads its files"
}

// planKeeper moves every Keeper to Raft over TLS with a TLS client port
// beside the plain one (to = TLSKeeper), or back (to = TLSCerts). The
// two kinds of Raft cannot talk, so the order keeps the quorum on one
// side for as long as it can and moves it once (D414-17).
func (p *TLSPlan) planKeeper(f TLSFacts, to TLSLevel) {
	m := f.Membership
	if to == TLSKeeper {
		for _, w := range m.With(RoleWitness) {
			if w.TLS < TLSCerts {
				p.refuse(fmt.Sprintf("the witness %s has no certificate installed", w.Name), "run `logline cluster tls enable` to write its file, copy it there and run `logline cluster tls install --bundle FILE` on it")
			}
		}
	}
	leader := ""
	for name, k := range f.Keepers {
		if k.Leader {
			leader = name
		}
	}
	phases := FlipPhases(m, to, leader)
	var others []string
	for _, n := range m.Nodes {
		if n.KeeperID == 0 && (to == TLSKeeper && n.TLS < TLSKeeper || to == TLSCerts && n.TLS >= TLSKeeper) {
			others = append(others, n.Name)
		}
	}
	if len(others) > 0 {
		phases = append(phases, TLSPhase{Nodes: others, To: to, Says: "marked (no Keeper there): " + strings.Join(others, ", ")})
	}
	p.Phases = phases
	kind := "TLS"
	if to == TLSCerts {
		kind = "plain text"
	}
	if to == TLSKeeper {
		p.Says = append(p.Says, fmt.Sprintf("Each Keeper restarts once (a data node's ClickHouse, the witness's Keeper) to open its TLS client port (%d) beside the plain one (%d) and speak TLS to the other Keepers. Searches on a data node that restarts move to another replica for the moment; Vector buffers.", KeeperSecurePort, KeeperPort))
	} else {
		p.Says = append(p.Says, "Each Keeper restarts once to close its TLS client port and speak plain text to the other Keepers again.")
	}
	p.Says = append(p.Says, fmt.Sprintf("A Keeper of one kind cannot talk to one of the other, so the quorum moves to the %s side once: at the flip, a majority of the Keepers restart together at a time the step sets, after every Keeper client has moved its session to them, and writes stop until they are back and have chosen a leader. The others then restart one at a time, the leader's last.", kind))
	flip := []string{}
	for _, ph := range phases {
		if ph.Flip {
			flip = ph.Nodes
		}
	}
	if len(flip) == 0 {
		p.Pause = "about a second at each restart, while the restarted Keeper's clients move to another"
		return
	}
	fast := true
	for _, name := range flip {
		if n := m.Node(name); n != nil && n.Has(RoleData) {
			fast = false
		}
	}
	if fast {
		p.Pause = fmt.Sprintf("writes stop for about 5 to 15 s at the flip (%s: a Keeper alone restarts in a few seconds, then the new side chooses a leader); Vector buffers what arrives meanwhile and nothing is lost", strings.Join(flip, " and "))
	} else {
		p.Pause = fmt.Sprintf("writes stop for about 10 to 30 s at the flip (%s restart together: a data node's ClickHouse takes 1 to 20 s to restart, then the new side chooses a leader); Vector buffers what arrives meanwhile and nothing is lost", strings.Join(flip, " and "))
	}
	if len(m.Keepers()) == 2 {
		p.Warn = append(p.Warn, "two Keepers: both restart at the flip together, and the cluster has no quorum while either is down. A witness (cluster join --witness) makes the flip a few seconds.")
	}
}

// FlipPhases orders the Keepers' restarts from one kind of Raft to the
// other (to is TLSKeeper, or TLSCerts back): first the fewest Keepers
// that give the new kind its majority, restarted together at the step's
// time (witnesses first: a Keeper alone restarts fastest), then the rest
// one at a time, the leader last. There is no Keeper cut off ahead of
// the flip: one would fall behind the quorum, and the new side could
// commit nothing until it had caught up (D414-17, from the test
// cluster). Keepers already of the new kind count as done, so a step
// that stopped goes on from there.
func FlipPhases(m Membership, to TLSLevel, leader string) []TLSPhase {
	keepers := m.Keepers()
	n := len(keepers)
	if n == 0 {
		return nil
	}
	maj := n/2 + 1
	newKind := func(k Node) bool {
		if to >= TLSKeeper {
			return k.TLS >= TLSKeeper
		}
		return k.TLS < TLSKeeper
	}
	done := 0
	var data, witnesses []Node
	for _, k := range keepers {
		if newKind(k) {
			done++
			continue
		}
		if k.Has(RoleData) {
			data = append(data, k)
		} else {
			witnesses = append(witnesses, k)
		}
	}
	// Data nodes: followers first, the leader last.
	sort.SliceStable(data, func(i, j int) bool { return data[i].Name != leader && data[j].Name == leader })
	take := func(from *[]Node) Node {
		x := (*from)[0]
		*from = (*from)[1:]
		return x
	}
	var phases []TLSPhase
	if done < maj {
		need := maj - done
		var batch []string
		for need > 0 && len(witnesses) > 0 {
			batch = append(batch, take(&witnesses).Name)
			need--
		}
		for need > 0 && len(data) > 0 {
			batch = append(batch, take(&data).Name)
			need--
		}
		says := fmt.Sprintf("the flip: %s restart together and the quorum moves to their side", strings.Join(batch, " and "))
		if len(batch) == 1 {
			says = fmt.Sprintf("the flip: %s restarts and the quorum moves to its side", batch[0])
		}
		phases = append(phases, TLSPhase{Nodes: batch, To: to, Restart: true, Flip: true, Says: says})
	}
	rest := append(witnesses, data...)
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].Name != leader && rest[j].Name == leader })
	for _, x := range rest {
		phases = append(phases, TLSPhase{Nodes: []string{x.Name}, To: to, Restart: true, Says: fmt.Sprintf("%s restarts and joins the quorum on the new side", x.Name)})
	}
	return phases
}

func (p *TLSPlan) planClients(f TLSFacts, on bool) {
	m := f.Membership
	if on {
		for _, k := range m.Keepers() {
			if kf := f.Keepers[k.Name]; !kf.Secure {
				p.refuse(fmt.Sprintf("Keeper %d (%s) does not answer on its TLS port %d", k.KeeperID, k.Name, KeeperSecurePort), "the keeper step restarts it with the port open; run enable again")
			}
		}
		p.Says = append(p.Says, fmt.Sprintf("Every ClickHouse moves its Keeper sessions to the TLS port %d (a reload: each session is opened again, about a second), and the engines' probes, keeper-client and the witness's sync follow. The plain port stays open until the strict step, so a client left behind still works.", KeeperSecurePort))
	} else {
		p.Says = append(p.Says, fmt.Sprintf("Every ClickHouse moves its Keeper sessions back to the plain port %d (a reload), and the engines' probes, keeper-client and the witness's sync follow.", KeeperPort))
	}
	var nodes []string
	for _, n := range m.Nodes {
		nodes = append(nodes, n.Name)
	}
	v := on
	p.Clients = &v
	p.Phases = []TLSPhase{{Nodes: nodes, To: -1, Says: "the Keeper clients on every node"}}
	p.Pause = "about a second on each node, while its Keeper session is opened again"
}

// planStrict makes every server ask for a certificate and closes the
// Keeper's plain port (to = TLSStrict), or opens it again (to =
// TLSKeeper): one restart per node, the ingest nodes first, the Keeper
// leader last, so the quorum holds throughout.
func (p *TLSPlan) planStrict(f TLSFacts, to TLSLevel) {
	m := f.Membership
	if to == TLSStrict {
		for _, n := range m.With(RoleEngine) {
			if !f.ClientCerts[n.Name] {
				p.refuse(fmt.Sprintf("node %s's engine does not present a client certificate yet (its record says none)", n.Name), "wait a minute for its record, or restart its engine (sudo logline service restart engine on it)")
			}
		}
		for _, n := range m.Nodes {
			c, ok := f.Certs[n.Name]
			switch {
			case !ok:
				p.refuse(fmt.Sprintf("node %s's certificate could not be read", n.Name), "logline cluster tls status says why")
			case !c.Client:
				p.refuse(fmt.Sprintf("node %s's certificate has the server purpose alone", n.Name), "logline cluster tls rotate issues certificates with both")
			case !c.NotAfter.After(f.Now.Add(24 * time.Hour)):
				p.refuse(fmt.Sprintf("node %s's certificate expires %s", n.Name, c.NotAfter.UTC().Format("2006-01-02 15:04 UTC")), "logline cluster tls rotate first")
			}
		}
	}
	leader := ""
	for name, k := range f.Keepers {
		if k.Leader {
			leader = name
		}
	}
	var ingest, keepers, others []Node
	for _, n := range m.Nodes {
		if (to == TLSStrict) == (n.TLS >= TLSStrict) {
			continue
		}
		switch {
		case n.KeeperID != 0:
			keepers = append(keepers, n)
		case n.Has(RoleEngine):
			ingest = append(ingest, n)
		default:
			others = append(others, n)
		}
	}
	sort.SliceStable(keepers, func(i, j int) bool { return keepers[i].Name != leader && keepers[j].Name == leader })
	for _, n := range append(append(ingest, others...), keepers...) {
		says := n.Name + " restarts"
		if n.Name == leader {
			says += " last; its Keeper hands the lead to another first"
		}
		p.Phases = append(p.Phases, TLSPhase{Nodes: []string{n.Name}, To: to, Restart: true, Says: says})
	}
	if to == TLSStrict {
		p.Says = append(p.Says, fmt.Sprintf("Each node restarts once, one at a time, so that its ClickHouse (HTTPS %d, the native port %d, the interserver port %d, the Keeper's ports) asks every client for a certificate from the cluster's CA and its Keeper's plain port %d closes. The Keeper leader's node goes last, after its Keeper hands the lead to another.", HTTPSPort, TCPSecurePort, InterserverPort, KeeperPort))
		p.Says = append(p.Says, "From then on a client without a certificate from the cluster's CA is refused at the TLS handshake on those ports: the engines, the CLI, the witness's transfer and ClickHouse itself present theirs. A tool of your own that reads another node's ClickHouse over HTTPS needs a certificate too (docs/CLUSTER.md).")
	} else {
		p.Says = append(p.Says, fmt.Sprintf("Each node restarts once, one at a time, so that its ClickHouse no longer asks clients for a certificate and its Keeper's plain port %d opens again.", KeeperPort))
	}
	p.Pause = "about a second at each restart, as the Keeper clients move their sessions off the node first, and a few seconds (about 6 s on the test cluster) once, when the Keeper leader hands the lead to another before its node restarts; searches on a data node that restarts move to another replica"
	if len(m.Keepers()) < 3 {
		p.Warn = append(p.Warn, fmt.Sprintf("%d Keeper(s): a Keeper's restart costs the quorum for its length, so writes stop at each data node's restart", len(m.Keepers())))
		p.Pause = "writes stop at each Keeper's restart (fewer than three Keepers); Vector buffers"
	}
}

// ProbeKeeperTLS is ProbeKeeper over TLS: the Keeper's TLS client port,
// the server checked against the cluster's CA in conf, and the client's
// certificate presented when conf has one.
func ProbeKeeperTLS(ctx context.Context, addr string, conf *tls.Config) (KeeperInfo, error) {
	return fourLetters(ctx, addr, conf, "mntr")
}

// RequestLead asks the Keeper at addr to take the lead (`rqld`); conf
// nil is the plain port. The answer is the Keeper's own words.
func RequestLead(ctx context.Context, addr string, conf *tls.Config) (string, error) {
	conn, err := dialKeeper(ctx, addr, conf)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("rqld")); err != nil {
		return "", err
	}
	var b strings.Builder
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		b.WriteString(sc.Text())
	}
	answer := strings.TrimSpace(b.String())
	if !strings.Contains(strings.ToLower(answer), "sent") || strings.Contains(strings.ToLower(answer), "failed") {
		return answer, fmt.Errorf("the Keeper at %s did not take the request: %q", addr, answer)
	}
	return answer, nil
}

func dialKeeper(ctx context.Context, addr string, conf *tls.Config) (net.Conn, error) {
	var d net.Dialer
	var conn net.Conn
	var err error
	if conf == nil {
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		td := tls.Dialer{NetDialer: &d, Config: conf}
		conn, err = td.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline) // best effort: a connection that refuses a deadline fails on the read instead
	return conn, nil
}
