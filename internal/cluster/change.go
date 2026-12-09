// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// A change to a node of the cluster (docs/CLUSTER.md, "Removing a node,
// draining it, changing its address"): what `logline cluster remove`,
// `drain`, `undrain` and `set-address` do, and the Cluster page's
// actions through them. PlanChange works out, from what the command
// found, what the change would do step by step, what it refuses and
// what to do first; the preview (--dry-run, the page's preview) is that
// plan, and the change itself runs it. Nothing here touches a host.

// Action is a change to one node.
type Action string

const (
	ActionRemove     Action = "remove"
	ActionDrain      Action = "drain"
	ActionUndrain    Action = "undrain"
	ActionSetAddress Action = "set-address"
	// ActionRemoveShard removes a whole shard, its events moved to the
	// other shards first (#327); the node is the shard's number.
	ActionRemoveShard Action = "remove-shard"
	// ActionCancelBundle cancels a join bundle not yet used (#328); the
	// node is the address the bundle was made for.
	ActionCancelBundle Action = "bundle-cancel"
)

// ParseAction reads an action's name.
func ParseAction(s string) (Action, error) {
	switch a := Action(s); a {
	case ActionRemove, ActionDrain, ActionUndrain, ActionSetAddress, ActionRemoveShard, ActionCancelBundle:
		return a, nil
	}
	return "", fmt.Errorf("%q is not a change to a node: remove, drain, undrain or set-address", s)
}

// KeeperFact is one Keeper as the command found it.
type KeeperFact struct {
	Answering bool   // in the quorum: leader, follower or standalone
	State     string // what mntr said
	Error     string
}

// ReplicaFact is one data node's events replica as the command found it.
type ReplicaFact struct {
	Answering bool
	ReadOnly  bool
	Delay     int // seconds behind
	Error     string
}

// Fit says whether the replica could take the shard's work: it answers,
// is writable and is no more than LagMax behind, as the search picker
// judges it.
func (r ReplicaFact) Fit() bool { return r.Answering && !r.ReadOnly && r.Delay <= LagMax }

// ChangeFacts is what the command found before it plans.
type ChangeFacts struct {
	Membership Membership
	// This is the node the command runs on (the node the page is signed
	// in to, for the page's actions).
	This string
	// Keepers by id; a Keeper missing from the map was not asked and
	// counts as not answering.
	Keepers map[int]KeeperFact
	// Replicas are the data nodes' events replicas, by node name.
	Replicas map[string]ReplicaFact
	// Leader is the engine the lease names, "" when none.
	Leader string
	// Round is the upgrade round under way, nil when none.
	Round *UpgradeRound
	// Rebalancing are the hosts a rebalance that stopped part-way left in
	// its journal; RebalanceFrom is the shard each was moving from.
	Rebalancing   []string
	RebalanceFrom map[string]int
	// Seen is when each node's engine last recorded its versions; a node
	// missing has no record.
	Seen map[string]time.Time
	Now  time.Time
	// Force passes the refusals an operator may pass from a shell: the
	// upgrade round, and a node's engine not heard from (a node gone for
	// good).
	Force bool
	// Shard is what a shard's removal found on the shard and on the
	// shards that would take its events; nil for the other changes.
	Shard *ShardFacts
	// Admitting are the nodes whose ClickHouse still admits a cancelled
	// bundle's address (the cancel's own look, not a refusal).
	Admitting []string
}

// Refusal is one reason a change does not go ahead, with what to do
// first.
type Refusal struct {
	Why   string `json:"why"`
	First string `json:"first"`
	// Forced says --force passes it.
	Forced bool `json:"forced,omitempty"`
}

// Plan is a change worked out: the node, what it is, the steps, the
// refusals, the warnings and what to do on the node afterwards.
type Plan struct {
	Action  Action `json:"action"`
	Node    string `json:"node"`
	Kind    string `json:"kind"` // data, ingest, engine, witness
	Addr    string `json:"addr"`
	NewAddr string `json:"new_addr,omitempty"`
	Shard   int    `json:"shard,omitempty"`
	Keeper  int    `json:"keeper,omitempty"`
	// This says the node is the one the command runs on.
	This bool `json:"this,omitempty"`
	// Drained says the node is drained already.
	Drained bool `json:"drained,omitempty"`
	// Answering says the node's ClickHouse answered (a data node's
	// replica, or any node's for set-address); a removal of a node that
	// does not answer drops its records from Keeper without it.
	Answering  bool      `json:"answering"`
	Steps      []string  `json:"steps"`
	Refusals   []Refusal `json:"refusals,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"`
	First      []string  `json:"first,omitempty"`
	Afterwards []string  `json:"afterwards,omitempty"`
	// Keepers is the Keeper count before and after.
	KeepersBefore int `json:"keepers_before,omitempty"`
	KeepersAfter  int `json:"keepers_after,omitempty"`
	// Move is a shard's removal's preview of its events: the hosts, where
	// the hash puts each, what each shard takes and has room for, and
	// the time it takes.
	Move *ShardMove `json:"move,omitempty"`
	// Bundle is the join a cancel takes back.
	Bundle *BundleView `json:"bundle,omitempty"`
}

// Refused says whether the plan has a refusal that stands.
func (p Plan) Refused() bool { return len(p.Refusals) > 0 }

// Title is the plan's one-line name: "Remove node b (data, shard 1)".
func (p Plan) Title() string {
	what := p.Kind
	if p.Shard != 0 {
		what += fmt.Sprintf(", shard %d", p.Shard)
	}
	if p.Keeper != 0 {
		what += fmt.Sprintf(", Keeper %d", p.Keeper)
	}
	switch p.Action {
	case ActionSetAddress:
		return fmt.Sprintf("Change node %s's address (%s) from %s to %s", p.Node, what, p.Addr, p.NewAddr)
	case ActionDrain:
		return fmt.Sprintf("Drain node %s (%s)", p.Node, what)
	case ActionUndrain:
		return fmt.Sprintf("Return node %s (%s) to service", p.Node, what)
	case ActionRemoveShard:
		return fmt.Sprintf("Remove shard %d (%s)", p.Shard, p.Node)
	case ActionCancelBundle:
		return fmt.Sprintf("Cancel the join bundle for %s", p.Addr)
	}
	return fmt.Sprintf("Remove node %s (%s)", p.Node, what)
}

// Text is the plan as the CLI prints it: the preview --dry-run shows and
// the change prints before it starts.
func (p Plan) Text() string {
	var b strings.Builder
	b.WriteString(p.Title() + "\n")
	list := func(head string, items []string, numbered bool) {
		if len(items) == 0 {
			return
		}
		b.WriteString("\n" + head + "\n")
		for i, s := range items {
			if numbered {
				fmt.Fprintf(&b, "  %d. %s\n", i+1, s)
			} else {
				fmt.Fprintf(&b, "  - %s\n", s)
			}
		}
	}
	if len(p.Refusals) > 0 {
		b.WriteString("\nRefused:\n")
		for _, r := range p.Refusals {
			fmt.Fprintf(&b, "  - %s\n    First: %s\n", r.Why, r.First)
		}
	}
	list("What to do first:", p.First, false)
	if p.Refused() {
		list("What it would do, in order:", p.Steps, true)
	} else {
		list("What happens, in order:", p.Steps, true)
	}
	list("Warnings:", p.Warnings, false)
	list("Afterwards:", p.Afterwards, false)
	return b.String()
}

// kind names what a node is, for the plan.
func kind(n Node) string {
	switch {
	case n.Has(RoleData):
		return "data"
	case n.Has(RoleWitness):
		return "witness"
	case n.Has(RoleIngest):
		return "ingest"
	}
	return "engine"
}

// majority is how many votes a quorum of n Keepers needs.
func majority(n int) int { return n/2 + 1 }

// keeperRefusals checks that the quorum survives taking Keeper k out:
// the change itself is committed by the Keepers as they are (a majority
// of them must answer), and the Keepers left must still make a quorum
// among themselves. A set-address takes the Keeper out and puts it back,
// so the same check holds for the moment between.
func keeperRefusals(f ChangeFacts, target Node, what string) (refusals []Refusal, before, after int) {
	keepers := f.Membership.Keepers()
	before = len(keepers)
	var answeringAll, answeringRest int
	var restNames, down []string
	for _, k := range keepers {
		fact := f.Keepers[k.KeeperID]
		if fact.Answering {
			answeringAll++
		}
		if k.KeeperID == target.KeeperID {
			continue
		}
		restNames = append(restNames, fmt.Sprintf("%d (%s)", k.KeeperID, k.Name))
		if fact.Answering {
			answeringRest++
		} else {
			why := fact.Error
			if why == "" {
				why = "not in the quorum"
			}
			down = append(down, fmt.Sprintf("Keeper %d (%s): %s", k.KeeperID, k.Name, why))
		}
	}
	after = before - 1
	if after == 0 {
		refusals = append(refusals, Refusal{
			Why:   fmt.Sprintf("Keeper %d on %s is the cluster's only Keeper: without it no replica is writable", target.KeeperID, target.Name),
			First: "add a data node or a witness (Add a node), so another Keeper holds the quorum",
		})
		return refusals, before, after
	}
	downText := ""
	if len(down) > 0 {
		downText = " (" + strings.Join(down, "; ") + ")"
	}
	if answeringAll < majority(before) {
		refusals = append(refusals, Refusal{
			Why:   fmt.Sprintf("%s changes the Keepers' configuration, which %d of the %d Keepers must agree to, and %d answer%s", what, majority(before), before, answeringAll, downText),
			First: "bring the Keepers back (Health, Cluster status), or wait for them",
		})
	}
	if answeringRest < majority(after) {
		refusals = append(refusals, Refusal{
			Why:   fmt.Sprintf("without Keeper %d the Keepers left, %s, would have %d of %d answering, short of the %d a quorum needs: the replicas would be read-only%s", target.KeeperID, strings.Join(restNames, ", "), answeringRest, after, majority(after), downText),
			First: "bring the Keepers that are down back, or add a witness (Add a node) so the quorum holds without this one",
		})
	}
	return refusals, before, after
}

// shardRefusals checks that a data node's shard keeps a replica in step
// without it: one that is not drained and is fit.
func shardRefusals(f ChangeFacts, target Node, what string) []Refusal {
	var others, fit, unfit []string
	for _, n := range f.Membership.ShardNodes(target.Shard) {
		if n.Name == target.Name {
			continue
		}
		others = append(others, n.Name)
		r, ok := f.Replicas[n.Name]
		switch {
		case n.IsDrained():
			unfit = append(unfit, n.Name+": drained")
		case !ok:
			unfit = append(unfit, n.Name+": not asked")
		case r.Fit():
			fit = append(fit, n.Name)
		case !r.Answering:
			unfit = append(unfit, n.Name+": not answering"+errSuffix(r.Error))
		case r.ReadOnly:
			unfit = append(unfit, n.Name+": read-only")
		default:
			unfit = append(unfit, fmt.Sprintf("%s: %d s behind", n.Name, r.Delay))
		}
	}
	if len(others) == 0 {
		first := fmt.Sprintf("add a replica of shard %d (Add a node: a replica, shard %d), wait until it is in step on this page, then come back", target.Shard, target.Shard)
		if len(f.Membership.Shards()) > 1 {
			first += fmt.Sprintf("; or retire the whole shard (Remove shard %d under Shards, `sudo logline cluster remove-shard %d`), which moves its events to the other shards first", target.Shard, target.Shard)
		}
		return []Refusal{{
			Why:   fmt.Sprintf("%s holds shard %d alone: it is the shard's last replica, and %s would lose the shard's events", target.Name, target.Shard, what),
			First: first,
		}}
	}
	if len(fit) == 0 {
		return []Refusal{{
			Why:   fmt.Sprintf("no other replica of shard %d is in step to take over (%s)", target.Shard, strings.Join(unfit, "; ")),
			First: fmt.Sprintf("bring %s back in step (answering, writable, no more than %d s behind)", strings.Join(others, " or "), LagMax),
		}}
	}
	return nil
}

func errSuffix(e string) string {
	if e == "" {
		return ""
	}
	return " (" + e + ")"
}

// commonRefusals are the ones every change shares: the upgrade round,
// another change under way, a rebalance that stopped part-way (for a
// data node).
func commonRefusals(f ChangeFacts, target Node, a Action) []Refusal {
	var out []Refusal
	if f.Round != nil {
		out = append(out, Refusal{
			Why:    fmt.Sprintf("an upgrade to %s is under way (started on %s at %s): while the versions are mixed the cluster changes nothing", f.Round.Target, f.Round.StartedBy, f.Round.Started.UTC().Format("2006-01-02 15:04 UTC")),
			First:  "finish the round, or roll it back (docs/CLUSTER.md, \"Upgrading a cluster\"); from a shell, --force passes this when the node is gone for good",
			Forced: true,
		})
	}
	for _, n := range f.Membership.Nodes {
		if n.Moving != "" && !(a == ActionSetAddress && n.Name == target.Name) {
			out = append(out, Refusal{
				Why:   fmt.Sprintf("node %s is moving to %s: a change of address has not finished", n.Name, n.Moving),
				First: fmt.Sprintf("finish it: `sudo logline cluster set-address %s %s` (it goes on from where it stopped), or put the old address back with `sudo logline cluster set-address %s %s`", n.Name, n.Moving, n.Name, n.Addr),
			})
		}
	}
	for _, r := range f.Membership.Retiring {
		if a == ActionRemoveShard && r.Shard == target.Shard {
			continue
		}
		out = append(out, Refusal{
			Why:   fmt.Sprintf("shard %d is being removed (started on %s at %s): its events are moving, and the counts that removal checks would change under this", r.Shard, r.By, r.Started.UTC().Format("2006-01-02 15:04 UTC")),
			First: fmt.Sprintf("let it finish, or run it again until it does (Remove shard %d, `sudo logline cluster remove-shard %d`: it goes on from where it stopped)", r.Shard, r.Shard),
		})
	}
	if target.Has(RoleData) && len(f.Rebalancing) > 0 && a != ActionUndrain {
		out = append(out, Refusal{
			Why:   fmt.Sprintf("a rebalance stopped part-way (%s lists %s): the shards' counts it checks would change under it", "cluster/rebalance.json", strings.Join(f.Rebalancing, ", ")),
			First: "run the rebalance again until it finishes (Rebalance on this page, or `sudo logline cluster rebalance`)",
		})
	}
	return out
}

// engineHeard checks that the node's engine is running, for the changes
// it carries out on its own side (a set-address on another node).
func engineHeard(f ChangeFacts, target Node) []Refusal {
	seen, ok := f.Seen[target.Name]
	if ok && f.Now.Sub(seen) <= NodeVersionsStale {
		return nil
	}
	why := fmt.Sprintf("node %s's engine has not recorded itself in the last %s", target.Name, NodeVersionsStale)
	if !ok {
		why = fmt.Sprintf("node %s's engine has no record in the store", target.Name)
	}
	return []Refusal{{
		Why:    why + ": it rewrites the node's own files and restarts its ClickHouse for the new address, so it must be running",
		First:  fmt.Sprintf("start it (`sudo systemctl start logline` on %s), or run `sudo logline cluster set-address %s ADDRESS` on %s itself, which does that side directly", target.Name, target.Name, target.Name),
		Forced: true,
	}}
}

// otherNames lists the nodes with an engine other than the one named,
// for "sign in on another node".
func otherEngines(m Membership, not string) []string {
	var out []string
	for _, n := range m.With(RoleEngine) {
		if n.Name != not {
			out = append(out, n.Name)
		}
	}
	return out
}

// PlanChange works out a change to node from the facts: the steps, the
// refusals and what to do first. An error is a request that is not one
// (no such node, an address that is not an address); a refusal is a
// request the cluster cannot take now, said in the plan.
func PlanChange(f ChangeFacts, a Action, node, addr string) (Plan, error) {
	switch a {
	case ActionRemoveShard:
		p, err := planRemoveShard(f, node)
		if err != nil {
			return p, err
		}
		return forced(f, p), nil
	case ActionCancelBundle:
		return planCancelBundle(f, node)
	}
	target := f.Membership.Node(node)
	if target == nil {
		var names []string
		for _, n := range f.Membership.Nodes {
			names = append(names, n.Name)
		}
		return Plan{}, fmt.Errorf("the cluster has no node named %q (its nodes: %s)", node, strings.Join(names, ", "))
	}
	t := *target
	p := Plan{Action: a, Node: t.Name, Kind: kind(t), Addr: t.Addr, Shard: t.Shard, Keeper: t.KeeperID, This: t.Name == f.This, Drained: t.IsDrained()}
	if r, ok := f.Replicas[t.Name]; ok {
		p.Answering = r.Answering
	}
	p.Refusals = append(p.Refusals, commonRefusals(f, t, a)...)
	switch a {
	case ActionRemove:
		planRemove(f, t, &p)
	case ActionDrain:
		planDrain(f, t, &p)
	case ActionUndrain:
		if !t.Has(RoleData) {
			return Plan{}, fmt.Errorf("%s is a%s %s node: only a data node is drained, so only one returns to service", t.Name, map[bool]string{true: "n", false: ""}[strings.HasPrefix(p.Kind, "i") || strings.HasPrefix(p.Kind, "e")], p.Kind)
		}
		if !t.IsDrained() {
			return Plan{}, fmt.Errorf("%s is not drained: it is in service", t.Name)
		}
		p.Steps = []string{
			fmt.Sprintf("Clear %s's drained mark in the membership: within ten seconds every node's cluster.xml lists it among shard %d's replicas again, so inserts and searches reach it, and the search pickers take it back once it is in step.", t.Name, t.Shard),
			"Record the change: the audit log (cluster.undrain) and the configuration history (cluster.json).",
		}
	case ActionSetAddress:
		if err := planSetAddress(f, t, addr, &p); err != nil {
			return Plan{}, err
		}
	default:
		return Plan{}, errors.New("unknown change")
	}
	return forced(f, p), nil
}

// forced moves the refusals --force passes to the warnings when the
// change is forced.
func forced(f ChangeFacts, p Plan) Plan {
	if !f.Force {
		return p
	}
	kept := p.Refusals[:0]
	for _, r := range p.Refusals {
		if r.Forced {
			p.Warnings = append(p.Warnings, "passed with --force: "+r.Why)
			continue
		}
		kept = append(kept, r)
	}
	p.Refusals = kept
	return p
}

func planRemove(f ChangeFacts, t Node, p *Plan) {
	if p.This {
		others := otherEngines(f.Membership, t.Name)
		first := "remove it from another node"
		if len(others) > 0 {
			first = fmt.Sprintf("sign in on another node (%s) and remove %s there; from a shell, `sudo logline cluster remove %s` on one of them", strings.Join(others, ", "), t.Name, t.Name)
		}
		p.Refusals = append(p.Refusals, Refusal{
			Why:   fmt.Sprintf("%s is the node this runs on: its engine serves this page and the command, and its state store goes with it, so the removal could not finish here", t.Name),
			First: first,
		})
	}
	record := "Record the change: the audit log (cluster.remove) and the configuration history (cluster.json)."
	switch p.Kind {
	case "data":
		p.Refusals = append(p.Refusals, shardRefusals(f, t, "removing it")...)
		if t.KeeperID != 0 {
			r, before, after := keeperRefusals(f, t, "removing it")
			p.Refusals = append(p.Refusals, r...)
			p.KeepersBefore, p.KeepersAfter = before, after
		}
		twins := twinNames(f.Membership, t)
		if !t.IsDrained() {
			p.Steps = append(p.Steps, drainSteps(f, t, twins)...)
		} else {
			p.Steps = append(p.Steps, fmt.Sprintf("%s is drained already (since %s): no inserts or searches reach it.", t.Name, t.Drained.UTC().Format("2006-01-02 15:04 UTC")),
				fmt.Sprintf("Wait until %s hold%s everything %s holds: SYSTEM SYNC REPLICA on each, then the events counted on both.", strings.Join(twins, " and "), sIf(len(twins) == 1), t.Name))
		}
		if p.Answering {
			p.Steps = append(p.Steps, fmt.Sprintf("Detach %s's replicated tables on %s (its parts stay on its disk until `logline uninstall --purge` there) and drop its replica records from Keeper, so the other replicas stop keeping its share of the replication log.", t.Name, t.Name))
		} else {
			p.Steps = append(p.Steps, fmt.Sprintf("%s does not answer: drop its replica records from Keeper from here (SYSTEM DROP REPLICA), so the other replicas stop keeping its share of the replication log. What it held and no other replica fetched before it stopped is lost with it.", t.Name))
		}
		if t.KeeperID != 0 {
			p.Steps = append(p.Steps, keeperRemoveStep(f, t))
		}
		p.Steps = append(p.Steps, membershipRemoveStep(f, t), record)
		if f.Leader == t.Name {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s leads the cluster: it gives the lease up when it is drained, and another data node takes it within ten seconds.", t.Name))
		}
		p.Warnings = append(p.Warnings, keeperCountWarnings(p.KeepersAfter, t.KeeperID != 0)...)
		p.Afterwards = append(p.Afterwards, fmt.Sprintf("On %s itself: `sudo logline uninstall` (add --purge to delete its events and configuration), or shut the host down. Until then its engine logs that it is no longer a node.", t.Name))
	case "witness":
		r, before, after := keeperRefusals(f, t, "removing it")
		p.Refusals = append(p.Refusals, r...)
		p.KeepersBefore, p.KeepersAfter = before, after
		p.Steps = append(p.Steps, keeperRemoveStep(f, t), membershipRemoveStep(f, t), record)
		p.Warnings = append(p.Warnings, keeperCountWarnings(after, true)...)
		p.Afterwards = append(p.Afterwards, fmt.Sprintf("On %s itself: `sudo systemctl disable --now logline-keeper.service logline-witness-sync.timer`, then `sudo logline uninstall`.", t.Name))
	default: // ingest or engine alone: no events, no Keeper
		p.First = append(p.First, fmt.Sprintf("Take %s out of the load balancer and point its senders at another node: from the removal on the shards refuse its inserts, and what it takes in after that waits in its Vector's buffer until the host is retired.", t.Name))
		if p.Answering {
			p.Steps = append(p.Steps, fmt.Sprintf("Detach the state table's replica on %s and drop its replica records from Keeper.", t.Name))
		} else {
			p.Steps = append(p.Steps, fmt.Sprintf("%s does not answer: drop its replica records from Keeper from here (SYSTEM DROP REPLICA); it goes at once.", t.Name))
		}
		p.Steps = append(p.Steps, membershipRemoveStep(f, t), record)
		p.Afterwards = append(p.Afterwards, fmt.Sprintf("On %s itself: `sudo logline uninstall` (add --purge to delete its configuration), or shut the host down.", t.Name))
	}
}

func sIf(one bool) string {
	if one {
		return "s"
	}
	return ""
}

// twinNames are the shard's other nodes in service.
func twinNames(m Membership, t Node) []string {
	var out []string
	for _, n := range m.ShardNodes(t.Shard) {
		if n.Name != t.Name && !n.IsDrained() {
			out = append(out, n.Name)
		}
	}
	if len(out) == 0 {
		out = []string{"the shard's other replicas"}
	}
	return out
}

func drainSteps(f ChangeFacts, t Node, twins []string) []string {
	steps := []string{
		fmt.Sprintf("Drain %s: the membership marks it drained, so within ten seconds every node's cluster.xml lists shard %d's replicas without it (inserts and searches go to %s), the search pickers skip it, and it stops standing for leader.", t.Name, t.Shard, strings.Join(twins, " and ")),
		"Wait until every node's ClickHouse has the new list (system.clusters on each node that answers).",
	}
	if f.Replicas[t.Name].Answering {
		steps = append(steps, fmt.Sprintf("Wait until %s hold%s everything %s holds: SYSTEM SYNC REPLICA on each, then the events counted on both. %s keeps replicating meanwhile, so nothing is left behind.", strings.Join(twins, " and "), sIf(len(twins) == 1), t.Name, t.Name))
	} else {
		steps = append(steps, fmt.Sprintf("%s does not answer, so nothing is compared: %s keep%s what it replicated before it stopped.", t.Name, strings.Join(twins, " and "), sIf(len(twins) == 1)))
	}
	return steps
}

func keeperRemoveStep(f ChangeFacts, t Node) string {
	var rest []string
	for _, k := range f.Membership.Keepers() {
		if k.KeeperID != t.KeeperID {
			rest = append(rest, strconv.Itoa(k.KeeperID))
		}
	}
	return fmt.Sprintf("Take Keeper %d out of the quorum (reconfig remove %d) through a Keeper that stays, then check that every remaining Keeper (%s) no longer lists it; each node's own files follow from the membership below.", t.KeeperID, t.KeeperID, strings.Join(rest, ", "))
}

func membershipRemoveStep(f ChangeFacts, t Node) string {
	return fmt.Sprintf("Remove %s from the membership: within ten seconds every node rewrites cluster.xml (the shards' replicas, the Keepers) and users.xml (%s is no longer admitted), and the witness follows within a minute. Its version record goes too.", t.Name, t.Addr)
}

func keeperCountWarnings(after int, changed bool) []string {
	if !changed || after == 0 {
		return nil
	}
	switch {
	case after < 3:
		return []string{fmt.Sprintf("%d Keeper%s afterwards: no failover while one is down. A witness on another host (Add a node: a witness) brings back the third vote.", after, map[bool]string{true: "", false: "s"}[after == 1])}
	case after%2 == 0:
		return []string{fmt.Sprintf("%d Keepers afterwards, an even count: it tolerates no more failures than %d.", after, after-1)}
	}
	return nil
}

func planDrain(f ChangeFacts, t Node, p *Plan) {
	if !t.Has(RoleData) {
		p.Refusals = append(p.Refusals, Refusal{
			Why:   fmt.Sprintf("%s is a%s %s node: it holds no events, so there is nothing to drain", t.Name, map[bool]string{true: "n", false: ""}[p.Kind == "ingest" || p.Kind == "engine"], p.Kind),
			First: "take it out of the load balancer instead, or remove it (Remove)",
		})
		return
	}
	if t.IsDrained() {
		p.Refusals = append(p.Refusals, Refusal{
			Why:   fmt.Sprintf("%s is drained already, since %s", t.Name, t.Drained.UTC().Format("2006-01-02 15:04 UTC")),
			First: fmt.Sprintf("remove it (Remove), or return it to service (`logline cluster undrain %s`)", t.Name),
		})
		return
	}
	p.Refusals = append(p.Refusals, shardRefusals(f, t, "draining it")...)
	p.Steps = append(p.Steps, drainSteps(f, t, twinNames(f.Membership, t))...)
	p.Steps = append(p.Steps, fmt.Sprintf("%s stays a replica and a Keeper: it keeps replicating, so it can be stopped for maintenance, removed (Remove), or returned to service (Return to service, `logline cluster undrain %s`) at any time.", t.Name, t.Name),
		"Record the change: the audit log (cluster.drain) and the configuration history (cluster.json).")
	if f.Leader == t.Name {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%s leads the cluster: it gives the lease up, and another data node takes it within ten seconds.", t.Name))
	}
}

func planSetAddress(f ChangeFacts, t Node, addr string, p *Plan) error {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("%q is not an address the other nodes can reach: give the node's new private IP address", addr)
	}
	newAddr := ip.String()
	p.NewAddr = newAddr
	if newAddr == t.Addr {
		return fmt.Errorf("%s is %s's address already", newAddr, t.Name)
	}
	for _, n := range f.Membership.Nodes {
		if n.Name != t.Name && (n.Addr == newAddr || n.Moving == newAddr) {
			return fmt.Errorf("%s is node %s's address", newAddr, n.Name)
		}
	}
	for _, j := range f.Membership.Joins {
		if j.Addr == newAddr {
			return fmt.Errorf("%s is reserved for a join (a bundle made by %s, good until %s)", newAddr, j.Node, j.Expires.UTC().Format("2006-01-02 15:04 UTC"))
		}
	}
	if p.Kind == "witness" {
		p.Refusals = append(p.Refusals, Refusal{
			Why:   fmt.Sprintf("%s is a witness: its Keeper's configuration is its whole job, and it holds nothing else", t.Name),
			First: fmt.Sprintf("remove it (Remove) and join it again at %s (Add a node: a witness, for %s)", newAddr, newAddr),
		})
		return nil
	}
	if t.KeeperID != 0 {
		r, before, _ := keeperRefusals(f, t, "moving its Keeper")
		p.Refusals = append(p.Refusals, r...)
		p.KeepersBefore, p.KeepersAfter = before, before
	}
	resume := t.Moving == newAddr
	if !p.This {
		p.Refusals = append(p.Refusals, engineHeard(f, t)...)
	}
	side := fmt.Sprintf("the engine on %s", t.Name)
	if p.This {
		side = "this command, on this node,"
	}
	pause := fmt.Sprintf("searches bound to %s fail for the seconds that takes and new ones go to its shard's other replicas", t.Name)
	if !t.Has(RoleData) {
		pause = "what Vector takes in waits in its buffer for the seconds that takes"
	}
	p.First = append(p.First, fmt.Sprintf("Give %s the address %s before this starts, and keep %s on it until the change is done: it answers on both while it moves. When %s is gone already and %s's ClickHouse cannot start, run `sudo logline cluster set-address %s %s` on %s itself.", t.Name, newAddr, t.Addr, t.Addr, t.Name, t.Name, newAddr, t.Name))
	if resume {
		p.Steps = append(p.Steps, fmt.Sprintf("%s is marked as moving to %s already: the change goes on from there.", t.Name, newAddr))
	} else {
		p.Steps = append(p.Steps, fmt.Sprintf("Mark %s as moving to %s: every node's ClickHouse admits %s beside %s within ten seconds, and %s adds %s to what %s's ClickHouse listens on and to its certificate, without a restart.", t.Name, newAddr, newAddr, t.Addr, side, newAddr, t.Name))
	}
	check := fmt.Sprintf("Check that %s answers at %s as itself: its ClickHouse over TLS on port %d with the cluster's CA, naming itself %s", t.Name, newAddr, HTTPSPort, t.Name)
	if t.KeeperID != 0 {
		check += fmt.Sprintf(", and its Keeper's Raft port %d", KeeperRaftPort)
	}
	p.Steps = append(p.Steps, check+". When it does not within two minutes, the mark is taken back and nothing else has changed.")
	if t.KeeperID != 0 {
		p.Steps = append(p.Steps, fmt.Sprintf("Move Keeper %d to %s: reconfig remove %d, then reconfig add server.%d=%s:%d. The quorum has %d votes for the moment; the step waits until Keeper %d follows again.", t.KeeperID, newAddr, t.KeeperID, t.KeeperID, newAddr, KeeperRaftPort, p.KeepersBefore-1, t.KeeperID))
	}
	reach := "users.xml"
	if t.Has(RoleData) {
		reach = "cluster.xml (the shard's replicas" + map[bool]string{true: ", the Keepers", false: ""}[t.KeeperID != 0] + ") and users.xml"
	}
	p.Steps = append(p.Steps,
		fmt.Sprintf("Write %s as %s's address in the membership: every node rewrites %s within ten seconds, and %s is no longer admitted.", newAddr, t.Name, reach, t.Addr),
		fmt.Sprintf("Then %s rewrites %s's own files (the listen address, the interserver host) and restarts its ClickHouse once, so the other replicas fetch from %s: %s.", side, t.Name, newAddr, pause),
		fmt.Sprintf("Check that %s's replicas are registered at %s in Keeper.", t.Name, newAddr),
		"Record the change: the audit log (cluster.set_address) and the configuration history (cluster.json).")
	p.Afterwards = append(p.Afterwards, fmt.Sprintf("%s may then leave %s. Point the load balancer and any sender that names %s at %s; the engine's own certificate for the UI is not reissued (`logline install --name` on %s adds a name).", t.Name, t.Addr, t.Addr, newAddr, t.Name))
	return nil
}
