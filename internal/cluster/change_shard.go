// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Two changes that are not to one node (docs/CLUSTER.md): removing a
// whole shard, its events moved to the other shards first (#327,
// D327-1 to D327-5), and cancelling a join bundle that was not used
// (#328, D328-1 to D328-3). They plan like the changes to a node, and
// the Cluster page and the CLI show their plans the same way.

// ShardFacts is what a shard's removal found before it plans.
type ShardFacts struct {
	Shard int
	// Read is the replica of the shard the hosts were counted on, ""
	// when none could be (Error says why).
	Read  string
	Error string
	// Rows and Bytes are the shard's events and their size on disk.
	Rows  int64
	Bytes int64
	// Hosts are the shard's hosts, each with its hash.
	Hosts []HostFact
	// Disks are the data nodes of the other shards, by name: the room
	// on the volume new parts land on.
	Disks map[string]DiskFact
	// Rate is the copy rate the estimate uses, events a second; 0 is
	// MoveRate.
	Rate int64
}

// HostFact is one host on a shard.
type HostFact struct {
	Host     string
	Hash     uint64 // cityHash64(host), as ClickHouse computes it
	Rows     int64
	RawBytes int64
}

// DiskFact is the room on a node's hot volume.
type DiskFact struct {
	Free  int64
	Total int64
	Error string
}

// MoveRate is the events a second a shard's removal is estimated to
// move at: the copy through the Distributed table, its count and the
// delete together, as the test containers did it (docs/CLUSTER.md,
// "Removing a shard"); a cluster under load is slower.
const MoveRate = 20000

// ShardMove is a shard's removal's preview of its events.
type ShardMove struct {
	Shard int    `json:"shard"`
	Read  string `json:"read_on,omitempty"`
	Rows  int64  `json:"rows"`
	Bytes int64  `json:"bytes"`
	// Raw is the events' text, the sum of the hosts'.
	Raw   int64           `json:"raw_bytes"`
	Hosts []ShardHostMove `json:"hosts"`
	// Targets are the shards that take the events, with what each takes
	// and the room on each of its nodes.
	Targets []ShardTarget `json:"targets"`
	// Seconds is the estimate of the move.
	Seconds int64 `json:"seconds"`
	Rate    int64 `json:"rate"`
}

// ShardHostMove is one host and the shard the hash puts it on.
type ShardHostMove struct {
	Host     string `json:"host"`
	Rows     int64  `json:"rows"`
	RawBytes int64  `json:"raw_bytes"`
	To       int    `json:"to"`
}

// ShardTarget is one shard that takes some of the events.
type ShardTarget struct {
	Shard int   `json:"shard"`
	Hosts int   `json:"hosts"`
	Rows  int64 `json:"rows"`
	// Bytes is the estimate of what the events take on disk there: the
	// shard's bytes on disk in proportion to the rows.
	Bytes int64        `json:"bytes"`
	Nodes []TargetNode `json:"nodes"`
}

// TargetNode is the room on one node of a target shard.
type TargetNode struct {
	Node  string `json:"node"`
	Free  int64  `json:"free"`
	Total int64  `json:"total"`
	// After is the free space once the events are there.
	After int64  `json:"after"`
	Error string `json:"error,omitempty"`
}

// BundleView is a join bundle as a cancel shows it.
type BundleView struct {
	Addr     string    `json:"addr"`
	Kind     string    `json:"kind"` // replica, new-shard, ingest
	Shard    int       `json:"shard,omitempty"`
	KeeperID int       `json:"keeper_id,omitempty"`
	Node     string    `json:"node"`
	File     string    `json:"file,omitempty"`
	Made     time.Time `json:"made"`
	Expires  time.Time `json:"expires"`
	Expired  bool      `json:"expired,omitempty"`
}

// ViewJoin is a join as the page and a cancel show it.
func ViewJoin(m *Membership, j Join, now time.Time) BundleView {
	return BundleView{Addr: j.Addr, Kind: j.Kind(m), Shard: j.Shard, KeeperID: j.KeeperID, Node: j.Node, File: j.File, Made: j.Made, Expires: j.Expires, Expired: now.After(j.Expires)}
}

// The room a shard's removal leaves on each node of the shards that take
// its events: the parts land on the hot volume, and merges rewrite them
// soon after, so the move asks for its estimate times MoveHeadroom and
// refuses when less than MinFreeShare of the volume would be left;
// below WarnFreeShare it warns.
const (
	MoveHeadroom  = 1.5
	MinFreeShare  = 0.10
	WarnFreeShare = 0.20
)

// ShardName is how the confirm and the plan name a shard: "shard-2".
func ShardName(shard int) string { return "shard-" + strconv.Itoa(shard) }

// ParseShard reads a shard's number from "2" or "shard-2".
func ParseShard(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(s), "shard-"))
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%q is not a shard: give its number, such as 2", s)
	}
	return n, nil
}

func planRemoveShard(f ChangeFacts, which string) (Plan, error) {
	shard, err := ParseShard(which)
	if err != nil {
		return Plan{}, err
	}
	m := f.Membership
	nodes := m.ShardNodes(shard)
	if len(nodes) == 0 {
		return Plan{}, fmt.Errorf("the cluster has no shard %d (its shards: %s)", shard, intList(m.Shards()))
	}
	var names []string
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	p := Plan{Action: ActionRemoveShard, Node: strings.Join(names, ", "), Kind: "shard", Shard: shard}
	retiring := m.RetiringShard(shard)
	rest := without(m.InsertShards(), shard)

	// The refusals that hold whatever the shard holds.
	if f.Round != nil {
		p.Refusals = append(p.Refusals, Refusal{
			Why:    fmt.Sprintf("an upgrade to %s is under way (started on %s at %s): while the versions are mixed the cluster changes nothing", f.Round.Target, f.Round.StartedBy, f.Round.Started.UTC().Format("2006-01-02 15:04 UTC")),
			First:  "finish the round, or roll it back (docs/CLUSTER.md, \"Upgrading a cluster\")",
			Forced: true,
		})
	}
	for _, n := range m.Nodes {
		if n.Moving != "" {
			p.Refusals = append(p.Refusals, Refusal{
				Why:   fmt.Sprintf("node %s is moving to %s: a change of address has not finished", n.Name, n.Moving),
				First: fmt.Sprintf("finish it: `sudo logline cluster set-address %s %s`, or put the old address back", n.Name, n.Moving),
			})
		}
	}
	for _, r := range m.Retiring {
		if r.Shard != shard {
			p.Refusals = append(p.Refusals, Refusal{
				Why:   fmt.Sprintf("shard %d is being removed already (started on %s at %s); one shard at a time", r.Shard, r.By, r.Started.UTC().Format("2006-01-02 15:04 UTC")),
				First: fmt.Sprintf("finish that one first (Remove shard %d, `sudo logline cluster remove-shard %d`: it goes on from where it stopped)", r.Shard, r.Shard),
			})
		}
	}
	var stray []string
	for h, from := range f.RebalanceFrom {
		if from != shard {
			stray = append(stray, h)
		}
	}
	sort.Strings(stray)
	if len(stray) > 0 {
		p.Refusals = append(p.Refusals, Refusal{
			Why:   fmt.Sprintf("a rebalance stopped part-way (%s lists %s): the shards' counts this checks would change under it", "cluster/rebalance.json", strings.Join(stray, ", ")),
			First: "run the rebalance again until it finishes (Rebalance on this page, or `sudo logline cluster rebalance`)",
		})
	}
	if len(rest) == 0 {
		p.Refusals = append(p.Refusals, Refusal{
			Why:   fmt.Sprintf("shard %d is the cluster's only shard: its events would have nowhere to go", shard),
			First: "open another shard first (Add a node: a new shard's first node), or remove the nodes one at a time down to the last replica",
		})
	}
	for _, j := range m.Joins {
		if !j.Ingest && j.Shard == shard {
			p.Refusals = append(p.Refusals, Refusal{
				Why:   fmt.Sprintf("a join bundle for %s, made by %s, reserves a place on shard %d", j.Addr, j.Node, shard),
				First: fmt.Sprintf("cancel it (Cancel beside it under Join bundles, `sudo logline cluster bundle --cancel %s`), or let it be used and remove the node it makes with the shard", j.Addr),
			})
		}
	}
	for _, n := range nodes {
		if n.Name == f.This {
			others := otherEngines(m, "")
			var elsewhere []string
			for _, o := range others {
				if on := m.Node(o); on != nil && on.Shard != shard {
					elsewhere = append(elsewhere, o)
				}
			}
			first := "run it on a node of another shard, or on an ingest node"
			if len(elsewhere) > 0 {
				first = fmt.Sprintf("sign in on a node of another shard or an ingest node (%s) and remove the shard there; from a shell, `sudo logline cluster remove-shard %d` on one of them", strings.Join(elsewhere, ", "), shard)
			}
			p.Refusals = append(p.Refusals, Refusal{
				Why:   fmt.Sprintf("%s, the node this runs on, is on shard %d: its engine serves this page and runs the move, and goes with the shard", n.Name, shard),
				First: first,
			})
		}
	}
	// The Keepers: the shard's nodes go one by one, so each step must
	// keep a quorum.
	mm := m
	mm.Nodes = append([]Node(nil), m.Nodes...)
	for _, n := range nodes {
		if n.KeeperID != 0 {
			r, before, after := keeperRefusals(ChangeFacts{Membership: mm, Keepers: f.Keepers}, n, fmt.Sprintf("removing %s's Keeper", n.Name))
			p.Refusals = append(p.Refusals, r...)
			if p.KeepersBefore == 0 {
				p.KeepersBefore = before
			}
			p.KeepersAfter = after
			if len(r) > 0 {
				break
			}
		}
		_ = mm.Remove(n.Name) // cannot fail: the node is in this copy
	}
	if p.KeepersBefore == 0 {
		p.KeepersBefore = len(m.Keepers())
		p.KeepersAfter = p.KeepersBefore
	}
	// Every shard that takes events needs a replica in step to take
	// them on, and the shard itself one to read them from.
	for _, s := range rest {
		if !anyFit(f, m.ServingNodes(s)) {
			p.Refusals = append(p.Refusals, Refusal{
				Why:   fmt.Sprintf("shard %d has no replica in step (%s) to take its share of the events", s, unfitList(f, m.ServingNodes(s))),
				First: fmt.Sprintf("bring a replica of shard %d back in step (answering, writable, no more than %d s behind)", s, LagMax),
			})
		}
	}

	// The events: where each host goes, what each shard takes and has
	// room for.
	sf := f.Shard
	if sf == nil || sf.Read == "" {
		why := "it was not read"
		if sf != nil && sf.Error != "" {
			why = sf.Error
		}
		if retiring == nil || !retiring.Emptied {
			p.Refusals = append(p.Refusals, Refusal{
				Why:   fmt.Sprintf("no replica of shard %d could be read to count its events (%s)", shard, why),
				First: fmt.Sprintf("bring a replica of shard %d back in step, then preview again", shard),
			})
		}
	}
	mv := &ShardMove{Shard: shard, Targets: []ShardTarget{}, Hosts: []ShardHostMove{}}
	if sf != nil && sf.Read != "" && len(rest) > 0 {
		mv.Read, mv.Rows, mv.Bytes = sf.Read, sf.Rows, sf.Bytes
		byShard := map[int]*ShardTarget{}
		for _, s := range rest {
			t := &ShardTarget{Shard: s}
			byShard[s] = t
		}
		var hostRows int64
		for _, h := range sf.Hosts {
			to := TargetShard(h.Hash, rest)
			mv.Hosts = append(mv.Hosts, ShardHostMove{Host: h.Host, Rows: h.Rows, RawBytes: h.RawBytes, To: to})
			mv.Raw += h.RawBytes
			hostRows += h.Rows
			t := byShard[to]
			t.Hosts++
			t.Rows += h.Rows
		}
		sort.Slice(mv.Hosts, func(i, j int) bool {
			if mv.Hosts[i].Rows != mv.Hosts[j].Rows {
				return mv.Hosts[i].Rows > mv.Hosts[j].Rows
			}
			return mv.Hosts[i].Host < mv.Hosts[j].Host
		})
		rate := sf.Rate
		if rate <= 0 {
			rate = MoveRate
		}
		mv.Rate = rate
		mv.Seconds = (hostRows + rate - 1) / rate
		for _, s := range rest {
			t := byShard[s]
			if hostRows > 0 {
				t.Bytes = int64(float64(sf.Bytes) * float64(t.Rows) / float64(hostRows))
			}
			for _, n := range m.ServingNodes(s) {
				d, ok := sf.Disks[n.Name]
				tn := TargetNode{Node: n.Name, Free: d.Free, Total: d.Total, Error: d.Error}
				if !ok {
					tn.Error = "not asked"
				}
				need := int64(float64(t.Bytes) * MoveHeadroom)
				tn.After = d.Free - t.Bytes
				switch {
				case tn.Error != "":
					if t.Rows > 0 {
						p.Refusals = append(p.Refusals, Refusal{
							Why:   fmt.Sprintf("the room on %s (shard %d) could not be read (%s), and it would take about %s", n.Name, s, tn.Error, humanBytes(t.Bytes)),
							First: fmt.Sprintf("bring %s back, then preview again", n.Name),
						})
					}
				case t.Rows > 0 && float64(d.Free-need) < MinFreeShare*float64(d.Total):
					p.Refusals = append(p.Refusals, Refusal{
						Why:   fmt.Sprintf("shard %d cannot hold its share: %s has %s free of %s, and the %s it would take (about %s on disk, with room for the merges after) would leave less than %d%% of its disk free", s, n.Name, humanBytes(d.Free), humanBytes(d.Total), plural(t.Rows, "event"), humanBytes(t.Bytes), int(MinFreeShare*100)),
						First: fmt.Sprintf("give %s more disk (or shorten retention so less moves), then preview again", n.Name),
					})
				case t.Rows > 0 && float64(d.Free-need) < WarnFreeShare*float64(d.Total):
					p.Warnings = append(p.Warnings, fmt.Sprintf("%s (shard %d) will have about %s of %s free afterwards: under %d%% of its disk.", n.Name, s, humanBytes(tn.After), humanBytes(d.Total), int(WarnFreeShare*100)))
				}
				t.Nodes = append(t.Nodes, tn)
			}
			mv.Targets = append(mv.Targets, *t)
		}
		p.Move = mv
	}

	// The steps.
	resumed := ""
	if retiring != nil {
		resumed = fmt.Sprintf(" (its removal started on %s at %s and goes on from where it stopped)", retiring.By, retiring.Started.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if retiring == nil {
		p.Steps = append(p.Steps, fmt.Sprintf("Take shard %d out of the Distributed table's routing: the membership marks it as being removed, and within ten seconds every node's cluster.xml lists it with weight 0, so no new insert reaches it; searches still read it.", shard))
	} else if !retiring.Emptied {
		p.Steps = append(p.Steps, fmt.Sprintf("Shard %d is out of the routing already%s.", shard, resumed))
	}
	if retiring == nil || !retiring.Emptied {
		p.Steps = append(p.Steps, "Wait until every node's ClickHouse has the new weights (system.clusters on each node that answers) and its queue of inserts for the shard is empty.")
		moveText := fmt.Sprintf("Move the shard's events host by host with the rebalance's journal: copy each host's rows through events_all, which routes them to the shard the hash picks among %s, count them there, then delete them on shard %d. A search may count a host's events twice for the seconds between its copy and its delete.", shardWords(rest), shard)
		if p.Move != nil {
			var to []string
			for _, t := range p.Move.Targets {
				to = append(to, fmt.Sprintf("shard %d takes %s of %s", t.Shard, plural(int64(t.Hosts), "host"), plural(t.Rows, "event")))
			}
			moveText = fmt.Sprintf("Move %s of %s (%s of text): %s; host by host with the rebalance's journal, each copied through events_all, counted on its new shard, then deleted on shard %d; estimated time %s. A search may count a host's events twice for the seconds between its copy and its delete.", plural(p.Move.Rows, "event"), plural(int64(len(p.Move.Hosts)), "host"), humanBytes(p.Move.Raw), strings.Join(to, ", "), shard, humanDuration(p.Move.Seconds))
		}
		p.Steps = append(p.Steps, moveText,
			fmt.Sprintf("Count shard %d: nothing may be left on it. A host that reached it before the routing changed is moved in another pass.", shard),
			fmt.Sprintf("Take shard %d out of cluster.xml: the membership marks it emptied, and every node lists the shards without it within ten seconds.", shard))
	} else {
		p.Steps = append(p.Steps, fmt.Sprintf("Shard %d's events are on the other shards already and cluster.xml no longer lists it%s.", shard, resumed))
	}
	for _, n := range nodes {
		step := fmt.Sprintf("Remove %s: its replicated tables detached on it (its parts stay on its disk) and its replica records dropped from Keeper", n.Name)
		if n.KeeperID != 0 {
			step += fmt.Sprintf(", Keeper %d taken out of the quorum", n.KeeperID)
		}
		p.Steps = append(p.Steps, step+", then the membership without it.")
	}
	p.Steps = append(p.Steps, "Record the change: the audit log (cluster.remove_shard) and the configuration history (cluster.json).")

	p.Warnings = append(p.Warnings, keeperCountWarnings(p.KeepersAfter, p.KeepersAfter != p.KeepersBefore)...)
	for _, n := range nodes {
		if f.Leader == n.Name {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s leads the cluster: another data node takes the lease when it goes.", n.Name))
		}
	}
	if len(rest) == 1 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("Shard %d is the only shard afterwards: every data node holds every event again, and searches stop reading through the shards.", rest[0]))
	}
	for _, n := range nodes {
		p.Afterwards = append(p.Afterwards, fmt.Sprintf("On %s itself: `sudo logline uninstall` (add --purge to delete what is left on its disk), or shut the host down.", n.Name))
	}
	return p, nil
}

func planCancelBundle(f ChangeFacts, addr string) (Plan, error) {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return Plan{}, fmt.Errorf("%q is not an address: give the one the bundle was made for (`logline cluster status` lists them)", addr)
	}
	a := ip.String()
	m := f.Membership
	j := m.FindJoinAt(a)
	if j == nil {
		pending := m.Expected()
		if len(pending) == 0 {
			return Plan{}, fmt.Errorf("no bundle for %s is waiting to be used, and none is", a)
		}
		return Plan{}, fmt.Errorf("no bundle for %s is waiting to be used (bundles waiting: %s)", a, strings.Join(pending, ", "))
	}
	v := ViewJoin(&m, *j, f.Now)
	p := Plan{Action: ActionCancelBundle, Node: a, Kind: "bundle", Addr: a, Shard: j.Shard, Keeper: j.KeeperID, Bundle: &v}
	what := map[string]string{
		"ingest":    "the ingest node's place",
		"new-shard": fmt.Sprintf("Keeper id %d and shard %d, a new one", j.KeeperID, j.Shard),
		"replica":   fmt.Sprintf("Keeper id %d and a place on shard %d", j.KeeperID, j.Shard),
	}[v.Kind]
	p.Steps = append(p.Steps,
		fmt.Sprintf("Take the bundle's reservation out of the membership, which frees %s; its token then stands for nothing, so a join with the bundle is refused.", what),
		fmt.Sprintf("Wait until every node that answers no longer admits %s: within ten seconds each node's users.xml is rewritten without it.", a))
	file := "its bundle file"
	if j.File != "" {
		file = j.File
	}
	switch {
	case j.Node == f.This:
		p.Steps = append(p.Steps, fmt.Sprintf("Delete %s on %s, this node, when it is still there and is this bundle.", file, j.Node))
	case m.Node(j.Node) != nil:
		p.Steps = append(p.Steps, fmt.Sprintf("Have %s delete %s: its helper deletes the bundles it made once they are no longer in the membership, within ten seconds.", j.Node, file))
	default:
		p.Steps = append(p.Steps, fmt.Sprintf("%s, which made it, is no longer a node: delete %s there by hand if the host still has it.", j.Node, file))
	}
	p.Steps = append(p.Steps, "Record the change: the audit log (cluster.bundle_cancel) and the configuration history (cluster.json lists the bundles waiting).")
	if v.Expired {
		p.Warnings = append(p.Warnings, fmt.Sprintf("The bundle expired at %s: a join with it is refused already, and this clears its reservation.", j.Expires.UTC().Format("2006-01-02 15:04 UTC")))
	}
	p.Warnings = append(p.Warnings, fmt.Sprintf("A join running on %s at this moment fails at its last step; that host then needs `sudo logline uninstall` before it joins with a new bundle.", a))
	if len(m.Joins) == 1 {
		p.Afterwards = append(p.Afterwards, "No bundle waits any more: upgrades no longer refuse for a reserved join.")
	}
	return p, nil
}

// without is shards less one.
func without(shards []int, s int) []int {
	var out []int
	for _, x := range shards {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

func anyFit(f ChangeFacts, nodes []Node) bool {
	for _, n := range nodes {
		if r, ok := f.Replicas[n.Name]; ok && r.Fit() {
			return true
		}
	}
	return false
}

func unfitList(f ChangeFacts, nodes []Node) string {
	var out []string
	for _, n := range nodes {
		r, ok := f.Replicas[n.Name]
		switch {
		case !ok:
			out = append(out, n.Name+": not asked")
		case !r.Answering:
			out = append(out, n.Name+": not answering"+errSuffix(r.Error))
		case r.ReadOnly:
			out = append(out, n.Name+": read-only")
		default:
			out = append(out, fmt.Sprintf("%s: %d s behind", n.Name, r.Delay))
		}
	}
	return strings.Join(out, "; ")
}

func intList(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, ", ")
}

func shardWords(xs []int) string {
	switch len(xs) {
	case 0:
		return "no shard"
	case 1:
		return "shard " + strconv.Itoa(xs[0])
	}
	return "shards " + intList(xs)
}

func plural(n int64, word string) string {
	s := fmt.Sprintf("%s %s", groupDigits(n), word)
	if n != 1 {
		s += "s"
	}
	return s
}

// groupDigits writes 1234567 as 1,234,567.
func groupDigits(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// humanBytes writes a size as the CLI does: 1.5 GiB.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// humanDuration writes an estimate in words: "under a minute", "about 4
// minutes", "about 2 hours".
func humanDuration(s int64) string {
	switch {
	case s < 60:
		return "under a minute"
	case s < 2*3600:
		min := (s + 59) / 60
		if min == 1 {
			return "about a minute"
		}
		return fmt.Sprintf("about %d minutes", min)
	}
	return fmt.Sprintf("about %d hours", (s+1800)/3600)
}
