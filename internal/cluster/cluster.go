// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package cluster holds what a Logline cluster knows about itself: the
// membership (which hosts are in it, with what roles and addresses) and
// the leader lease the engines take turns holding (docs/CLUSTER.md).
//
// The membership is one document in the state store, so every engine
// sees the same one, and a copy on each node at /etc/logline/cluster.json
// for the root commands and for a node whose engine is not running. The
// local copy also says which node this host is.
package cluster

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Document is the membership's name in the state store.
const Document = "cluster/membership.json"

// Role is one of the jobs a node does.
type Role string

const (
	// RoleData is a ClickHouse replica of the tenant's tables.
	RoleData Role = "data"
	// RoleEngine serves the API and the UI.
	RoleEngine Role = "engine"
	// RoleIngest runs Vector and the inputs' ports.
	RoleIngest Role = "ingest"
	// RoleWitness runs a Keeper only: a third vote, so two data nodes
	// keep a quorum when one is down.
	RoleWitness Role = "witness"
)

// FullNode is the role set of a host that does everything: step one's
// `cluster init` and `cluster join` make these.
var FullNode = []Role{RoleData, RoleEngine, RoleIngest}

// Node is one member.
type Node struct {
	Name  string `json:"name"`
	Addr  string `json:"addr"` // the private address the other nodes reach it on
	Roles []Role `json:"roles"`
	// KeeperID is the node's id in the Keeper's raft configuration; 0
	// for a node that runs no Keeper (none in step one).
	KeeperID int `json:"keeper_id,omitempty"`
	// Shard is the shard a data node's events replica belongs to
	// (docs/decisions/CLUSTER-STEP-TWO.md, D129-1): the `{shard}` macro
	// in its cluster.xml and the `<shard>` of remote_servers it is a
	// replica in. Step one's nodes are shard 1, and a membership written
	// without the field reads as 1; a node with no events (a witness)
	// has 0.
	Shard int       `json:"shard,omitempty"`
	Added time.Time `json:"added"`
	// Drained is when the node was drained (`cluster drain`, D318-2): a
	// data node that stays a replica, so it keeps replicating, but takes
	// no inserts, searches or shard work. cluster.xml leaves it out of
	// its shard's replicas, the search pickers skip it and its engine
	// gives up the leader lease. Zero is a node in service.
	Drained time.Time `json:"drained,omitzero"`
	// Moving is the address the node is taking while `cluster
	// set-address` runs (D318-4): every node's ClickHouse admits it
	// beside Addr, and the node itself listens on it, until the change
	// is written as Addr or taken back.
	Moving string `json:"moving,omitempty"`
	// TLS is how far the node's own servers are along the encryption of
	// the cluster's traffic (tls.go; docs/CLUSTER.md, "Encrypting the
	// cluster's own traffic"): 0 plain, as before 1.6.0.
	TLS TLSLevel `json:"tls,omitempty"`
}

// IsDrained says whether the node is drained.
func (n Node) IsDrained() bool { return !n.Drained.IsZero() }

// Has says whether the node has a role.
func (n Node) Has(r Role) bool {
	for _, have := range n.Roles {
		if have == r {
			return true
		}
	}
	return false
}

// Membership is the cluster: its identity and its nodes.
type Membership struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	// Interserver is the credential the replicas fetch parts from each
	// other with, sealed with the master key in the document and the
	// local copy (secrets.Key.Seal with purpose Interserver).
	Interserver string `json:"interserver"`
	Nodes       []Node `json:"nodes"`
	// Joins are the bundles made and not yet used (join.go); Cancelled
	// the ones cancelled, until they would have expired.
	Joins     []Join          `json:"joins,omitempty"`
	Cancelled []CancelledJoin `json:"cancelled,omitempty"`
	// Retiring are the shards being removed (`cluster remove-shard`,
	// D327-1): out of the Distributed table's routing while their events
	// move to the other shards, then out of cluster.xml altogether until
	// their last node leaves the membership.
	Retiring []RetiringShard `json:"retiring,omitempty"`
	// TLS is the cluster's side of the encryption of its own traffic
	// (tls.go): whether the Keepers' clients use the TLS port, the
	// certificates' rotation and the step under way. Nil is plain.
	TLS *TLSState `json:"tls,omitempty"`
}

// RetiringShard is a shard on its way out of the cluster.
type RetiringShard struct {
	Shard   int       `json:"shard"`
	Started time.Time `json:"started"`
	// By is the node that runs the removal.
	By string `json:"by"`
	// Emptied says its events are on the other shards: cluster.xml no
	// longer lists it, so nothing reads it, and its nodes go next.
	Emptied bool `json:"emptied,omitempty"`
}

// RetiringShard is the removal of a shard under way, or nil.
func (m *Membership) RetiringShard(shard int) *RetiringShard {
	for i := range m.Retiring {
		if m.Retiring[i].Shard == shard {
			return &m.Retiring[i]
		}
	}
	return nil
}

// ListedShards are the shards cluster.xml lists in remote_servers, in
// the order it lists them: every shard but one whose events moved away
// on its way out (D327-2). The Distributed table numbers shards by this
// order (its _shard_num is the place in this list, from 1), so a gap in
// the membership's numbers left by a removed shard costs nothing.
func (m *Membership) ListedShards() []int {
	var out []int
	for _, s := range m.Shards() {
		if r := m.RetiringShard(s); r != nil && r.Emptied {
			continue
		}
		out = append(out, s)
	}
	return out
}

// InsertShards are the shards an insert through the Distributed table
// can reach, in remote_servers order: the listed ones but those being
// removed, which cluster.xml lists with weight 0. The shard a host's
// events go to is InsertShards()[cityHash64(host) % len], since
// ClickHouse gives each shard as many slots as its weight, in order.
func (m *Membership) InsertShards() []int {
	var out []int
	for _, s := range m.ListedShards() {
		if m.RetiringShard(s) == nil {
			out = append(out, s)
		}
	}
	return out
}

// ShardAt is the membership's number of the shard at place pos (from 1)
// of ListedShards, as the Distributed table's _shard_num names it; 0
// when there is none.
func (m *Membership) ShardAt(pos int) int {
	listed := m.ListedShards()
	if pos < 1 || pos > len(listed) {
		return 0
	}
	return listed[pos-1]
}

// PlaceOf is a shard's place (from 1) in ListedShards, 0 when it is not
// listed.
func (m *Membership) PlaceOf(shard int) int {
	for i, s := range m.ListedShards() {
		if s == shard {
			return i + 1
		}
	}
	return 0
}

// TargetShard is the shard the hash h of a host (cityHash64(host), as
// ClickHouse computes it) sends the host's events to among shards, in
// remote_servers order with weight 1 each; 0 when there is none.
func TargetShard(h uint64, shards []int) int {
	if len(shards) == 0 {
		return 0
	}
	return shards[h%uint64(len(shards))]
}

// Local is the copy on a node: the membership and which node this is.
type Local struct {
	Membership
	This string `json:"this"`
}

// Interserver is the Seal purpose of Membership.Interserver.
const Interserver = "cluster.interserver"

// Ports every node uses; the operator's firewall lets the nodes reach
// each other on them (docs/CLUSTER.md).
const (
	// HTTPSPort is ClickHouse's HTTPS interface, for the other engines'
	// searches and health probes.
	HTTPSPort = 8443
	// TCPSecurePort is ClickHouse's native interface over TLS, for the
	// cluster's own queries between replicas.
	TCPSecurePort = 9440
	// InterserverPort is where a replica fetches parts from another, over
	// TLS with the interserver credential.
	InterserverPort = 9010
	// KeeperPort is the Keeper's client port; KeeperRaftPort is where the
	// Keepers talk to each other.
	KeeperPort     = 9181
	KeeperRaftPort = 9234
)

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// ValidName says whether a node or cluster name is one: lower-case
// letters, digits and hyphens, 1 to 32 characters, not starting or
// ending with a hyphen. Names go into ClickHouse macros and paths, so
// they are kept plain.
func ValidName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("%q is not a name: lower-case letters, digits and hyphens, up to 32 characters, not starting or ending with a hyphen", name)
	}
	return nil
}

// NewID makes a cluster id: twelve hex characters, random.
func NewID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	return hex.EncodeToString(b)
}

// Node returns the member with the name, or nil.
func (m *Membership) Node(name string) *Node {
	for i := range m.Nodes {
		if m.Nodes[i].Name == name {
			return &m.Nodes[i]
		}
	}
	return nil
}

// Add puts a node into the membership; a name or address already there
// is refused, as is a node whose name or address is not one. A data
// node without a shard is on shard 1; a node without events has none.
func (m *Membership) Add(n Node) error {
	if err := ValidName(n.Name); err != nil {
		return err
	}
	if ip := net.ParseIP(n.Addr); ip == nil {
		return fmt.Errorf("%q is not an IP address", n.Addr)
	}
	if len(n.Roles) == 0 {
		return errors.New("a node needs at least one role")
	}
	if n.Shard < 0 {
		return fmt.Errorf("shard %d: a shard is numbered from 1", n.Shard)
	}
	n.Shard = shardOf(n)
	for _, have := range m.Nodes {
		if have.Name == n.Name {
			return fmt.Errorf("the cluster already has a node named %s", n.Name)
		}
		if have.Addr == n.Addr {
			return fmt.Errorf("%s is already node %s's address", n.Addr, have.Name)
		}
		if n.KeeperID != 0 && have.KeeperID == n.KeeperID {
			return fmt.Errorf("keeper id %d is already node %s's", n.KeeperID, have.Name)
		}
	}
	m.Nodes = append(m.Nodes, n)
	return nil
}

// Remove takes a node out of the membership; a name that is not there
// is an error.
func (m *Membership) Remove(name string) error {
	for i := range m.Nodes {
		if m.Nodes[i].Name == name {
			shard := shardOf(m.Nodes[i])
			m.Nodes = append(m.Nodes[:i:i], m.Nodes[i+1:]...)
			// The last node of a shard being removed takes the shard's
			// removal record with it.
			if shard != 0 && len(m.ShardNodes(shard)) == 0 {
				kept := m.Retiring[:0]
				for _, r := range m.Retiring {
					if r.Shard != shard {
						kept = append(kept, r)
					}
				}
				m.Retiring = kept
				if len(m.Retiring) == 0 {
					m.Retiring = nil
				}
			}
			return nil
		}
	}
	return fmt.Errorf("the cluster has no node named %s", name)
}

// shardOf is the shard a node is on once the membership's rule is
// applied: a data node's, 1 when none was written; nothing for a node
// without events.
func shardOf(n Node) int {
	if !n.Has(RoleData) {
		return 0
	}
	if n.Shard == 0 {
		return 1
	}
	return n.Shard
}

// normalize writes the shard rule into a parsed membership, so a
// document from before shards reads as one shard, numbered 1.
func (m *Membership) normalize() {
	for i := range m.Nodes {
		m.Nodes[i].Shard = shardOf(m.Nodes[i])
	}
	for i := range m.Joins {
		if m.Joins[i].Shard == 0 && !m.Joins[i].Ingest {
			m.Joins[i].Shard = 1
		}
	}
}

// Shards are the shard numbers the data nodes are on, ascending.
func (m *Membership) Shards() []int {
	seen := map[int]bool{}
	var out []int
	for _, n := range m.Nodes {
		if s := shardOf(n); s != 0 && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Ints(out)
	return out
}

// ShardNodes are the data nodes of one shard, in membership order.
func (m *Membership) ShardNodes(shard int) []Node {
	var out []Node
	for _, n := range m.Nodes {
		if shardOf(n) == shard {
			out = append(out, n)
		}
	}
	return out
}

// ServingNodes are the data nodes of one shard that take its inserts
// and searches: the ones not drained. A shard whose every node is
// drained (which `cluster drain` refuses to make) keeps them all, so the
// shard stays reachable.
func (m *Membership) ServingNodes(shard int) []Node {
	all := m.ShardNodes(shard)
	var out []Node
	for _, n := range all {
		if !n.IsDrained() {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

// Sharded says whether the events table is split: more than one shard.
func (m *Membership) Sharded() bool { return len(m.Shards()) > 1 }

// NextShard is one past the highest shard in use or reserved by a
// pending join: the number `cluster bundle --new-shard` hands out.
func (m *Membership) NextShard() int {
	next := 1
	for _, n := range m.Nodes {
		if s := shardOf(n); s >= next {
			next = s + 1
		}
	}
	for _, j := range m.Joins {
		if j.Shard >= next {
			next = j.Shard + 1
		}
	}
	return next
}

// NextKeeperID is one past the highest Keeper id in use or reserved by a
// pending join, 1 for the first.
func (m *Membership) NextKeeperID() int {
	next := 1
	for _, n := range m.Nodes {
		if n.KeeperID >= next {
			next = n.KeeperID + 1
		}
	}
	for _, j := range m.Joins {
		if j.KeeperID >= next {
			next = j.KeeperID + 1
		}
	}
	return next
}

// With returns the nodes that have a role, in membership order.
func (m *Membership) With(r Role) []Node {
	var out []Node
	for _, n := range m.Nodes {
		if n.Has(r) {
			out = append(out, n)
		}
	}
	return out
}

// Keepers returns the nodes that run a Keeper, by id.
func (m *Membership) Keepers() []Node {
	var out []Node
	for _, n := range m.Nodes {
		if n.KeeperID != 0 {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeeperID < out[j].KeeperID })
	return out
}

// Addrs returns every node's address, in membership order.
func (m *Membership) Addrs() []string {
	out := make([]string, 0, len(m.Nodes))
	for _, n := range m.Nodes {
		out = append(out, n.Addr)
	}
	return out
}

// Expected is the addresses of the hosts with a join pending: they are
// admitted to ClickHouse before they are nodes, so their joins can
// reach it.
func (m *Membership) Expected() []string {
	out := make([]string, 0, len(m.Joins))
	for _, j := range m.Joins {
		out = append(out, j.Addr)
	}
	return out
}

// MovingAddrs are the addresses nodes are taking (Node.Moving): they
// are admitted beside the nodes' own while a set-address runs.
func (m *Membership) MovingAddrs() []string {
	var out []string
	for _, n := range m.Nodes {
		if n.Moving != "" {
			out = append(out, n.Moving)
		}
	}
	return out
}

// Quorum says whether the Keepers can lose one and keep a majority:
// three or more of them.
func (m *Membership) Quorum() bool { return len(m.Keepers()) >= 3 }

// Marshal is the document's bytes, indented so the local copy reads well.
func (m Membership) Marshal() ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}

// Parse reads a membership document; a node or join written before
// shards had a number reads as shard 1.
func Parse(data []byte) (Membership, error) {
	var m Membership
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("cluster membership: %w", err)
	}
	if m.ID == "" || len(m.Nodes) == 0 {
		return m, errors.New("cluster membership: no id or no nodes")
	}
	if err := m.Validate(); err != nil {
		return m, fmt.Errorf("cluster membership: %w", err)
	}
	m.normalize()
	return m, nil
}

// idPattern is a cluster id as NewID makes one.
var idPattern = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

// Validate checks what a membership read from outside (the state store,
// Keeper, the engine's request to the root helper, a node's copy) says
// before anything renders files from it: root writes ClickHouse's and
// Keeper's configuration with the names and addresses in it, so each
// must be what Add lets in, a name or an IP address, never text that
// could close an element or a comment (#417, D417-16).
func (m Membership) Validate() error {
	if !idPattern.MatchString(m.ID) {
		return fmt.Errorf("%q is not a cluster id", m.ID)
	}
	if m.Name != "" {
		if err := ValidName(m.Name); err != nil {
			return fmt.Errorf("the cluster's name: %w", err)
		}
	}
	for _, n := range m.Nodes {
		if err := ValidName(n.Name); err != nil {
			return fmt.Errorf("a node: %w", err)
		}
		if net.ParseIP(n.Addr) == nil {
			return fmt.Errorf("node %s: %q is not an IP address", n.Name, n.Addr)
		}
		if n.Moving != "" && net.ParseIP(n.Moving) == nil {
			return fmt.Errorf("node %s: %q is not an IP address", n.Name, n.Moving)
		}
	}
	for _, j := range m.Joins {
		if j.Addr != "" && net.ParseIP(j.Addr) == nil {
			return fmt.Errorf("a join: %q is not an IP address", j.Addr)
		}
		if j.Node != "" {
			if err := ValidName(j.Node); err != nil {
				return fmt.Errorf("a join: %w", err)
			}
		}
	}
	return nil
}

// Marshal is the local copy's bytes.
func (l Local) Marshal() ([]byte, error) {
	return json.MarshalIndent(l, "", "  ")
}

// Self is this node's entry, or nil when the copy does not name one.
func (l *Local) Self() *Node { return l.Membership.Node(l.This) }

// ParseLocal reads a node's copy.
func ParseLocal(data []byte) (Local, error) {
	var l Local
	if err := json.Unmarshal(data, &l); err != nil {
		return l, fmt.Errorf("cluster.json: %w", err)
	}
	if l.ID == "" || len(l.Nodes) == 0 {
		return l, errors.New("cluster.json: no id or no nodes")
	}
	if err := l.Validate(); err != nil {
		return l, fmt.Errorf("cluster.json: %w", err)
	}
	if l.This != "" && l.Self() == nil {
		return l, fmt.Errorf("cluster.json: this node, %s, is not in the membership", l.This)
	}
	l.normalize()
	return l, nil
}

// ReadLocal reads the copy at path. A missing file is a host that is not
// in a cluster: ok false and no error.
func ReadLocal(path string) (l Local, ok bool, err error) {
	data, err := os.ReadFile(path) // #nosec G304 -- cluster.json, the install's own file
	if errors.Is(err, os.ErrNotExist) {
		return Local{}, false, nil
	}
	if err != nil {
		return Local{}, false, err
	}
	l, err = ParseLocal(data)
	if err != nil {
		return Local{}, false, err
	}
	return l, true, nil
}

// Summary is one line per node, for `cluster status` and the install
// summary.
func (m Membership) Summary() string {
	var b strings.Builder
	for _, n := range m.Nodes {
		roles := make([]string, len(n.Roles))
		for i, r := range n.Roles {
			roles[i] = string(r)
		}
		fmt.Fprintf(&b, "  %-16s %-15s %s", n.Name, n.Addr, strings.Join(roles, ", "))
		if s := shardOf(n); s != 0 {
			fmt.Fprintf(&b, ", shard %d", s)
		}
		if n.KeeperID != 0 {
			fmt.Fprintf(&b, " (keeper %d)", n.KeeperID)
		}
		if n.IsDrained() {
			fmt.Fprintf(&b, ", drained since %s", n.Drained.UTC().Format("2006-01-02 15:04 UTC"))
		}
		if n.Moving != "" {
			fmt.Fprintf(&b, ", moving to %s", n.Moving)
		}
		b.WriteString("\n")
	}
	return b.String()
}
