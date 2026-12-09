// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Join is a standing invitation to the cluster: `cluster bundle` makes
// one, recording the token's hash here, the address the new host will
// have and the Keeper id it will take, and `cluster join` consumes it.
// Reserving the id at bundle time keeps two bundles made before either
// is used from handing out the same one; recording the address lets the
// data nodes admit the new host before it exists, since its join has to
// reach their ClickHouse.
type Join struct {
	Hash     string `json:"hash"` // sha256 of the token, hex
	Addr     string `json:"addr"` // the new host's private address
	KeeperID int    `json:"keeper_id"`
	// Shard is the shard the new node's events replica joins: the
	// bundling node's unless `cluster bundle --shard` or `--new-shard`
	// said otherwise. A witness takes none and the number goes unused.
	Shard int `json:"shard,omitempty"`
	// Ingest says the new node takes events and holds none (`cluster
	// bundle --ingest`): no Keeper, no shard (both 0).
	Ingest  bool      `json:"ingest,omitempty"`
	Node    string    `json:"node"` // the node that made the bundle
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	// File is where the bundle was written on the node that made it
	// (since 1.4.0), so a cancel can say which file goes; that node
	// removes it (D328-2).
	File string `json:"file,omitempty"`
}

// Kind names what the join makes: "ingest", "new-shard" or "replica".
// A witness's bundle is a replica's: the host says --witness at its
// join, so the bundle cannot tell.
func (j Join) Kind(m *Membership) string {
	switch {
	case j.Ingest:
		return "ingest"
	case len(m.ShardNodes(j.Shard)) == 0:
		return "new-shard"
	}
	return "replica"
}

// FindJoinAt is the join reserved for an address, or nil.
func (m *Membership) FindJoinAt(addr string) *Join {
	for i := range m.Joins {
		if m.Joins[i].Addr == addr {
			return &m.Joins[i]
		}
	}
	return nil
}

// CancelJoin takes the join reserved for an address out of the
// membership and returns it (`cluster bundle --cancel`, D328-1): its
// Keeper id and its shard are free again, the address is no longer
// admitted, and the bundle's token stands for nothing.
func (m *Membership) CancelJoin(addr string) (Join, error) {
	for i, j := range m.Joins {
		if j.Addr == addr {
			m.Joins = append(m.Joins[:i:i], m.Joins[i+1:]...)
			// The node that made it deletes its file on this mark: a
			// membership without the join could also be one read before
			// the join was written.
			m.Cancelled = append(m.Cancelled, CancelledJoin{Hash: j.Hash, Expires: j.Expires})
			return j, nil
		}
	}
	return Join{}, fmt.Errorf("no bundle for %s is waiting to be used", addr)
}

// CancelledJoin is a bundle cancelled before it was used, kept until it
// would have expired (D328-2).
type CancelledJoin struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// WasCancelled says whether the bundle whose token hashes to h was
// cancelled.
func (m *Membership) WasCancelled(h string) bool {
	for _, c := range m.Cancelled {
		if c.Hash == h {
			return true
		}
	}
	return false
}

// TokenHash is the hash the membership keeps of a bundle's token, for
// the node that made the bundle to tell its file from any other.
func TokenHash(token string) string { return hashToken(token) }

// JoinTTL is how long a bundle may be used after it is made.
const JoinTTL = 24 * time.Hour

// NewJoin reserves a Keeper id and a place on shard for the host at
// addr and makes the token for its join. The token goes into the
// bundle; the membership keeps its hash.
func (m *Membership) NewJoin(from, addr string, shard int, now time.Time) (token string, j Join) {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	token = hex.EncodeToString(b)
	if shard <= 0 {
		shard = 1
	}
	j = Join{Hash: hashToken(token), Addr: addr, KeeperID: m.NextKeeperID(), Shard: shard, Node: from, Made: now.UTC(), Expires: now.UTC().Add(JoinTTL)}
	m.Joins = append(m.Joins, j)
	return token, j
}

// NewIngestJoin reserves a place for an ingest node at addr: a node that
// takes events and holds none, so it has no Keeper id and no shard.
func (m *Membership) NewIngestJoin(from, addr string, now time.Time) (token string, j Join) {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	token = hex.EncodeToString(b)
	j = Join{Hash: hashToken(token), Addr: addr, Ingest: true, Node: from, Made: now.UTC(), Expires: now.UTC().Add(JoinTTL)}
	m.Joins = append(m.Joins, j)
	return token, j
}

// Consume takes the join a token stands for out of the membership and
// returns it. A token that is not there was used already or belongs to
// another cluster; an expired one is removed and refused.
func (m *Membership) Consume(token string, now time.Time) (Join, error) {
	h := hashToken(token)
	for i, j := range m.Joins {
		if j.Hash != h {
			continue
		}
		m.Joins = append(m.Joins[:i], m.Joins[i+1:]...)
		if now.After(j.Expires) {
			return j, fmt.Errorf("the bundle expired at %s; make a new one with `logline cluster bundle`", j.Expires.Format(time.RFC3339))
		}
		return j, nil
	}
	return Join{}, errors.New("the bundle's token is not in the membership: the bundle was used already, or it is from another cluster")
}

// Prune drops the joins that expired.
func (m *Membership) Prune(now time.Time) {
	kept := m.Joins[:0]
	for _, j := range m.Joins {
		if !now.After(j.Expires) {
			kept = append(kept, j)
		}
	}
	m.Joins = kept
	var cancelled []CancelledJoin
	for _, c := range m.Cancelled {
		if !now.After(c.Expires) {
			cancelled = append(cancelled, c)
		}
	}
	m.Cancelled = cancelled
}

// FindJoin returns the join a token stands for, or nil.
func (m *Membership) FindJoin(token string) *Join {
	h := hashToken(token)
	for i := range m.Joins {
		if m.Joins[i].Hash == h {
			return &m.Joins[i]
		}
	}
	return nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Bundle is the file `cluster bundle` writes for one `cluster join`:
// everything a fresh host needs to become a node. It holds the master
// key and the CA's key, so it goes to the new host over an encrypted
// channel and is deleted once used; the note says so to whoever opens it.
type Bundle struct {
	Note       string     `json:"_note"`
	Membership Membership `json:"membership"`
	From       string     `json:"from"`
	Made       time.Time  `json:"made"`
	Token      string     `json:"token"`
	Addr       string     `json:"addr"` // the host this bundle is for
	KeeperID   int        `json:"keeper_id"`
	Shard      int        `json:"shard"`            // the shard the node joins (Join.Shard)
	Ingest     bool       `json:"ingest,omitempty"` // an ingest node's bundle: no Keeper, no shard
	MasterKey  string     `json:"master_key"`       // hex, as the key file holds it
	CACert     string     `json:"ca_cert"`          // PEM
	CAKey      string     `json:"ca_key"`           // PEM
	// The ClickHouse accounts' passwords, sealed with the master key as
	// install.json holds them.
	CHPassword       string `json:"clickhouse_password"`
	CHSearchPassword string `json:"clickhouse_search_password"`
	// License is the license file's text a 1.8 node sent. Logline needs
	// no license since 1.9.0: a 1.9 node leaves it empty and ignores it.
	// Kept for the bundles of a mixed-version cluster; goes in 2.0.
	License       string `json:"license,omitempty"`
	EngineVersion string `json:"engine_version"`
}

// BundleNote is Bundle.Note.
const BundleNote = "This file holds the cluster's master key and CA key. Move it over scp, use it once with `logline cluster join --bundle`, then delete it."

// Marshal is the bundle's bytes.
func (b Bundle) Marshal() ([]byte, error) {
	b.Note = BundleNote
	return json.MarshalIndent(b, "", "  ")
}

// ParseBundle reads a bundle and checks it is whole.
func ParseBundle(data []byte) (Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return b, fmt.Errorf("bundle: %w", err)
	}
	switch {
	case b.Membership.ID == "" || len(b.Membership.Nodes) == 0:
		return b, errors.New("bundle: no membership")
	case b.Token == "" || b.Addr == "" || (b.KeeperID == 0) != b.Ingest:
		return b, errors.New("bundle: no join token")
	case b.Shard < 0:
		return b, errors.New("bundle: a shard is numbered from 1")
	case b.MasterKey == "" || b.CACert == "" || b.CAKey == "":
		return b, errors.New("bundle: no master key or CA")
	case b.CHPassword == "" || b.CHSearchPassword == "":
		return b, errors.New("bundle: no ClickHouse passwords")
	}
	if b.Shard == 0 && !b.Ingest {
		b.Shard = 1
	}
	b.Membership.normalize()
	return b, nil
}
