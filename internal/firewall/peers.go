// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// The peers: every engine keeps, per scope, the addresses it saw in the
// last day with what happened to them, and writes the most frequent to
// firewall/peers/<node>.json every five minutes, so the preview reads
// every node of a cluster from the store without calling them.

const (
	// PeersDir is where the peers files live in the state store.
	PeersDir = "firewall/peers/"
	// PeersWindow is how long an address is remembered after it was last
	// seen.
	PeersWindow = 24 * time.Hour
	// MaxPeersInMemory bounds the addresses kept per scope; the least
	// recently seen go first.
	MaxPeersInMemory = 10_000
	// MaxPeersWritten is how many addresses per scope a peers file holds,
	// the most frequent.
	MaxPeersWritten = 2_000
	// PeersEvery is how often an engine writes its peers file.
	PeersEvery = 5 * time.Minute
)

// Peer is one address on one scope.
type Peer struct {
	Address     string    `json:"address"`
	Count       int64     `json:"count"`
	Allowed     int64     `json:"allowed"`
	Refused     int64     `json:"refused"`
	WouldRefuse int64     `json:"would_refuse"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	// Forwarded says the request carried a forwarding header
	// (X-Forwarded-For or X-Real-IP), believed or not: the page warns
	// when a scope's addresses are only loopback with forwarding
	// headers, which is a local reverse proxy that is not listed as
	// trusted and makes every client look like loopback (D-FW-5).
	Forwarded bool `json:"forwarded,omitempty"`
}

// PeersFile is one node's peers file.
type PeersFile struct {
	Node    string            `json:"node"`
	Written time.Time         `json:"written"`
	Scopes  map[string][]Peer `json:"scopes"`
	// Status is the node's own view of its rules at the time of writing,
	// for Health on the other nodes and for doctor in a shell.
	Status *Status `json:"status,omitempty"`
}

type peerRec struct {
	Peer
	addr netip.Addr
}

// recorder holds the peers in memory.
type recorder struct {
	mu     sync.Mutex
	scopes map[string]map[netip.Addr]*peerRec
}

func newRecorder() *recorder {
	return &recorder{scopes: map[string]map[netip.Addr]*peerRec{}}
}

func (r *recorder) note(scope string, a netip.Addr, act Action, forwarded bool, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.scopes[scope]
	if m == nil {
		m = map[netip.Addr]*peerRec{}
		r.scopes[scope] = m
	}
	p := m[a]
	if p == nil {
		if len(m) >= MaxPeersInMemory {
			evict(m, MaxPeersInMemory/10)
		}
		p = &peerRec{addr: a, Peer: Peer{Address: a.String(), First: now}}
		m[a] = p
	}
	p.Count++
	p.Last = now
	p.Forwarded = forwarded
	switch act {
	case Allow:
		p.Allowed++
	case Refuse:
		p.Refused++
	case WouldRefuse:
		p.WouldRefuse++
	}
}

// evict drops the n least recently seen, in one pass so a scan of many
// new addresses costs one sort per n of them.
func evict(m map[netip.Addr]*peerRec, n int) {
	list := make([]*peerRec, 0, len(m))
	for _, p := range m {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Last.Before(list[j].Last) })
	for i := 0; i < n && i < len(list); i++ {
		delete(m, list[i].addr)
	}
}

// snapshot are the peers seen within the window, per scope, the most
// frequent first, at most limit per scope (0 is all); older ones are
// dropped from memory.
func (r *recorder) snapshot(now time.Time, limit int) map[string][]Peer {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]Peer{}
	for scope, m := range r.scopes {
		list := make([]Peer, 0, len(m))
		for a, p := range m {
			if now.Sub(p.Last) > PeersWindow {
				delete(m, a)
				continue
			}
			list = append(list, p.Peer)
		}
		sortPeers(list)
		if limit > 0 && len(list) > limit {
			list = list[:limit]
		}
		if len(list) > 0 {
			out[scope] = list
		}
	}
	return out
}

func sortPeers(list []Peer) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Address < list[j].Address
	})
}

// PeersName is a node's peers file in the store; a single host is
// "local".
func PeersName(node string) string {
	if node == "" {
		node = "local"
	}
	return PeersDir + node + ".json"
}

// ReadPeers reads every node's peers file.
func ReadPeers(st state.Store) ([]PeersFile, error) {
	names, err := st.List(PeersDir)
	if err != nil {
		return nil, err
	}
	var out []PeersFile
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		var f PeersFile
		if err := state.Get(st, n, &f); err != nil {
			if errors.Is(err, state.ErrNotFound) {
				continue
			}
			return nil, err
		}
		if f.Node == "" {
			f.Node = strings.TrimSuffix(strings.TrimPrefix(n, PeersDir), ".json")
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out, nil
}

// MergedPeer is an address over every node.
type MergedPeer struct {
	Peer
	Nodes []string `json:"nodes"`
}

// MergePeers adds up each scope's addresses over the nodes' files, the
// most frequent first; scope "" is every scope.
func MergePeers(files []PeersFile, scope string, window time.Duration, now time.Time) map[string][]MergedPeer {
	acc := map[string]map[string]*MergedPeer{}
	for _, f := range files {
		for sc, list := range f.Scopes {
			if scope != "" && sc != scope {
				continue
			}
			m := acc[sc]
			if m == nil {
				m = map[string]*MergedPeer{}
				acc[sc] = m
			}
			for _, p := range list {
				if window > 0 && now.Sub(p.Last) > window {
					continue
				}
				mp := m[p.Address]
				if mp == nil {
					mp = &MergedPeer{Peer: Peer{Address: p.Address, First: p.First, Last: p.Last}}
					m[p.Address] = mp
				}
				mp.Count += p.Count
				mp.Allowed += p.Allowed
				mp.Refused += p.Refused
				mp.WouldRefuse += p.WouldRefuse
				mp.Forwarded = mp.Forwarded || p.Forwarded
				if p.First.Before(mp.First) {
					mp.First = p.First
				}
				if p.Last.After(mp.Last) {
					mp.Last = p.Last
				}
				mp.Nodes = append(mp.Nodes, f.Node)
			}
		}
	}
	out := map[string][]MergedPeer{}
	for sc, m := range acc {
		list := make([]MergedPeer, 0, len(m))
		for _, p := range m {
			list = append(list, *p)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Address < list[j].Address
		})
		out[sc] = list
	}
	return out
}
