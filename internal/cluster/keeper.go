// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// KeeperInfo is what a Keeper says about itself to the four-letter
// `mntr` command on its client port.
type KeeperInfo struct {
	State           string // leader, follower, observer, standalone
	Followers       int
	SyncedFollowers int
	Version         string
}

// InQuorum says whether the Keeper takes part in a quorum: it leads or
// follows (a Keeper alone is a quorum of one).
func (k KeeperInfo) InQuorum() bool {
	return k.State == "leader" || k.State == "follower" || k.State == "standalone"
}

// ProbeKeeper asks the Keeper at addr (host:port) for its state. A
// Keeper that is not yet part of a quorum answers with no state.
func ProbeKeeper(ctx context.Context, addr string) (KeeperInfo, error) {
	return fourLetters(ctx, addr, nil, "mntr")
}

// fourLetters sends a four-letter command and reads mntr's answer; conf
// nil is the plain port.
func fourLetters(ctx context.Context, addr string, conf *tls.Config, cmd string) (KeeperInfo, error) {
	conn, err := dialKeeper(ctx, addr, conf)
	if err != nil {
		return KeeperInfo{}, err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return KeeperInfo{}, err
	}
	var info KeeperInfo
	seen := false
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			continue
		}
		seen = true
		v = strings.TrimSpace(v)
		switch k {
		case "zk_server_state":
			info.State = v
		case "zk_followers":
			info.Followers, _ = strconv.Atoi(v) // best effort: a count that does not parse reads as none
		case "zk_synced_followers":
			info.SyncedFollowers, _ = strconv.Atoi(v) // best effort: as above
		case "zk_version":
			info.Version = v
		}
	}
	if err := sc.Err(); err != nil && !seen {
		return info, err
	}
	if !seen {
		return info, fmt.Errorf("%w: the Keeper at %s", ErrKeeperNotServing, addr)
	}
	return info, nil
}

// ErrKeeperNotServing says a Keeper took the connection but is not
// serving: starting, or out of the quorum (on the other side of a TLS
// step's flip).
var ErrKeeperNotServing = errors.New("not serving yet")

// KeeperAddr is a node's Keeper client endpoint.
func KeeperAddr(n Node) string { return net.JoinHostPort(n.Addr, strconv.Itoa(KeeperPort)) }
