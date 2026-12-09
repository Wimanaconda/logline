// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
)

// DataNodeClient opens another data node's ClickHouse over HTTPS, as the
// engine's account, trusting the tenant's CA: `cluster status` asks each
// node whether it answers. Root reads the password from install.json.
func DataNodeClient(p Paths, n cluster.Node) (*ch.Client, error) {
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return nil, err
	}
	if err := openPasswords(p, MasterKey(p), &st); err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(p.CACert())
	if err != nil {
		return nil, fmt.Errorf("CA certificate: %w", err)
	}
	u := url.URL{Scheme: "https", User: url.UserPassword(ClickHouseDBUser, st.CHPassword), Host: net.JoinHostPort(n.Addr, strconv.Itoa(cluster.HTTPSPort))}
	c, err := ch.Open(u.String(), "")
	if err != nil {
		return nil, err
	}
	if c, err = c.WithCA(ca); err != nil {
		return nil, err
	}
	// A node asks for a client certificate once the cluster's traffic is
	// authenticated (docs/CLUSTER.md, "Encrypting the cluster's own
	// traffic"); until then the one presented is not asked for.
	return c.WithClientCert(RootClientCert(p)), nil
}
