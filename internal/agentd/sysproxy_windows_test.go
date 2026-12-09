// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"testing"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestReadWinHTTP: WinHttpGetDefaultProxyConfiguration answers on this
// host, and what it answers resolves (to whatever this host's machine
// proxy is: `netsh winhttp show proxy` says which).
func TestReadWinHTTP(t *testing.T) {
	sp, err := readSystemProxy()
	if err != nil || sp.Source != "WinHTTP" {
		t.Fatalf("%+v %v", sp, err)
	}
	t.Logf("this host's WinHTTP proxy: %+v", sp)
	r := resolver{system: SystemProxyFunc(readSystemProxy)}.resolve(agent.Proxy{Mode: agent.ProxySystem}, "local")
	if r.source != "WinHTTP" || (sp.HTTPS != "" && r.proxy == nil && r.note == "") {
		t.Errorf("resolved: %+v", r)
	}
}
