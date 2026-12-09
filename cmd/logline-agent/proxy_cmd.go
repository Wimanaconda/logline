// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentd"
)

const proxyUsage = `usage: logline-agent proxy show [--config FILE]
       logline-agent proxy set system|none|environment [--config FILE]
       logline-agent proxy set manual URL [--config FILE]   (or: proxy set URL)`

// proxyCommand shows or sets the agent's own proxy setting in agent.json
// (docs/AGENT.md, "Through a proxy"); a group's setting, when it has
// one, comes before it. Setting it needs root or an administrator, and
// restarts the service so it takes it.
func proxyCommand(args []string) error {
	config := agentd.DefaultConfigPath()
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config":
			if i+1 >= len(args) {
				return errors.New(proxyUsage)
			}
			config = args[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			config = strings.TrimPrefix(a, "--config=")
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		return errors.New(proxyUsage)
	}
	switch pos[0] {
	case "show":
		return proxyShow(config)
	case "set":
	default:
		return errors.New(proxyUsage)
	}
	var arg string
	switch {
	case len(pos) == 2:
		arg = pos[1]
	case len(pos) == 3 && pos[1] == agent.ProxyManual:
		arg = pos[2]
	default:
		return errors.New(proxyUsage)
	}
	p, err := agentd.ParseProxyArg(arg)
	if err != nil {
		return err
	}
	if !isAdmin() {
		return errors.New("setting the proxy rewrites agent.json: run it as root (sudo) or from an elevated prompt")
	}
	if err := agentd.SetLocalProxy(config, p); err != nil {
		return err
	}
	fmt.Printf("agent.json's proxy is now %s.\n", p.String())
	switch err := restartAgentService(); {
	case errors.Is(err, errNoService):
		fmt.Println("No installed service here: restart the agent for it to take the setting.")
	case err != nil:
		return fmt.Errorf("the setting is written, and the service did not restart (%w): restart it for the agent to take the setting", err)
	default:
		fmt.Println("The service restarted with it. A group with a proxy setting of its own comes before this one; if the engine cannot be reached this way, the agent goes back to the last setting that reached it (logline-agent proxy show).")
	}
	return nil
}

// errNoService is a host where the agent is not installed as a service.
var errNoService = errors.New("no service")

// proxyShow prints the local setting and what the agent last reported.
func proxyShow(config string) error {
	l, err := agentd.LoadLocal(config)
	if err != nil {
		return err
	}
	local := "environment (the default: the service's HTTPS_PROXY and NO_PROXY)"
	if l.Proxy != nil {
		local = l.Proxy.String()
	}
	fmt.Println("agent.json:", local)
	b, err := os.ReadFile(filepath.Join(filepath.Clean(l.StateDir), "status.json")) // #nosec G703 -- the agent's own state directory from its root-owned agent.json, and a fixed file name in it
	if err != nil {
		fmt.Println("In use: not known yet (the agent writes its status at each check-in).")
		return nil
	}
	var st struct {
		Proxy *agent.ProxyReport `json:"proxy"`
	}
	if json.Unmarshal(b, &st) != nil || st.Proxy == nil || st.Proxy.Using.Mode == "" {
		fmt.Println("In use: not reported yet.")
		return nil
	}
	fmt.Printf("In use: %s, from %s\n", st.Proxy.Using.Describe(), st.Proxy.Using.From)
	if st.Proxy.Note != "" {
		fmt.Println("Note:", st.Proxy.Note)
	}
	if st.Proxy.Falling() {
		fmt.Printf("Falling back from %s (from %s): %s\nIt tries that one again at %s.\n", st.Proxy.Wanted.Describe(), st.Proxy.Wanted.From, st.Proxy.Error, st.Proxy.RetryAt)
	}
	return nil
}
