// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentbuilds"
)

// windowsBuildDir is a directory of agent builds with a stand-in program
// for windows/amd64.
func windowsBuildDir(t *testing.T, program string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	io.WriteString(zw, program)
	zw.Close()
	name := "logline-agent-windows-amd64.exe.gz"
	if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(program))
	m := agentbuilds.Manifest{Version: "1.2.3", Builds: []agentbuilds.Build{{OS: "windows", Arch: "amd64", Version: "1.2.3", File: name,
		Size: int64(b.Len()), RawSize: int64(len(program)), SHA256: hex.EncodeToString(sum[:])}}}
	data, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, agentbuilds.ManifestFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, hex.EncodeToString(sum[:])
}

// TestAgentKeyInstallWindows: a key made on the page comes with the
// Windows line and the line that removes the agent; the script the line
// fetches takes the key without using it up and holds the engine's
// address, its pin and the build's digest; without a Windows build or a
// pin there is no line.
func TestAgentKeyInstallWindows(t *testing.T) {
	dir, sum := windowsBuildDir(t, "MZ the agent for windows")
	builds, err := agentbuilds.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	pin := "sha256//" + strings.Repeat("Q", 43) + "="
	e := newAgentsEnv(t, func(c *Config) {
		c.AgentBuilds = builds
		c.AgentTrust = func() (string, bool) { return "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n", false }
		c.AgentPin = func() string { return pin }
	})
	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"win","max_uses":2}`)
	if code != 201 {
		t.Fatalf("key: %d %v", code, body)
	}
	value := body["value"].(string)
	line, _ := body["install_windows"].(string)
	if !strings.Contains(line, "$k='"+value+"'") || !strings.Contains(line, "-cne'"+strings.TrimPrefix(pin, "sha256//")+"'") || !strings.Contains(line, "GET "+agent.PathPrefix+"/install.ps1 HTTP/1.0") {
		t.Errorf("install_windows: %s", line)
	}
	if body["uninstall_windows"] != agentbuilds.WindowsUninstall {
		t.Errorf("uninstall_windows: %v", body["uninstall_windows"])
	}
	// Through a proxy: the same line with a CONNECT tunnel at the
	// placeholder the page fills in.
	viaProxy, _ := body["install_windows_proxy"].(string)
	if !strings.Contains(viaProxy, "$x="+agentbuilds.ProxyPlaceholder+";") || !strings.Contains(viaProxy, "$k='"+value+"'") || !strings.Contains(viaProxy, "CONNECT ") ||
		body["proxy_placeholder"] != agentbuilds.ProxyPlaceholder {
		t.Errorf("install_windows_proxy: %s", viaProxy)
	}

	get := func(key string) (int, string) {
		req, _ := http.NewRequest("GET", e.srv.URL+agent.PathPrefix+"/install.ps1", nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(data)
	}
	if code, _ := get(""); code != 401 {
		t.Errorf("no key: %d", code)
	}
	if code, _ := get("lle_" + strings.Repeat("0", 48)); code != 403 {
		t.Errorf("a wrong key: %d", code)
	}
	code, script := get(value)
	if code != 200 {
		t.Fatalf("script: %d %s", code, script)
	}
	host := strings.TrimPrefix(e.srv.URL, "http://")
	for _, want := range []string{"$LoglineKey = '" + value + "'", "$LoglineSHA256 = '" + sum + "'", "$LoglineVersion = '1.2.3'",
		"$LoglinePin = '" + strings.TrimPrefix(pin, "sha256//") + "'", "$LoglineHostHeader = '" + host + "'",
		"$LoglinePackage = '" + agent.PathPrefix + "/package/windows/amd64'"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script has no %q", want)
		}
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents", "")
	if k := body["keys"].([]any)[0].(map[string]any); k["uses"] != float64(0) {
		t.Errorf("the key after the script: %v", k)
	}

	// No pin for a certificate of the engine's own: no line, no script.
	e = newAgentsEnv(t, func(c *Config) {
		c.AgentBuilds = builds
		c.AgentTrust = func() (string, bool) { return "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n", false }
		c.AgentPin = func() string { return "" }
	})
	code, body = call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"win2"}`)
	if code != 201 || body["install_windows"] != "" {
		t.Errorf("no pin: %d %v", code, body["install_windows"])
	}
	if code, msg := get(body["value"].(string)); code != 404 || !strings.Contains(msg, "cannot be pinned") {
		t.Errorf("the script with no pin: %d %s", code, msg)
	}
	// A public certificate needs no pin.
	e = newAgentsEnv(t, func(c *Config) {
		c.AgentBuilds = builds
		c.AgentTrust = func() (string, bool) { return "", true }
	})
	code, body = call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"win3"}`)
	line, _ = body["install_windows"].(string)
	if code != 201 || line == "" || strings.Contains(line, "-cne") {
		t.Errorf("a public certificate: %d %s", code, line)
	}
	if code, script := get(body["value"].(string)); code != 200 || !strings.Contains(script, "$LoglinePin = ''") {
		t.Errorf("the script for a public certificate: %d", code)
	}
}

// TestAgentInstallScriptNoBuild: an engine with no Windows build has no
// Windows line and answers the script 404.
func TestAgentInstallScriptNoBuild(t *testing.T) {
	builds, err := agentbuilds.Load(buildDir(t, "#!/bin/sh\necho agent 1.2.3\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := newAgentsEnv(t, func(c *Config) {
		c.AgentBuilds = builds
		c.AgentTrust = func() (string, bool) { return "", true }
	})
	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"linux"}`)
	if code != 201 || body["install_windows"] != "" || body["install"] == "" {
		t.Fatalf("key: %d %v", code, body)
	}
	// Through a proxy, curl goes through it and install.sh writes it.
	viaProxy, _ := body["install_proxy"].(string)
	if !strings.HasPrefix(viaProxy, "curl -fsSL -x "+agentbuilds.ProxyPlaceholder+" ") || !strings.HasSuffix(viaProxy, "/install.sh --proxy "+agentbuilds.ProxyPlaceholder) ||
		body["install_windows_proxy"] != "" {
		t.Errorf("install_proxy: %v / %v", viaProxy, body["install_windows_proxy"])
	}
	req, _ := http.NewRequest("GET", e.srv.URL+agent.PathPrefix+"/install.ps1", nil)
	req.Header.Set("Authorization", "Bearer "+body["value"].(string))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("no Windows build: %d", res.StatusCode)
	}
}
