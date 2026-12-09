// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agentd"
)

// enrollWait is how long an install waits for the service to enroll.
const enrollWait = 20 * time.Second

// reportEnrollment waits for the service just started to enroll and says
// how it went: the name and id it enrolled as, or the warnings in its log
// (a certificate the agent does not trust, an engine it cannot reach, a
// refused key). The agent keeps trying either way.
func reportEnrollment(l *agentd.Local) {
	dir := l.StateDir
	if dir == "" {
		dir = agentd.DefaultStateDir()
	}
	deadline := time.Now().Add(enrollWait)
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "identity.json")); err == nil { // #nosec G304 -- a fixed name in the agent's own state directory
			var id struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			}
			if json.Unmarshal(b, &id) == nil && id.ID != "" {
				fmt.Printf("Enrolled as %s (id %s). The engine's Agents page lists it; its groups say what it reads.\n", id.Name, id.ID)
				return
			}
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Printf("Not enrolled after %s; the agent keeps trying.\n", enrollWait)
	for _, line := range logProblems(filepath.Join(dir, "agent.log"), 3) {
		fmt.Println("  " + line)
	}
}

// logProblems is the last n warnings and errors of the agent's log.
func logProblems(path string, n int) []string {
	b, err := os.ReadFile(path) // #nosec G304 -- the agent's own log, in its state directory
	if err != nil {
		return []string{"its log is not there yet: " + path}
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "level=WARN") || strings.Contains(line, "level=ERROR") {
			out = append(out, line)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	if len(out) == 0 {
		return []string{"its log has no warnings yet: " + path}
	}
	return out
}
