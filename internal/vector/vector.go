// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package vector drives the Vector binary: validating generated
// configuration and replaying sample events through VRL programs. When no
// local binary is installed, it falls back to the pinned Docker image so
// development on any machine works the same way.
package vector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Image is the pinned Vector release used by the installer and by the
// Docker fallback. Upgrades change it in one place.
const Image = "timberio/vector:0.61.0-alpine"

// Runner locates and runs Vector.
type Runner struct {
	Binary string // path to a local vector binary, or "" to use Docker
	Image  string
}

// InstalledPath is where the installer puts the Vector binary.
const InstalledPath = "/opt/logline/bin/vector"

// Installed returns the Vector binary the engine is configured with:
// $LOGLINE_VECTOR_BINARY (the installer's unit sets it), else the
// installed path. It is what the HTTP server runs for requests, which
// must never look along the PATH or start Docker.
func Installed() (*Runner, error) {
	for _, p := range []string{os.Getenv("LOGLINE_VECTOR_BINARY"), InstalledPath} {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() { // #nosec G703 -- the configured Vector binary
			return &Runner{Binary: p}, nil
		}
	}
	return nil, errors.New("no vector binary at $LOGLINE_VECTOR_BINARY or " + InstalledPath)
}

// Find prefers the installed binary (Installed), then one on the PATH,
// then Docker: the command line's lookup, for development anywhere.
func Find() (*Runner, error) {
	if r, err := Installed(); err == nil {
		return r, nil
	}
	if p, err := exec.LookPath("vector"); err == nil {
		return &Runner{Binary: p}, nil
	}
	if _, err := exec.LookPath("docker"); err == nil {
		return &Runner{Image: Image}, nil
	}
	return nil, errors.New("neither a vector binary nor docker is available")
}

// Describe says how Vector will be run.
func (r *Runner) Describe() string {
	if r.Binary != "" {
		return "vector at " + r.Binary
	}
	return "docker image " + r.Image
}

// command builds an invocation. mounts maps host directories to container
// paths when running under Docker; with a local binary the host paths are
// used directly, so callers pass paths through hostPath.
func (r *Runner) command(ctx context.Context, mounts map[string]string, envFile string, args ...string) *exec.Cmd {
	if r.Binary != "" {
		return exec.CommandContext(ctx, r.Binary, args...) // #nosec G204 -- the Vector binary the installer pins (or LOGLINE_VECTOR_BINARY names), with the runner's arguments, without a shell
	}
	dargs := []string{"run", "--rm", "-i"}
	for host, cont := range mounts {
		dargs = append(dargs, "-v", filepath.ToSlash(host)+":"+cont)
	}
	if envFile != "" {
		dargs = append(dargs, "--env-file", envFile)
	}
	dargs = append(dargs, r.Image)
	dargs = append(dargs, args...)
	cmd := exec.CommandContext(ctx, "docker", dargs...)
	// Git Bash on Windows rewrites /container/paths; Docker is called
	// directly here, but keep conversions off for safety.
	cmd.Env = append(os.Environ(), "MSYS_NO_PATHCONV=1")
	return cmd
}

// Validate runs `vector validate --no-environment` on a config file. The
// config's directory holds secrets.json; under Docker the directory is
// mounted at mountAt, the path the config names for it.
func (r *Runner) Validate(ctx context.Context, configPath, mountAt string) error {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	var cmd *exec.Cmd
	if r.Binary != "" {
		cmd = r.command(ctx, nil, "", "validate", "--no-environment", abs)
	} else {
		if mountAt == "" {
			mountAt = "/etc/vector"
		}
		cmd = r.command(ctx, map[string]string{dir: mountAt}, "", "validate", "--no-environment", mountAt+"/"+filepath.Base(abs))
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("vector validate failed:\n%s", strings.TrimSpace(string(out)))
	}
	return nil
}

// RunVRL replays events through a VRL program and returns the resulting
// events. Compile errors come back as an error with Vector's diagnostics.
func (r *Runner) RunVRL(ctx context.Context, program string, events []map[string]any) ([]map[string]any, error) {
	dir, err := os.MkdirTemp("", "logline-vrl-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	// `vector vrl` prints the value of the last expression. Ending the
	// program with encode_json(.) yields one JSON-encoded string per event,
	// which is easier to read back than --print-object's VRL notation
	// (timestamps print as t'...').
	program = strings.TrimRight(program, "\n") + "\nencode_json(.)\n"
	if err := os.WriteFile(filepath.Join(dir, "program.vrl"), []byte(program), 0o600); err != nil {
		return nil, err
	}
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "input.json"), in.Bytes(), 0o600); err != nil {
		return nil, err
	}
	var cmd *exec.Cmd
	if r.Binary != "" {
		cmd = r.command(ctx, nil, "", "vrl", "--program", filepath.Join(dir, "program.vrl"), "--input", filepath.Join(dir, "input.json"))
	} else {
		cmd = r.command(ctx, map[string]string{dir: "/work"}, "", "vrl", "--program", "/work/program.vrl", "--input", "/work/input.json")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return nil, fmt.Errorf("vector vrl failed:\n%s", msg)
	}
	// Each event yields one line holding a JSON string; runtime errors
	// (which abort that event) are printed as plain text on stdout.
	var out []map[string]any
	var problems []string
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, `"`) {
			problems = append(problems, line)
			continue
		}
		var encoded string
		if err := json.Unmarshal([]byte(line), &encoded); err != nil {
			return nil, fmt.Errorf("could not decode vector vrl output line %q: %w", line, err)
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(encoded), &ev); err != nil {
			return nil, fmt.Errorf("could not decode event %q: %w", encoded, err)
		}
		out = append(out, ev)
	}
	if len(problems) > 0 {
		return out, fmt.Errorf("vrl runtime error(s):\n%s", strings.Join(problems, "\n"))
	}
	return out, nil
}
