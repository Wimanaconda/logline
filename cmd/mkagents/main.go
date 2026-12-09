// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Command mkagents builds the collection agent for every platform it
// supports, gzips each build and writes the manifest the engine reads
// (internal/agentbuilds). A release runs it before building the engine
// with -tags agents, which embeds what it wrote:
//
//	go run ./cmd/mkagents --version 1.2.0
//	go build -tags agents -ldflags "-X main.version=1.2.0" ./cmd/logline
//
// --out writes elsewhere, for an engine that serves builds from
// LOGLINE_AGENT_DIR.
package main

import (
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/releasekey"
	"github.com/Wimanaconda/logline/internal/signing"
)

var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "mkagents:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("mkagents", flag.ContinueOnError)
	version := fs.String("version", "", "the version the agents report, the engine's (required)")
	out := fs.String("out", filepath.Join("internal", "agentbuilds", "dist"), "the directory to write the builds and manifest.json into")
	keyFile := fs.String("release-key", os.Getenv("LOGLINE_RELEASE_KEY"), "the release key's private file (default $LOGLINE_RELEASE_KEY): each build gets <file>.sig beside it; without it the builds are unsigned, and an agent that carries the release key takes them only when installed with --trust-unsigned-builds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !versionRe.MatchString(*version) {
		return errors.New("--version is the release's version, like 1.2.0")
	}
	var priv ed25519.PrivateKey
	if *keyFile != "" {
		k, err := signing.ReadPrivateKey(*keyFile)
		if err != nil {
			return fmt.Errorf("the release key: %w", err)
		}
		if releasekey.Carried() && !releasekey.Has(k.Public().(ed25519.PublicKey)) {
			return fmt.Errorf("this is not a release key internal/releasekey/release.pub holds (%s): agents built from this tree would refuse what it signs", strings.Join(releasekey.Hex(), ", "))
		}
		priv = k
	}
	switch {
	case priv == nil && releasekey.Carried():
		fmt.Fprintln(os.Stderr, "mkagents: no --release-key: the builds are unsigned, and the agents they upgrade take them only when installed with --trust-unsigned-builds")
	case !releasekey.Carried():
		fmt.Fprintln(os.Stderr, "mkagents: internal/releasekey/release.pub is empty: the agents built carry no release key and take any build by its SHA-256, as before 1.6")
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "mkagents-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // best effort: a temporary directory
	m := agentbuilds.Manifest{Version: *version}
	for _, p := range agentbuilds.Platforms {
		b, err := build(p[0], p[1], *version, tmp, *out)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", p[0], p[1], err)
		}
		// The signature beside the build, or none: a signature left from
		// an earlier run would not be this build's.
		sigPath := filepath.Join(*out, b.File+agentbuilds.SigSuffix)
		signed := "unsigned"
		if priv != nil {
			sig := releasekey.SignAgentBuild(priv, b.OS, b.Arch, b.Version, b.SHA256)
			if err := releasekey.VerifyAgentBuild(priv.Public().(ed25519.PublicKey), sig, b.OS, b.Arch, b.Version, b.SHA256); err != nil {
				return fmt.Errorf("%s/%s: self-check: %w", b.OS, b.Arch, err)
			}
			if err := os.WriteFile(sigPath, []byte(sig+"\n"), 0o644); err != nil { // #nosec G306 G703 -- a public signature
				return err
			}
			signed = "signed"
		} else if err := os.Remove(sigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		m.Builds = append(m.Builds, b)
		fmt.Printf("%s/%s: %d bytes, %d gzipped, sha256 %s, %s\n", b.OS, b.Arch, b.RawSize, b.Size, b.SHA256[:12], signed)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, agentbuilds.ManifestFile), append(data, '\n'), 0o644); err != nil {
		return err
	}
	// The manifest is checked as the engine will read it.
	if _, err := agentbuilds.Load(*out); err != nil {
		return err
	}
	fmt.Println("wrote", filepath.Join(*out, agentbuilds.ManifestFile))
	return nil
}

func build(goos, arch, version, tmp, out string) (agentbuilds.Build, error) {
	bin := filepath.Join(tmp, goos+"-"+arch)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w -X main.version="+version, "-o", bin, "./cmd/logline-agent") // #nosec G204 -- the go tool with fixed arguments and a checked version, at build time
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return agentbuilds.Build{}, err
	}
	raw, err := os.ReadFile(bin) // #nosec G304 -- the build just made in mkagents' own temporary directory
	if err != nil {
		return agentbuilds.Build{}, err
	}
	sum := sha256.Sum256(raw)
	name := "logline-agent-" + goos + "-" + arch
	if goos == "windows" {
		name += ".exe"
	}
	name += ".gz"
	f, err := os.Create(filepath.Join(out, name)) // #nosec G304 -- the output directory the release recipe names
	if err != nil {
		return agentbuilds.Build{}, err
	}
	zw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		f.Close()
		return agentbuilds.Build{}, err
	}
	if _, err := zw.Write(raw); err != nil {
		f.Close()
		return agentbuilds.Build{}, err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return agentbuilds.Build{}, err
	}
	if err := f.Close(); err != nil {
		return agentbuilds.Build{}, err
	}
	fi, err := os.Stat(filepath.Join(out, name))
	if err != nil {
		return agentbuilds.Build{}, err
	}
	return agentbuilds.Build{OS: goos, Arch: arch, Version: version, File: name, Size: fi.Size(), RawSize: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])}, nil
}
