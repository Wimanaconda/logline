// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Command logline-agent collects a host's logs and ships them to a
// Logline engine, which configures it (docs/AGENT.md).
//
//	logline-agent run [--config FILE] [--state DIR] [--console]
//	logline-agent status [--config FILE]
//	logline-agent self-test [--config FILE]
//	logline-agent version
//	logline-agent install --config agent.json [--proxy URL|system|none] [--trust-unsigned-builds] [--run-as-user (macOS)]   (as root, or an administrator)
//	logline-agent uninstall [--purge]
//	logline-agent proxy show|set ...   (the agent's own proxy setting)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Wimanaconda/logline/internal/agentd"
)

// version is set by release builds: -ldflags "-X main.version=1.3.0".
var version = "1.10.0-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "logline-agent:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New("usage: logline-agent run|status|self-test|version|install|uninstall|proxy [--config FILE] [--state DIR] [--console]")
}

func run(args []string) error {
	if len(args) == 0 {
		return platformDefault()
	}
	cmd := args[0]
	switch cmd {
	case "install", "uninstall", "service":
		return platformCommand(cmd, args[1:], "", "")
	case "proxy":
		return proxyCommand(args[1:])
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	config := fs.String("config", agentd.DefaultConfigPath(), "the agent's file, agent.json")
	state := fs.String("state", "", "the state directory (the file's, or the platform's default)")
	console := fs.Bool("console", false, "log to the terminal as well as to agent.log")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch cmd {
	case "version", "--version", "-v":
		fmt.Println("logline-agent", version)
		return nil
	case "run":
		l, err := load(*config, *state)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runAgent(ctx, l, *console)
	case "self-test":
		l, err := load(*config, *state)
		if err != nil {
			return err
		}
		if problems := agentd.SelfTest(l); len(problems) > 0 {
			for _, p := range problems {
				fmt.Println("problem:", p)
			}
			return fmt.Errorf("%d problems", len(problems))
		}
		fmt.Println("ok: logline-agent", version, "can start with", *config)
		return nil
	case "status":
		l, err := load(*config, *state)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(l.StateDir, "status.json"))
		if err != nil {
			return fmt.Errorf("no status yet (%w); the agent writes it at each check-in", err)
		}
		var v any
		if json.Unmarshal(b, &v) != nil {
			return errors.New("status.json does not read")
		}
		out, _ := json.MarshalIndent(v, "", "  ") // cannot fail: decoded JSON
		fmt.Println(string(out))
		return nil
	}
	return platformCommand(cmd, args[1:], *config, *state)
}

func load(config, state string) (*agentd.Local, error) {
	l, err := agentd.LoadLocal(config)
	if err != nil {
		return nil, err
	}
	if state != "" {
		l.StateDir = state
	}
	return l, nil
}

// runAgent runs until ctx ends, logging to agent.log in the state
// directory (and the terminal with console).
func runAgent(ctx context.Context, l *agentd.Local, console bool) error {
	if err := os.MkdirAll(l.StateDir, 0o700); err != nil { // #nosec G703 -- the agent's own configured state directory
		return err
	}
	lf, err := agentd.OpenLogFile(l.StateDir)
	if err != nil {
		return err
	}
	defer lf.Close()
	var w io.Writer = lf
	if console {
		w = io.MultiWriter(lf, os.Stderr)
	}
	log := slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	// The operating system's own ceilings behind the agent's budgets: on
	// Windows a job object (the service manager and systemd set theirs).
	if err := agentd.Confine(256, 50); err != nil {
		log.Warn("the agent runs without the job object's limits", "err", err.Error())
	}
	a, err := agentd.New(l, version, log)
	if err != nil {
		return err
	}
	a.Layout = installedLayout()
	a.LogTail = lf.TakeTail
	return a.Run(ctx)
}
