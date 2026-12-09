// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
)

// storeCmd is `logline store`: where the engine's state lives, and
// moving it between the files backend and the clickhouse backend
// (docs/STORE.md).
func storeCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("store needs a subcommand: show, migrate <files|clickhouse>")
	}
	fs := flag.NewFlagSet("store "+args[0], flag.ContinueOnError)
	root := fs.String("root", "/", "install root (a rehearsal writes the files and runs nothing)")
	force := fs.Bool("force", false, "migrate: go ahead while the engine is running (writes it makes meanwhile are lost)")
	dryRun := fs.Bool("dry-run", false, "migrate: say what would be copied and change nothing")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	sys := &install.Sys{Log: stepLog(), Rehearsal: *root != "/"}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	switch args[0] {
	case "show":
		st, backend, err := install.OpenState(ctx, p, nil)
		if err != nil {
			return err
		}
		defer st.Close()
		names, err := st.List("")
		if err != nil {
			return err
		}
		fmt.Printf("backend:    %s\n", backend)
		switch backend {
		case state.BackendFiles:
			fmt.Printf("where:      %s (this engine alone)\n", p.Host(p.EngineData()))
		case state.BackendClickHouse:
			fmt.Printf("where:      %s.documents in the engine's ClickHouse (shared by every engine on it)\n", state.MetaDatabase)
		}
		fmt.Printf("documents:  %d\n", len(names))
		return nil
	case "migrate":
		if len(pos) != 1 {
			return usageErr("store migrate needs the backend to move to: files or clickhouse")
		}
		if !*dryRun {
			sys.Log.Open(p.InstallLog(), "store migrate")
			defer func() { sys.Log.Finish(err) }()
		}
		res, err := install.StoreMigrate(ctx, p, sys, pos[0], install.StoreMigrateOptions{Force: *force, DryRun: *dryRun, Actor: actor()})
		if err != nil {
			return err
		}
		if res.DryRun {
			fmt.Printf("dry run: %d documents would move from %s to %s (%d removed at %s); nothing was changed\n", len(res.Written), res.From, res.To, len(res.Removed), res.To)
			return nil
		}
		fmt.Printf("moved %d documents from %s to %s and switched %s; start the engine: systemctl start %s\n", res.Documents, res.From, res.To, p.Host(p.EngineEnv()), install.EngineUnit)
		return nil
	}
	return usageErr("unknown store subcommand %q", args[0])
}
