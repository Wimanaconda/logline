// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/signal"

	"github.com/Wimanaconda/logline/internal/install"
)

// tuneCmd runs `logline tune`: the limits recomputed from the host's RAM,
// with the overrides in engine.local.env on top, written to engine.env
// and ClickHouse, and the services restarted (docs/SEARCH-LIMITS.md,
// "Changing the limits").
func tuneCmd(args []string) error {
	fs := flag.NewFlagSet("tune", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	profile := fs.String("profile", "", "small, medium or large to force a profile, auto to let the RAM decide (default: keep the host's)")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	dryRun := fs.Bool("dry-run", false, "print what the tune would change, beside what the host has now, and change nothing")
	asJSON := fs.Bool("json", false, "with --dry-run: print the plan as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErr("unexpected argument %q; usage: logline tune [--profile small|medium|large|auto] [--dry-run [--json]] [--yes]", fs.Arg(0))
	}
	switch *profile {
	case "", "auto", "small", "medium", "large":
	default:
		return usageErr("--profile is small, medium, large or auto")
	}
	if *dryRun {
		// What the tune would write (the Tune entry under Settings shows
		// it first); install.json is root's to read.
		if *root == "/" && os.Geteuid() != 0 {
			return usageErr("logline tune --dry-run reads /etc/logline/install.json: run it with sudo")
		}
		p := install.Paths{Root: *root}
		facts := install.Gather(context.Background(), &install.Sys{Log: &install.Log{Out: io.Discard}, Rehearsal: *root != "/"})
		plan, err := install.PlanTune(p, facts.RAM, facts.CPUs, *profile)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(plan)
		}
		plan.Print(os.Stdout)
		return nil
	}
	if *root == "/" && os.Geteuid() != 0 {
		return usageErr("logline tune writes /etc/logline and restarts the services: run it with sudo")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return install.RunTune(ctx, install.TuneOptions{Root: *root, Profile: *profile, Yes: *yes, Out: os.Stderr, In: os.Stdin}, version)
}
