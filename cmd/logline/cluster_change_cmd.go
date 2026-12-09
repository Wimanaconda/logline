// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/install"
)

// clusterChangeFlags are the flags the four changes share.
type clusterChangeFlags struct {
	dryRun, json, yes, force bool
}

// clusterChangeCmd is `logline cluster remove|drain|undrain <node>` and
// `logline cluster set-address <node> <ip>` (docs/CLUSTER.md, "Removing
// a node, draining it, changing its address"): the preview first, the
// change after a confirm that names the node, unless --yes.
func clusterChangeCmd(ctx context.Context, p install.Paths, sys *install.Sys, sub string, args []string, f clusterChangeFlags, needRoot func(string) error) (err error) {
	action, err := cluster.ParseAction(sub)
	if err != nil {
		return err
	}
	want := 1
	if action == cluster.ActionSetAddress {
		want = 2
	}
	if len(args) != want {
		switch action {
		case cluster.ActionSetAddress:
			return usageErr("cluster set-address needs the node and its new address: logline cluster set-address NODE IP [--dry-run] [--yes]")
		case cluster.ActionRemoveShard:
			return usageErr("cluster remove-shard needs the shard's number: logline cluster remove-shard N [--dry-run] [--json] [--yes] [--force]")
		}
		return usageErr("cluster %s needs the node's name: logline cluster %s NODE [--dry-run] [--yes]", sub, sub)
	}
	if err := needRoot("reads the cluster's passwords and changes every node's configuration"); err != nil {
		return err
	}
	opt := install.ClusterChangeOptions{Action: action, Node: args[0], DryRun: f.dryRun, Force: f.force, Actor: actor()}
	if want == 2 {
		opt.Addr = args[1] // #nosec G602 -- args holds want entries, checked above
	}
	// What the operator types to go on: the node's name, the shard as
	// shard-N, or the bundle's address.
	confirm, what := opt.Node, "the node's name"
	switch action {
	case cluster.ActionRemoveShard:
		n, err := cluster.ParseShard(opt.Node)
		if err != nil {
			return err
		}
		opt.Node = strconv.Itoa(n)
		confirm, what = cluster.ShardName(n), "the shard"
	case cluster.ActionCancelBundle:
		what = "the bundle's address"
	}
	// The plan is printed before anything changes; without --yes the
	// operator types the node's name to go on.
	opt.Planned = func(plan cluster.Plan) {
		if !f.json {
			fmt.Print(plan.Text())
			fmt.Println()
		}
	}
	sys.Log = &install.Log{Out: os.Stderr}
	if !f.dryRun {
		sys.Log.Open(p.InstallLog(), "cluster "+sub)
		defer func() { sys.Log.Finish(err) }()
	}
	if !f.yes && !f.dryRun && !sys.Rehearsal {
		// Plan first, ask, then carry it out: the plan is made again
		// after the answer, so it is the cluster as it is then.
		preview := opt
		preview.DryRun = true
		res, perr := install.ClusterChange(ctx, p, sys, preview)
		if perr != nil {
			return perr
		}
		if res.Plan.Refused() {
			return fmt.Errorf("%w: %s", install.ErrChangeRefused, res.Plan.Refusals[0].Why)
		}
		fmt.Fprintf(os.Stderr, "Type %s, %s, to go on: ", what, confirm)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n') // best effort: no answer is a no
		if strings.TrimSpace(line) != confirm {
			return errors.New("cancelled: what was typed did not match; nothing was changed")
		}
		opt.Planned = nil
	}
	res, err := install.ClusterChange(ctx, p, sys, opt)
	if f.json {
		out := map[string]any{"plan": res.Plan, "done": res.Done, "notes": res.Notes}
		if err != nil {
			out["error"] = err.Error()
		}
		data, _ := json.MarshalIndent(out, "", "  ") // cannot fail: plain values
		fmt.Println(string(data))
	}
	if err != nil {
		return err
	}
	if f.dryRun {
		if res.Plan.Refused() {
			return fmt.Errorf("%w: %s", install.ErrChangeRefused, res.Plan.Refusals[0].Why)
		}
		if !f.json {
			again := sub + " " + strings.Join(args, " ")
			if action == cluster.ActionCancelBundle {
				again = "bundle --cancel " + opt.Node
			}
			fmt.Printf("\nNothing was changed (--dry-run). `sudo logline cluster %s` makes the change.\n", again)
		}
		return nil
	}
	commitClusterChange(ctx, p, "cluster."+strings.ReplaceAll(sub, "-", "_"), confirm)
	if !f.json {
		fmt.Printf("\n%s: done.\n", res.Plan.Title())
		for _, n := range res.Notes {
			fmt.Printf("  note: %s\n", n)
		}
		for _, a := range res.Plan.Afterwards {
			fmt.Printf("  next: %s\n", a)
		}
	}
	return nil
}

// commitClusterChange commits the membership as it is now into this
// node's configuration history (cluster.json), with the change as the
// subject and the account that asked as the author; the other engines'
// histories pick it up at their next look. It never fails the command.
func commitClusterChange(ctx context.Context, p install.Paths, event, target string) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st, _, err := install.OpenState(cctx, p, nil)
	if err == nil {
		defer st.Close()
		var repo *confgit.Repo
		repo, err = confgit.Open(cctx, confgit.Options{DataDir: p.EngineData(), State: st, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err == nil && repo.Err() != nil {
			err = repo.Err()
		}
		if err == nil {
			err = repo.CommitNow(cctx, confgit.Change{Event: event, Target: target, Actor: actor(), Via: "cli"})
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: the change is made but not committed to the configuration history: %v\n", err)
	}
}
