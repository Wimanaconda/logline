// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
)

// clusterTLSCmd is `logline cluster tls` (docs/CLUSTER.md, "Encrypting
// the cluster's own traffic"): status, enable and disable one step at a
// time (or --all), rotate the certificates, and a witness's certificate
// file made on a data node (bundle) and installed on the witness
// (install).
func clusterTLSCmd(args []string) (err error) {
	if len(args) == 0 {
		return usageErr("cluster tls needs a subcommand: status, enable, disable, rotate, bundle (for a witness), install (on a witness)")
	}
	sub := args[0]
	fs := flag.NewFlagSet("cluster tls "+sub, flag.ContinueOnError)
	root := fs.String("root", "/", "install root (a rehearsal writes the files and runs nothing)")
	all := fs.Bool("all", false, "enable, disable: every step that way, one after the other")
	dryRun := fs.Bool("dry-run", false, "enable, disable: print the plan and change nothing")
	jsonOut := fs.Bool("json", false, "status, enable, disable: print the plan and the outcome as JSON on standard output")
	yes := fs.Bool("yes", false, "enable, disable, rotate: do not ask before going on")
	forNode := fs.String("for", "", "bundle: the witness the certificate is for")
	out := fs.String("out", "", "bundle: the file to write (default /root/tls-<witness>.json)")
	bundle := fs.String("bundle", "", "install: the file a data node wrote (`cluster tls bundle`, or the certificates step)")
	step := fs.String("step", "", "enable, disable: refuse unless the next step is this one (the Cluster page passes the step its preview showed)")
	wait := fs.Duration("wait", 3*time.Minute, "enable, disable: how long a phase waits for a node to show its change, and for the quorum and a write, before the step is undone")
	if _, err := parseMixed(fs, args[1:]); err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	sys := &install.Sys{Log: &install.Log{Out: os.Stderr}, Rehearsal: *root != "/"}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if !sys.Rehearsal && os.Geteuid() != 0 {
		return fmt.Errorf("cluster tls %s reads the cluster's CA and passwords: run it as root", sub)
	}
	switch sub {
	case "status":
		loc, en, dis, facts, err := install.ClusterTLSStatus(ctx, p, sys, nil)
		if err != nil {
			return err
		}
		if *jsonOut {
			data, _ := json.MarshalIndent(map[string]any{"summary": loc.TLSSummary(), "step": loc.TLSStepUnderWay(), "rotated": loc.TLSRotated(), "nodes": tlsNodes(loc, facts), "enable": en, "disable": dis}, "", "  ") // cannot fail: plain values
			fmt.Println(string(data))
			return nil
		}
		printTLSStatus(loc, facts, en, dis)
		return nil
	case "enable", "disable":
		if *wait < 30*time.Second || *wait > time.Hour {
			return usageErr("--wait is 30s to 1h")
		}
		opt := install.ClusterTLSOptions{Enable: sub == "enable", All: *all, DryRun: *dryRun, Step: *step, Actor: actor(), Wait: *wait}
		opt.Planned = func(plan cluster.TLSPlan) {
			if !*jsonOut {
				fmt.Print(plan.Text())
				fmt.Println()
			}
		}
		if !*yes && !*dryRun && !sys.Rehearsal {
			opt.Confirm = func(plan cluster.TLSPlan) bool {
				if plan.Refused() {
					return false
				}
				fmt.Fprintf(os.Stderr, "Type %s to go on: ", plan.Step)
				line, _ := bufio.NewReader(os.Stdin).ReadString('\n') // best effort: no answer is a no
				return strings.TrimSpace(line) == plan.Step
			}
		}
		if !*dryRun {
			sys.Log.Open(p.InstallLog(), "cluster tls "+sub)
			defer func() { sys.Log.Finish(err) }()
		}
		res, err := install.ClusterTLS(ctx, p, sys, opt)
		if *jsonOut {
			o := map[string]any{"plans": res.Plans, "done": res.Done, "pauses": res.Pauses, "rolled_back": res.RolledBack, "notes": res.Notes, "bundles": res.Bundles}
			if err != nil {
				o["error"] = err.Error()
			}
			data, _ := json.MarshalIndent(o, "", "  ") // cannot fail: plain values
			fmt.Println(string(data))
		}
		if errors.Is(err, install.ErrTLSCancelled) {
			return errors.New("cancelled: what was typed did not match; nothing was changed")
		}
		if err != nil {
			return err
		}
		if *jsonOut {
			return nil
		}
		if *dryRun {
			fmt.Printf("Nothing was changed (--dry-run). `sudo logline cluster tls %s` runs the step.\n", sub)
			return nil
		}
		for _, d := range res.Done {
			fmt.Printf("done: %s\n", d)
		}
		for _, ps := range res.Pauses {
			fmt.Printf("  %s: %s\n", ps.Phase, ps.Describe())
		}
		for _, n := range res.Notes {
			fmt.Printf("  note: %s\n", n)
		}
		printWitnessBundles(res.Bundles)
		if len(res.Plans) > 0 {
			last := res.Plans[len(res.Plans)-1]
			if len(res.Done) == 0 && last.Step == "" {
				return nil
			}
		}
		fmt.Printf("\n`sudo logline cluster tls status` shows where the cluster is and the next step.\n")
		return nil
	case "rotate":
		if !*yes && !sys.Rehearsal {
			fmt.Fprintf(os.Stderr, "Every data and ingest node issues itself new certificates from the cluster's CA (ClickHouse reloads them; nothing restarts),\nand each witness gets a new certificate file to install. Proceed? [y/N] ")
			if !confirmStderr("") {
				return errors.New("cancelled")
			}
		}
		sys.Log.Open(p.InstallLog(), "cluster tls rotate")
		defer func() { sys.Log.Finish(err) }()
		bundles, err := install.ClusterTLSRotate(ctx, p, sys, actor(), nil)
		if err != nil {
			return err
		}
		fmt.Println("rotated: every data and ingest node serves and presents a certificate issued now")
		printWitnessBundles(bundles)
		return nil
	case "bundle":
		if *forNode == "" {
			return usageErr("cluster tls bundle needs --for WITNESS")
		}
		loc, ok, err := install.LoadCluster(p)
		if err != nil || !ok {
			return fmt.Errorf("this host is not in a cluster (%v)", err)
		}
		path, err := install.WriteWitnessBundle(p, sys, loc, *forNode, time.Now())
		if err != nil {
			return err
		}
		if *out != "" && *out != p.Host(path) {
			if err := os.Rename(path, *out); err != nil {
				return err
			}
			path = *out
		}
		printWitnessBundles([]string{path})
		return nil
	case "install":
		if *bundle == "" {
			return usageErr("cluster tls install needs --bundle FILE (the file a data node wrote)")
		}
		sys.Log.Open(p.InstallLog(), "cluster tls install")
		defer func() { sys.Log.Finish(err) }()
		d, err := install.InstallWitnessBundle(ctx, p, sys, *bundle, version)
		if err != nil {
			return err
		}
		fmt.Printf("installed: this witness's certificate, valid until %s, with the server and client purposes\n", d.NotAfter.UTC().Format("2006-01-02"))
		fmt.Printf("The Keeper takes it up at the next TLS step: `sudo logline cluster tls enable` on a data node.\n")
		return nil
	}
	return usageErr("cluster tls %s: not a subcommand (status, enable, disable, rotate, bundle, install)", sub)
}

func printWitnessBundles(paths []string) {
	for _, path := range paths {
		name := strings.TrimSuffix(strings.TrimPrefix(filepathBase(path), "tls-"), ".json")
		fmt.Printf("\nThe witness %s's certificate is in %s (root's, 0600; it holds the key). On this node:\n", name, path)
		fmt.Printf("  scp %s root@<the witness>:/root/\n", path)
		fmt.Printf("and on the witness:\n  sudo logline cluster tls install --bundle /root/%s\n", filepathBase(path))
		fmt.Printf("then remove the file here. The next `cluster tls enable` takes the certificate up.\n")
	}
}

// tlsNode is one node's line of the status.
type tlsNode struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Level    int       `json:"level"`
	Says     string    `json:"says"`
	Keeper   string    `json:"keeper,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Client   bool      `json:"client_purpose"`
}

func tlsNodes(loc cluster.Local, f cluster.TLSFacts) []tlsNode {
	var out []tlsNode
	for _, n := range loc.Nodes {
		kind := "data"
		switch {
		case n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine):
			kind = "witness"
		case !n.Has(cluster.RoleData):
			kind = "ingest"
		}
		t := tlsNode{Name: n.Name, Kind: kind, Level: int(n.TLS), Says: n.TLS.String()}
		if k, ok := f.Keepers[n.Name]; ok {
			switch {
			case k.InQuorum:
				t.Keeper = k.State
			case k.Reachable:
				t.Keeper = "out of the quorum"
			default:
				t.Keeper = "not answering"
			}
			if k.Secure {
				t.Keeper += ", TLS port open"
			}
		}
		if c, ok := f.Certs[n.Name]; ok {
			t.NotAfter, t.Client = c.NotAfter, c.Client
		}
		out = append(out, t)
	}
	return out
}

func printTLSStatus(loc cluster.Local, f cluster.TLSFacts, en, dis cluster.TLSPlan) {
	s := loc.TLSSummary()
	fmt.Printf("cluster:   %s (%s)\n", loc.Name, loc.ID)
	words := map[cluster.TLSStage]string{
		cluster.StagePlain:   "plain: the Keepers' client and Raft traffic is not encrypted",
		cluster.StageCerts:   "certificates in place; the Keepers' traffic is not encrypted yet",
		cluster.StageKeeper:  "Raft over TLS; the Keepers' clients still use the plain port",
		cluster.StageClients: "encrypted: the Keepers' client and Raft traffic is TLS; the nodes do not ask for certificates yet",
		cluster.StageStrict:  "encrypted and authenticated: every node asks for a certificate from the cluster's CA",
	}
	fmt.Printf("stage:     %s%s\n", words[s.Stage], map[bool]string{true: " (a step is under way or stopped part way)", false: ""}[s.Mixed])
	if st := loc.TLSStepUnderWay(); st != nil {
		fmt.Printf("step:      %s, started on %s at %s\n", st.Name, st.By, st.Started.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	if r := loc.TLSRotated(); !r.IsZero() {
		fmt.Printf("rotated:   %s\n", r.UTC().Format("2006-01-02 15:04 UTC"))
	}
	fmt.Printf("nodes:\n")
	for _, t := range tlsNodes(loc, f) {
		cert := "certificate not read"
		if !t.NotAfter.IsZero() {
			cert = "certificate until " + t.NotAfter.UTC().Format("2006-01-02")
			if !t.Client {
				cert += " (server purpose alone)"
			}
		}
		keeper := ""
		if t.Keeper != "" {
			keeper = "; Keeper " + t.Keeper
		}
		fmt.Printf("  %-16s %-8s %-22s %s%s\n", t.Name, t.Kind, t.Says, cert, keeper)
	}
	if en.Step != "" {
		fmt.Printf("\nnext:      sudo logline cluster tls enable   (%s)\n", en.Title())
		fmt.Printf("           writes may pause: %s\n", en.Pause)
		for _, r := range en.Refuse {
			fmt.Printf("           refused now: %s; first: %s\n", r.Why, r.First)
		}
	} else {
		fmt.Printf("\nnext:      nothing: the cluster's own traffic is encrypted and authenticated\n")
	}
	if dis.Step != "" {
		fmt.Printf("back:      sudo logline cluster tls disable  (%s)\n", dis.Title())
	}
}
