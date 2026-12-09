// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/server"
	"github.com/Wimanaconda/logline/internal/vuln"
)

// buildComponents is what a release ships: this binary's modules, the
// agents it carries, the UI's libraries and the pinned ClickHouse and
// Vector.
func buildComponents() ([]vuln.Component, []string) {
	var comps []vuln.Component
	var warn []string
	if bi, ok := debug.ReadBuildInfo(); ok {
		comps = append(comps, vuln.FromBuildInfo(bi, "logline", version, "engine")...)
	}
	if builds, err := agentbuilds.Load(os.Getenv("LOGLINE_AGENT_DIR")); err == nil {
		// PlatformComponents reads a host too; of it a build keeps the
		// agents' part.
		all, _, _ := server.PlatformComponents(context.Background(), version, builds, nil, os.DevNull)
		for _, c := range all {
			if c.Part == vuln.PartAgent {
				comps = append(comps, c)
			}
		}
	}
	comps = append(comps, vuln.FromVendorTable(server.VendorReadme())...)
	comps = append(comps, vuln.Pinned(install.ClickHouseVersion, install.VectorVersion)...)
	return vuln.Merge(comps), warn
}

// sbomCmd prints this build's software bill of materials:
//
//	logline sbom [--format cyclonedx|spdx|text] [--host] [-o file]
//
// Without --host it is the release's: the binary, its agents, the UI's
// libraries and the pinned ClickHouse and Vector, which is what a
// release ships as logline-sbom.cdx.json. --host lists what this host
// runs instead: ClickHouse's own answer, Vector as installed and the
// distribution's packages.
func sbomCmd(args []string) error {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	format := fs.String("format", "cyclonedx", "cyclonedx, spdx or text")
	host := fs.Bool("host", false, "list what this host runs (ClickHouse, Vector, packages) rather than what the build pins")
	dsn := fs.String("dsn", defaultDSN(), "with --host: the engine's ClickHouse URL")
	out := fs.String("o", "", "write to this file rather than standard output")
	if _, err := parseMixed(fs, args); err != nil {
		return err
	}
	comps, warn := buildComponents()
	if *host {
		var client *ch.Client
		if c, err := ch.Open(*dsn, "logline"); err == nil {
			client = c
		}
		builds, _ := agentbuilds.Load(os.Getenv("LOGLINE_AGENT_DIR")) // best effort: no agents listed
		c, w, _ := server.PlatformComponents(context.Background(), version, builds, client, "/")
		comps, warn = vuln.Merge(c), w
	}
	for _, w := range warn {
		fmt.Fprintln(os.Stderr, "note:", w)
	}
	s := vuln.SBOM{Name: "logline", Version: version, Created: time.Now().UTC(), Components: comps}
	var data []byte
	var err error
	switch *format {
	case "cyclonedx":
		data, err = s.CycloneDX()
	case "spdx":
		data, err = s.SPDX()
	case "text":
		data = s.Text()
	default:
		return usageErr("--format is cyclonedx, spdx or text")
	}
	if err != nil {
		return err
	}
	if *out != "" {
		return os.WriteFile(*out, append(data, '\n'), 0o644)
	}
	_, err = os.Stdout.Write(append(data, '\n'))
	return err
}

// vulnsCmd shows and works the platform's vulnerabilities from a shell,
// as the Vulnerabilities page does (docs/VULNERABILITIES.md):
//
//	logline vulns status [--json]
//	logline vulns list [--status s] [--severity s] [--json]
//	logline vulns check
//	logline vulns import <file>
//	logline vulns fetch --sbom <file> [-o result.json]
//	logline vulns accept <finding> --reason r --owner o --expires YYYY-MM-DD
//	logline vulns mitigate <finding> --reason r --owner o [--recheck YYYY-MM-DD]
//	logline vulns reopen <finding>
//
// A finding is named by its key or, when only one finding has it, by
// its advisory id. fetch needs no engine: on a host that reaches
// OSV.dev it writes the result file an air-gapped host imports.
func vulnsCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("vulns needs a subcommand: status, list, check, import, fetch, accept, mitigate, reopen")
	}
	sub := args[0]
	fs := flag.NewFlagSet("vulns "+sub, flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	asJSON := fs.Bool("json", false, "status, list: print as JSON")
	status := fs.String("status", "", "list: open, accepted, mitigated, recheck or fixed")
	severity := fs.String("severity", "", "list: critical, high, medium, low or unknown")
	sbomFile := fs.String("sbom", "", "fetch: the CycloneDX SBOM of the host to check (logline sbom --host on it)")
	out := fs.String("o", "", "fetch: the result file to write")
	osv := fs.String("osv", "", "fetch: OSV's API (default "+vuln.DefaultOSV+")")
	reason := fs.String("reason", "", "accept: why; mitigate: what was done")
	owner := fs.String("owner", "", "accept, mitigate: the account that owns the decision")
	expires := fs.String("expires", "", "accept: the last day the risk is accepted, YYYY-MM-DD")
	recheck := fs.String("recheck", "", "mitigate: the day to look again, YYYY-MM-DD")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if sub == "fetch" {
		return vulnsFetch(ctx, *sbomFile, *out, *osv)
	}
	stores, err := openStores(*data)
	if err != nil {
		return err
	}
	var client *ch.Client
	if c, err := ch.Open(*dsn, "logline"); err == nil {
		client = c
	}
	builds, _ := agentbuilds.Load(os.Getenv("LOGLINE_AGENT_DIR")) // best effort: no agents listed
	var funcs map[string]vuln.Funcs
	m := &vuln.Manager{State: stores.state, Agent: "logline/" + version}
	m.Components = func(ctx context.Context) ([]vuln.Component, []string) {
		c, w, f := server.PlatformComponents(ctx, version, builds, client, "/")
		funcs = f
		return c, w
	}
	m.Funcs = func() map[string]vuln.Funcs { return funcs }
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	}
	views := func() ([]vuln.View, vuln.Check, error) {
		rep, err := m.Report()
		if err != nil {
			return nil, vuln.Check{}, err
		}
		dec, err := m.Decisions()
		if err != nil {
			return nil, vuln.Check{}, err
		}
		hist, err := m.History()
		if err != nil {
			return nil, vuln.Check{}, err
		}
		set, err := m.Settings()
		if err != nil {
			return nil, vuln.Check{}, err
		}
		now := time.Now().UTC()
		return vuln.Views(rep, dec, nil, now), vuln.CheckState(rep, hist, set, now), nil
	}
	find := func() (vuln.View, error) {
		if len(rest) != 1 {
			return vuln.View{}, usageErr("vulns %s needs one finding: its key, or its advisory id", sub)
		}
		vs, _, err := views()
		if err != nil {
			return vuln.View{}, err
		}
		var hits []vuln.View
		for _, v := range vs {
			if v.Key == rest[0] {
				return v, nil
			}
			if v.Advisory == rest[0] && v.Status != vuln.StatusFixed {
				hits = append(hits, v)
			}
		}
		switch len(hits) {
		case 1:
			return hits[0], nil
		case 0:
			return vuln.View{}, fmt.Errorf("no current finding %q (logline vulns list)", rest[0])
		}
		return vuln.View{}, fmt.Errorf("%s is found in %d components; name the finding by its key (logline vulns list)", rest[0], len(hits))
	}
	printJSON := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	switch sub {
	case "status":
		vs, chk, err := views()
		if err != nil {
			return err
		}
		sum := vuln.Summarize(vs)
		if *asJSON {
			return printJSON(map[string]any{"check": chk, "summary": sum})
		}
		fmt.Println(chk.Text)
		if chk.Error != "" {
			fmt.Println("Last error:", chk.Error)
		}
		fmt.Printf("Needing attention: %d (%d critical, %d high, %d medium, %d low, %d unrated)\n", sum.Unaddr, sum.Open["critical"], sum.Open["high"], sum.Open["medium"], sum.Open["low"], sum.Open["unknown"])
		fmt.Printf("Accepted risks: %d, mitigated: %d, due for a re-check: %d, fixed: %d\n", sum.Accepted, sum.Mitigated, sum.Recheck, sum.Fixed)
		return nil
	case "list":
		vs, _, err := views()
		if err != nil {
			return err
		}
		f := vuln.Filter{}
		if *status != "" {
			f.Status = []string{*status}
		}
		if *severity != "" {
			f.Severity = []string{*severity}
		}
		vs = f.Apply(vs)
		if *asJSON {
			return printJSON(vs)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SEVERITY\tADVISORY\tCOMPONENT\tINSTALLED\tFIXED\tSTATUS\tCODE\tKEY")
		for _, v := range vs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.Severity, v.Advisory, v.Component.Display(), v.Component.Version, orDash(v.Fixed, "-"), v.Status, v.Reach, v.Key)
		}
		return w.Flush()
	case "check":
		run, err := m.Check(ctx, "cli", "cli")
		record("vuln.check", run.ID, err, map[string]any{"new": len(run.New)})
		if err != nil {
			return err
		}
		fmt.Printf("Checked %d components against %s: %d advisories, %d new findings, %d fixed.\n", run.Checked, run.Source, run.Advisories, len(run.New), len(run.Resolved))
		return nil
	case "import":
		if len(rest) != 1 {
			return usageErr("vulns import needs one file")
		}
		f, err := os.Open(rest[0])
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		comps, _ := m.ComponentsNow(ctx)
		p, err := vuln.ParseFile(st.Name(), f, st.Size(), vuln.Keep(comps))
		if err != nil {
			return err
		}
		run, err := m.Import(ctx, p, st.Name(), "cli", "cli")
		record("vuln.upload", st.Name(), err, map[string]any{"kind": p.Kind, "records": p.Files})
		if err != nil {
			return err
		}
		fmt.Printf("Read %d records (%s), %d about this platform: %d new findings, %d fixed.\n", p.Files, p.Kind, len(p.Advisories), len(run.New), len(run.Resolved))
		return nil
	case "accept", "mitigate":
		v, err := find()
		if err != nil {
			return err
		}
		if _, err := stores.auth.User(strings.TrimSpace(*owner)); err != nil {
			return fmt.Errorf("no account %q: the owner is an account here", *owner)
		}
		d := vuln.Decision{Key: v.Key, Kind: sub, Reason: *reason, Owner: *owner}
		if *expires != "" {
			t, err := time.Parse("2006-01-02", *expires)
			if err != nil {
				return usageErr("--expires is YYYY-MM-DD")
			}
			d.Expires = t.Add(24*time.Hour - time.Second)
		}
		if *recheck != "" {
			t, err := time.Parse("2006-01-02", *recheck)
			if err != nil {
				return usageErr("--recheck is YYYY-MM-DD")
			}
			d.Recheck = t.Add(24*time.Hour - time.Second)
		}
		out, err := m.Decide(d, "cli")
		record("vuln."+sub, v.Key, err, map[string]any{"owner": out.Owner})
		if err != nil {
			return err
		}
		fmt.Printf("%s: %s recorded for %s.\n", v.Advisory, map[string]string{"accept": "the accepted risk", "mitigate": "the mitigation"}[sub], v.Component.Display())
		return nil
	case "reopen":
		v, err := find()
		if err != nil {
			return err
		}
		_, err = m.Reopen(v.Key, "cli")
		record("vuln.reopen", v.Key, err, nil)
		if err != nil {
			return err
		}
		fmt.Printf("%s is open again.\n", v.Advisory)
		return nil
	}
	return usageErr("unknown vulns subcommand %q", sub)
}

// vulnsFetch asks OSV about the components of an SBOM and writes the
// result file an air-gapped host imports.
func vulnsFetch(ctx context.Context, sbomFile, out, osv string) error {
	if sbomFile == "" || out == "" {
		return usageErr("vulns fetch needs --sbom <file> and -o <result file>")
	}
	data, err := os.ReadFile(sbomFile) // #nosec G304 -- the SBOM file the operator names with --sbom
	if err != nil {
		return err
	}
	_, _, comps, err := vuln.ParseCycloneDX(data)
	if err != nil {
		return err
	}
	var ask []vuln.Component
	for _, c := range comps {
		if c.Ecosystem != "" && c.Version != "" {
			ask = append(ask, c)
		}
	}
	if len(ask) == 0 {
		return errors.New("the SBOM lists no component OSV knows how to check")
	}
	cl := vuln.Client{Base: osv, Agent: "logline/" + version}
	hits, err := cl.QueryBatch(ctx, ask)
	if err != nil {
		return err
	}
	var ids []string
	seen := map[string]bool{}
	for _, hs := range hits {
		for _, h := range hs {
			if !seen[h.ID] {
				seen[h.ID] = true
				ids = append(ids, h.ID)
			}
		}
	}
	recs, err := cl.GetAll(ctx, ids, nil)
	if err != nil {
		return err
	}
	// Ratings from the GitHub aliases of advisories that give none.
	var more []string
	for _, o := range recs {
		if len(o.Severity) > 0 {
			continue
		}
		for _, a := range o.Aliases {
			if strings.HasPrefix(a, "GHSA-") && !seen[a] {
				seen[a] = true
				more = append(more, a)
			}
		}
	}
	if extra, err := cl.GetAll(ctx, more, nil); err == nil {
		for id, o := range extra {
			recs[id] = o
		}
	}
	res := vuln.Result{Format: vuln.ResultFormat, FetchedAt: time.Now().UTC(), Source: cl.Base, Components: len(ask)}
	if res.Source == "" {
		res.Source = vuln.DefaultOSV
	}
	for _, o := range recs {
		res.Advisories = append(res.Advisories, o)
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}
	fmt.Printf("Asked about %d components: %d advisories in %s. Import it on the host with logline vulns import, or upload it on its Vulnerabilities page.\n", len(ask), len(res.Advisories), out)
	return nil
}
