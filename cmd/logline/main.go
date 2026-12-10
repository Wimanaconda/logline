// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Command logline is the development CLI: parse SPL, plan and run searches,
// load the sample dataset, and manage inputs, sourcetypes and Vector.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/ops"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
)

// version is the engine's version; a build sets another with
// `-ldflags "-X main.version=..."`.
var version = "1.10.0-dev"

func usage() {
	fmt.Fprint(os.Stderr, `logline `+version+`, open source under the Apache License 2.0 (https://logline.cloud)

Usage: logline [--verbose] <command> [flags]

  logline spl parse <query>              print the parsed pipeline
  logline spl plan  [flags] <query>      print the ClickHouse SQL and residual steps
  logline spl run   [flags] <query>      run the search against ClickHouse, or through the engine with --token
  logline dev load  [flags]              create the schema and load the sample dataset
  logline inputs list|add|show|rm|enable|disable   manage data inputs (inputs tokens: a HEC input's tokens)
  logline sourcetypes list|show|vrl|add|rm|test|guess   manage parsing recipes
  logline extractions list|show|add|set|enable|disable|rm|detect|generate|test   search-time field extractions: the field extractor from a shell (docs/EXTRACTIONS.md)
  logline summaries list|show|check|create|backfill|pause|resume|rebuild|rm|fill   summaries: stats and timechart searches kept per bucket so long ranges read them, not the events (docs/SUMMARIES.md)
  logline vector render|apply            generate and validate Vector's configuration
  logline serve [flags]                  run the HTTP API and web UI
  logline users list|add|passwd|role|indexes|enable|disable|rm|tokens   manage local accounts
  logline roles list|capabilities|add|set|rm   manage roles: capabilities and the indexes they may search
  logline apps list|show|install|remove        apps: connectors with their sourcetypes, dashboards and searches (docs/APPS.md)
  logline inbox list|show|assign|status|comment|tag|snooze|metrics|cases|export|settings|sweep   the alert inbox: what fired, triaged from a shell (docs/INBOX.md)
  logline destinations list|show|add|set|test|log|remove   where the chat and paging alert actions send: Slack, Teams, PagerDuty, chat webhooks (docs/NOTIFICATIONS.md)
  logline egress show|mode|proxy|no-proxy|ca add|ca remove|allow|clickhouse|test   the outbound proxy, trusted CAs and allow-list every outbound call uses (docs/OUTBOUND.md)
  logline intel status|feeds|presets|add|refresh|enable|disable|remove|check|allow|build   threat intelligence: indicator feeds matched against events by ioc and the built-in detection (docs/INTEL.md)
  logline baselines list|show|create|enable|disable|build|entities|suppress|unsuppress|reset|remove   Unusual activity alerts: each entity against its own baseline (docs/BASELINES.md)
  logline sbom [--format cyclonedx|spdx|text] [--host]   this build's software bill of materials (docs/VULNERABILITIES.md)
  logline vulns status|list|check|import|fetch|accept|mitigate|reopen   the platform's own vulnerabilities, checked against OSV.dev (docs/VULNERABILITIES.md)
  logline geoip status|load <file> [--check]|remove   the GeoIP database iplocation reads: DB-IP's City Lite CSV or MaxMind's GeoLite2 City CSV zip (docs/LOOKUPS.md)
  logline config log|diff|restore <commit> [path...]   the configuration history: who changed what, the diff, and a restore (docs/CONFIG-HISTORY.md)
  logline config remote set|show|rm      a push-only mirror of the history on a git server, with a deploy key
  logline bench load|measure|check|report|search   send load to the inputs, measure the pipeline, judge a run, write the sizing rows, measure the skip indexes (docs/BENCH.md)
  logline storage list|add-disk|rebalance|remove-disk   grow the datastore onto more disks (docs/INSTALL.md)
  logline storage add-tier|remove-tier   a cold tier for older events: a bucket or a mount (docs/INSTALL.md)
  logline storage guard status|set|preview|rolloff|resume|history   resource protection: halt new logs or roll off old ones when a disk or the memory fills (docs/RESOURCE-PROTECTION.md)
  logline store show|migrate <files|clickhouse>   where the engine's state lives; migrate moves it, engine stopped (docs/STORE.md)
  logline cluster init --addr IP [--name NODE]   make this host the first node of a cluster (docs/CLUSTER.md)
  logline cluster bundle --for IP --out FILE [--shard N|--new-shard|--ingest]   write the file the host at IP joins with (on a data node)
  logline cluster join --bundle FILE [--name NODE] [--witness]   make this fresh host a node, a witness, or an ingest node (a bundle made with --ingest)
  logline cluster rebalance [--dry-run] [--host H]   move the hosts whose events sit on a shard the hash no longer picks
  logline cluster add-shard --bundle FILE [--name NODE]   make this fresh host the first node of a new shard
  logline cluster status                 the membership, the Keepers, the replicas and the leader
  logline cluster remove NODE [--dry-run] [--yes]   take a node out of the cluster (a data node is drained first)
  logline cluster drain NODE [--dry-run] [--yes]    stop inserts and searches reaching a data node; undrain NODE puts it back
  logline cluster set-address NODE IP [--dry-run] [--yes]   change a node's address on every node
  logline license ...                     deprecated, does nothing: Logline needs no license since 1.9.0 (goes away in 2.0)
  logline release key|keygen|sign|verify   the owner's release tools: the offline release key and the signatures a release carries (docs/VERSIONING.md)
  logline retention list|set|unset|apply|preview   how long each index keeps its events, and how long on the host's own disks (docs/RETENTION.md)
  logline retention export|exports|export-get   write expiring days of exported indexes as Parquet to the backup target, list and fetch them
  logline firewall show|check|allow|deny|remove|mode|disable|peers   who may connect to Logline's own listeners; disable is the break-glass (docs/FIREWALL.md)
  logline install [flags]                install this host (Ubuntu): users, ClickHouse, Vector, units, TLS, admin
  logline upgrade [--check] [--no-backup] [--force] [--rollback]   move an installed host to this binary's versions, with a backup first
  logline upgrade fetch [--version V] | stage --from FILE | staged | --staged V [--check]   a release from logline.cloud or a file, verified and staged, then run
  logline tune [--profile P] [--dry-run]   recompute the search and memory limits from the RAM and apply them; --dry-run: what would change (docs/SEARCH-LIMITS.md)
  logline doctor [--json]                health checks of an installed host; exit 1 on failure
  logline support-bundle [--out FILE] [--since 1h] [--parts P] [--send]   a redacted tar.gz for a bug report; --send opens a support case (docs/SELF-LOGGING.md)
  logline service status|start|stop|restart|logs [engine|vector|clickhouse|helper]
  logline helper                         the root service-control helper (run by logline-helper.service)
  logline backup [--to DIR] [--keep N] [--no-clickhouse] [--full] [--local-only]   back up /etc/logline, the engine's data and the events table
  logline backup list [--remote]         the backups, newest first; --remote: at the backup target
  logline backup keep [N]                how many nightly backups this host keeps
  logline backup schedule [HH:MM]        when the nightly backup starts, local time
  logline backup verify [--remote] <name>   read a backup back completely, on this host or at the target
  logline backup target [show|set|test|none|clear]   where backups are copied to: a bucket, a path or another host over sftp (docs/BACKUP.md)
  logline backup seal [name]             copy the newest backup to the target again, encrypted with the backup passphrase
  logline restore [--dry-run] [--no-clickhouse] [--from-remote] <name>     verify a backup, then put it back
  logline uninstall [--purge]            remove the services and binaries (--purge: and all data)
  logline version

Inputs, sourcetypes and the generated Vector config live in --data
(default ./data, or $LOGLINE_DATA).

A command that fails prints one line, "error: <what went wrong>", and
exits 1 (2 for a usage mistake). --verbose (-v, anywhere on the line)
shows the steps: what doctor and storage run and write, every command
service runs, and debug-level logging from serve and helper.

Copyright (c) 2026 Carbon Hammer LLC. Logline is open source under the
Apache License 2.0: the terms are in LICENSE, the third-party components
in NOTICE, and the trademark policy in TRADEMARKS.md.

Flags for plan and run:
  --earliest  default time range start (Splunk modifier, default -24h)
  --latest    default time range end (default now)
  --limit     cap on raw events (default 1000, 0 = none)
  --db        ClickHouse database (default logline)
Flags for run and dev load:
  --dsn       ClickHouse HTTP URL, default $LOGLINE_CH_DSN or http://localhost:8123
  --format    table, json or csv (run only)
`)
}

// verbose is `logline --verbose`: the commands show their steps, and the
// engine and helper log at debug level (logx.Verbose).
var verbose bool

// usageError is a mistake on the command line (an unknown command or
// subcommand, a missing argument); the process exits 2 for it.
type usageError string

func (e usageError) Error() string { return string(e) }

// usageErr makes a usageError from a format and arguments.
func usageErr(format string, args ...any) error {
	return usageError(fmt.Sprintf(format, args...))
}

func main() {
	var args []string
	args, verbose = globalFlags(os.Args[1:])
	logx.Verbose = verbose
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	// How long a search's text may be (LOGLINE_SEARCH_MAX_QUERY_BYTES),
	// for every command that parses one: serve and spl run among them.
	// A bad value is the limits' error where they are read in full.
	if l, err := limits.FromEnv(os.Getenv); err == nil {
		spl.SetMaxQueryBytes(l.MaxQueryBytes)
	}
	// A bug is reported like any other failure, one line, so that a
	// script sees "error:" and the exit status; the stack is for a bug
	// report and comes with --verbose.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "error: internal error: %v (run with --verbose for the stack)\n", r)
			if verbose {
				os.Stderr.Write(debug.Stack()) // best effort: the stack is diagnostic output
			}
			os.Exit(1)
		}
	}()
	loadInstalledEnv()
	installEgress()
	err := run(args)
	var usage usageError
	var status exitStatus
	switch {
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
		// -h: the flag package printed the command's flags already.
	case errors.As(err, &status):
		// A command it ran said why already (upgrade --staged).
		os.Exit(int(status))
	case errors.As(err, &usage):
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// globalFlags takes --verbose (or -v) out of the arguments wherever it
// stands, so that `logline -v doctor` and `logline doctor -v` both work
// and no command has to know the flag.
func globalFlags(args []string) (rest []string, verbose bool) {
	for _, a := range args {
		if a == "-v" || a == "--verbose" {
			verbose = true
			continue
		}
		rest = append(rest, a)
	}
	return rest, verbose
}

// run dispatches to the command; every failure comes back as an error for
// main to report, so no command prints its own and exits.
func run(args []string) error {
	switch args[0] {
	case "install":
		return installCmd(args[1:])
	case "upgrade":
		return upgradeCmd(args[1:])
	case "tune":
		return tuneCmd(args[1:])
	case "doctor":
		return doctorCmd(args[1:])
	case "support-bundle":
		return supportBundleCmd(args[1:])
	case "backup":
		return backupCmd(args[1:])
	case "restore":
		return restoreCmd(args[1:])
	case "uninstall":
		return uninstallCmd(args[1:])
	case "service":
		return serviceCmd(args[1:])
	case "helper":
		return helperCmd(args[1:])
	case "ops-run":
		// A step the Settings pages asked for, started by the helper in
		// a unit of its own; not for typing.
		return ops.RunJobCmd(args[1:])
	case "spl":
		return splCmd(args[1:])
	case "dev":
		return devCmd(args[1:])
	case "inputs":
		return inputsCmd(args[1:])
	case "sourcetypes":
		return sourcetypesCmd(args[1:])
	case "vector":
		return vectorCmd(args[1:])
	case "serve":
		return serveCmd(args[1:])
	case "users":
		return usersCmd(args[1:])
	case "roles":
		return rolesCmd(args[1:])
	case "apps":
		return appsCmd(args[1:])
	case "geoip":
		return geoipCmd(args[1:])
	case "intel":
		return intelCmd(args[1:])
	case "sbom":
		return sbomCmd(args[1:])
	case "vulns":
		return vulnsCmd(args[1:])
	case "summaries":
		return summariesCmd(args[1:])
	case "extractions":
		return extractionsCmd(args[1:])
	case "inbox":
		return inboxCmd(args[1:])
	case "baselines":
		return baselinesCmd(args[1:])
	case "destinations":
		return destinationsCmd(args[1:])
	case "egress":
		return egressCmd(args[1:])
	case "config":
		return configCmd(args[1:])
	case "bench":
		return benchCmd(args[1:])
	case "storage":
		return storageCmd(args[1:])
	case "store":
		return storeCmd(args[1:])
	case "cluster":
		return clusterCmd(args[1:])
	case "license":
		return licenseCmd(args[1:])
	case "retention":
		return retentionCmd(args[1:])
	case "firewall":
		return firewallCmd(args[1:])
	case "release":
		return releaseCmd(args[1:])
	case "version":
		// The bare version and nothing else, on stdout or stderr: scripts,
		// the upgrade's binaryVersion and older engines' tests read it,
		// some with the two streams combined. The license is in the help.
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		return usageErr("unknown command %q", args[0])
	}
	return nil
}

func defaultDSN() string {
	if v := os.Getenv("LOGLINE_CH_DSN"); v != "" {
		return v
	}
	return "http://localhost:8123"
}

type searchFlags struct {
	fs       *flag.FlagSet
	earliest string
	latest   string
	limit    int
	db       string
	dsn      string
	format   string
	tz       string
	// token, url, ca and insecure send the search to the engine's API
	// under a token; as plans with an account's indexes (D131-5).
	token    string
	url      string
	ca       string
	insecure bool
	as       string
}

func newSearchFlags(name string) *searchFlags {
	f := &searchFlags{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.fs.StringVar(&f.earliest, "earliest", "-24h", "default earliest time")
	f.fs.StringVar(&f.latest, "latest", "now", "default latest time")
	f.fs.IntVar(&f.limit, "limit", 1000, "cap on raw events")
	f.fs.StringVar(&f.db, "db", "logline", "ClickHouse database")
	f.fs.StringVar(&f.dsn, "dsn", defaultDSN(), "ClickHouse HTTP URL")
	f.fs.StringVar(&f.format, "format", "table", "output format: table, json, csv")
	f.fs.StringVar(&f.tz, "tz", "UTC", "IANA time zone earliest= and latest= are read in")
	f.fs.StringVar(&f.token, "token", "", "search through the engine's API with this API token (default $LOGLINE_TOKEN), under the token's access")
	f.fs.StringVar(&f.url, "url", envOr("LOGLINE_URL", "https://127.0.0.1"), "the engine's URL for --token")
	f.fs.StringVar(&f.ca, "ca", "", "a PEM certificate to trust for --url, such as the engine's own")
	f.fs.BoolVar(&f.insecure, "insecure", false, "with --token to an engine on this host, do not check its certificate")
	f.fs.StringVar(&f.as, "as", "", "plan with this account's index access (needs the data directory)")
	return f
}

// location resolves --tz; UTC is nil, as the planner expects.
func (f *searchFlags) location() (*time.Location, error) {
	if f.tz == "" || strings.EqualFold(f.tz, "UTC") {
		return nil, nil
	}
	if f.tz == "Local" {
		return nil, fmt.Errorf("--tz needs an IANA name such as Europe/Berlin, not Local")
	}
	loc, err := time.LoadLocation(f.tz)
	if err != nil {
		return nil, fmt.Errorf("--tz: %w", err)
	}
	return loc, nil
}

func (f *searchFlags) parse(args []string) (string, error) {
	// Allow flags before or after the query.
	var query []string
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			// A boolean flag (--insecure) takes no value after it.
			if fl := f.fs.Lookup(strings.TrimLeft(a, "-")); fl != nil {
				if b, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
					continue
				}
			}
			if !strings.Contains(a, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		query = append(query, a)
	}
	if err := f.fs.Parse(flags); err != nil {
		return "", err
	}
	q := strings.TrimSpace(strings.Join(query, " "))
	if q == "" {
		return "", fmt.Errorf("missing query")
	}
	return q, nil
}

func (f *searchFlags) planOptions() (plan.Options, error) {
	loc, err := f.location()
	if err != nil {
		return plan.Options{}, err
	}
	// The terminal reads ClickHouse directly: it plans with every index,
	// or with an account's for --as (AUTH.md, "Terminal").
	indexes, err := f.indexAccess()
	if err != nil {
		return plan.Options{}, err
	}
	return plan.Options{Database: f.db, Now: time.Now(), DefaultEarliest: f.earliest, DefaultLatest: f.latest, EventLimit: f.limit, TimeZone: loc, Indexes: indexes, SearchTime: cliSearchTime()}, nil
}

func splCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("spl needs a subcommand: parse, plan or run")
	}
	cliMacros()
	switch args[0] {
	case "parse":
		q := strings.TrimSpace(strings.Join(args[1:], " "))
		if q == "" {
			return fmt.Errorf("missing query")
		}
		pl, err := spl.Parse(q)
		if err != nil {
			return err
		}
		for i, c := range pl.Commands {
			fmt.Printf("%2d  %s\n", i+1, spl.FormatCommand(c))
		}
		return nil
	case "plan":
		f := newSearchFlags("plan")
		q, err := f.parse(args[1:])
		if err != nil {
			return err
		}
		if f.token != "" {
			return usageErr("--token searches through the engine; spl plan plans here (use --as for an account's indexes)")
		}
		pl, err := spl.Parse(q)
		if err != nil {
			return err
		}
		opts, err := f.planOptions()
		if err != nil {
			return err
		}
		p, err := plan.Build(pl, opts)
		if err != nil {
			return err
		}
		fmt.Print(p.Describe())
		return nil
	case "run":
		f := newSearchFlags("run")
		q, err := f.parse(args[1:])
		if err != nil {
			return err
		}
		if f.apiToken() != "" {
			if f.as != "" {
				return usageErr("--token and --as do not go together: the token says whose access it is")
			}
			return runRemote(f, q)
		}
		return runSearch(f, q)
	}
	return usageErr("unknown spl subcommand %q", args[0])
}

func runSearch(f *searchFlags, q string) error {
	main, err := ch.Open(f.dsn, f.db)
	if err != nil {
		return err
	}
	client := searchClient(main)
	loc, err := f.location()
	if err != nil {
		return err
	}
	// Ctrl-C kills the query in ClickHouse too, rather than leaving it
	// running there.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	indexes, err := f.indexAccess()
	if err != nil {
		return err
	}
	release, err := cliSlot(ctx)
	if err != nil {
		return err
	}
	defer release()
	res, err := search.Run(ctx, client, q, search.Options{
		Database: f.db, Earliest: f.earliest, Latest: f.latest, Limit: f.limit, TimeZone: loc,
		QueryID: "cli-" + randomID(), Killer: main, Indexes: indexes,
		SearchTime: cliSearchTime(), GeoIP: cliGeoIP(main, f.db),
	})
	if err != nil {
		var qe *search.QueryError
		if errors.As(err, &qe) {
			return fmt.Errorf("%w\n\nquery was:\n%s", qe.Err, qe.SQL)
		}
		return err
	}
	table := &exec.Table{Columns: res.Columns, Rows: res.Rows}
	switch f.format {
	case "json":
		return printJSON(table)
	case "csv":
		return printCSV(table)
	}
	printTable(table)
	fmt.Fprintf(os.Stderr, "%d result(s) in %s\n", len(table.Rows), res.Elapsed.Round(time.Millisecond))
	return nil
}

func printTable(t *exec.Table) {
	const maxWidth = 80
	widths := make([]int, len(t.Columns))
	cells := make([][]string, len(t.Rows))
	for i, c := range t.Columns {
		widths[i] = len(c)
	}
	for ri, r := range t.Rows {
		cells[ri] = make([]string, len(t.Columns))
		for ci, c := range t.Columns {
			s := strings.ReplaceAll(exec.Format(r[c]), "\n", "; ")
			if len(s) > maxWidth {
				s = s[:maxWidth-3] + "..."
			}
			cells[ri][ci] = s
			if len(s) > widths[ci] {
				widths[ci] = len(s)
			}
		}
	}
	line := func(parts []string) {
		for i, p := range parts {
			if i > 0 {
				fmt.Print("  ")
			}
			fmt.Printf("%-*s", widths[i], p)
		}
		fmt.Println()
	}
	line(t.Columns)
	seps := make([]string, len(t.Columns))
	for i, w := range widths {
		seps[i] = strings.Repeat("-", w)
	}
	line(seps)
	for _, r := range cells {
		line(r)
	}
}

func printJSON(t *exec.Table) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	out := make([]map[string]any, len(t.Rows))
	for i, r := range t.Rows {
		m := map[string]any{}
		for _, c := range t.Columns {
			m[c] = jsonValue(r[c])
		}
		out[i] = m
	}
	return enc.Encode(out)
}

func jsonValue(v any) any {
	if tm, ok := v.(time.Time); ok {
		return tm.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return v
}

func printCSV(t *exec.Table) error {
	quote := func(s string) string {
		if strings.ContainsAny(s, ",\"\n") {
			return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		return s
	}
	fmt.Println(strings.Join(t.Columns, ","))
	for _, r := range t.Rows {
		parts := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			parts[i] = quote(exec.Format(r[c]))
		}
		fmt.Println(strings.Join(parts, ","))
	}
	return nil
}

func devCmd(args []string) error {
	if len(args) == 0 || args[0] != "load" {
		return usageErr("dev needs the load subcommand")
	}
	fs := flag.NewFlagSet("dev load", flag.ContinueOnError)
	dsn := fs.String("dsn", defaultDSN(), "ClickHouse HTTP URL")
	db := fs.String("db", "logline", "ClickHouse database")
	drop := fs.Bool("drop", false, "drop and recreate the events table first")
	activity := fs.Bool("activity", false, "load the Unusual activity dataset instead: weeks of sign-ins and processes ending now, with anomalies on the last day (docs/BASELINES.md)")
	weeks := fs.Int("weeks", 5, "with --activity, how many weeks")
	noise := fs.Float64("noise", 0.25, "with --activity, how much the counts vary, 0 to 1")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	client, err := ch.Open(*dsn, "")
	if err != nil {
		return err
	}
	ctx := context.Background()
	v, err := client.Ping(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("ClickHouse %s at %s\n", v, *dsn)
	if *activity {
		end := time.Now().UTC().Truncate(time.Hour)
		n, err := devdata.LoadActivity(ctx, client, *db, devdata.ActivityOptions{End: end, Weeks: *weeks, Noise: *noise})
		if err != nil {
			return err
		}
		fmt.Printf("loaded %d events into %s.events (%d weeks to %s, the anomalies on the last day)\n", n, *db, *weeks, end.Format(time.RFC3339))
		return nil
	}
	n, err := devdata.Load(ctx, client, *db, *drop)
	if err != nil {
		return err
	}
	fmt.Printf("loaded %d events into %s.events (%s to %s)\n", n, *db,
		devdata.Base.Format(time.RFC3339), devdata.Base.Add(3*24*time.Hour).Format(time.RFC3339))
	return nil
}

// searchClient is the client searches run through: on an installed host,
// the search user from engine.env, whose ClickHouse profile bounds every
// query; elsewhere the client as given.
func searchClient(c *ch.Client) *ch.Client {
	if u := os.Getenv("LOGLINE_CH_SEARCH_USER"); u != "" {
		return c.As(u, os.Getenv("LOGLINE_CH_SEARCH_PASSWORD"))
	}
	return c
}

func randomID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // cannot fail: crypto/rand.Read never returns an error (Go 1.24+)
	return hex.EncodeToString(b[:])
}

// cliSlot holds one of the host's command-line search slots while a
// search runs (D135-8): as many as an admin may run in the engine
// (LOGLINE_SEARCH_PER_ADMIN), lock files under the data directory,
// waiting up to a minute for one. Without a data directory (not an
// installed host) there are none; a directory it cannot write is said
// and the search runs, bounded by the search profile as ever.
func cliSlot(ctx context.Context) (func(), error) {
	dir := defaultDataDir()
	if _, err := os.Stat(dir); err != nil {
		return func() {}, nil
	}
	lim, err := limits.FromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	lim = lim.WithDefaults(limits.Defaults())
	slots := limits.FileSlots{Dir: filepath.Join(dir, "cli-slots"), N: lim.PerAdmin, Wait: time.Minute}
	release, err := slots.Acquire(ctx, func() {
		held := fmt.Sprintf("all %d are in use", slots.N)
		if slots.N == 1 {
			held = "the only one is in use"
		}
		fmt.Fprintf(os.Stderr, "waiting for a command-line search slot: %s (up to a minute)\n", held)
	})
	var busy *limits.SlotsBusyError
	switch {
	case err == nil:
		return release, nil
	case errors.As(err, &busy), ctx.Err() != nil:
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "warning: searching without a command-line slot: %v\n", err)
	return func() {}, nil
}
