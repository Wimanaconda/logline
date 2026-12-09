// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Wimanaconda/logline/internal/bench"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// benchCmd sends load to the inputs and measures what the pipeline did
// with it (docs/BENCH.md).
func benchCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("bench needs a subcommand: load, measure, check, report or search")
	}
	switch args[0] {
	case "load":
		return benchLoad(args[1:])
	case "measure":
		return benchMeasure(args[1:])
	case "check":
		return benchCheck(args[1:])
	case "report":
		return benchReport(args[1:])
	case "search":
		return benchSearch(args[1:])
	}
	return usageErr("unknown bench subcommand %q", args[0])
}

// benchCheck applies docs/BENCH.md's checklist to what bench measure
// wrote (one report, or one per line from --every), prints one line per
// report and the failures, and exits 1 when there are any. The nightly
// run judges itself with it.
func benchCheck(args []string) error {
	fs := flag.NewFlagSet("bench check", flag.ContinueOnError)
	rate := fs.Float64("rate", 0, "the rate bench load was asked for; the indexed rate must reach --min-rate-share of it (0 skips the check)")
	share := fs.Float64("min-rate-share", 0.9, "the share of --rate the indexed rate must reach")
	lag := fs.Duration("lag-p95", 5*time.Second, "the most the p95 lag may be")
	parts := fs.Int64("max-parts", 100, "the most active parts one partition may hold")
	buffer := fs.Float64("max-buffer", 0, "the most events one Vector buffer may hold (default a minute at --rate, or 100000)")
	searchMs := fs.Float64("search-ms", 5000, "the slowest a search under load may be, in milliseconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErr("usage: logline bench check [flags] <report.json | run.jsonl | ->")
	}
	var in io.Reader = os.Stdin
	if fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	reports, err := bench.ReadReports(in)
	if err != nil {
		return err
	}
	fmt.Print(bench.Summary(reports))
	fails := bench.Check(reports, bench.CheckOptions{Rate: *rate, MinRateShare: *share, LagP95: *lag, MaxParts: *parts, MaxBuffer: *buffer, SearchMs: *searchMs})
	if len(fails) == 0 {
		fmt.Printf("ok: the run passes the checklist (%d report%s)\n", len(reports), plural(len(reports)))
		return nil
	}
	for _, f := range fails {
		fmt.Println("FAIL " + f)
	}
	return fmt.Errorf("%d check%s failed", len(fails), plural(len(fails)))
}

// benchReport reads the steps of a ceiling run (scripts/bench-ceiling.sh:
// one directory per rate) and writes the sizing rows for INSTALL.md,
// the details each row leaves out, and the verdict on where the host
// gave, all from the reports rather than from a reading of them.
func benchReport(args []string) error {
	fs := flag.NewFlagSet("bench report", flag.ContinueOnError)
	host := fs.String("host", "", "the host for the rows' first column (CPUs, RAM, disk)")
	profile := fs.String("profile", "", "the installer's profile on the host")
	share := fs.Float64("min-rate-share", 0.9, "the share of a step's rate the indexed rate must reach for the step to have held")
	lag := fs.Duration("lag-p95", 5*time.Second, "the most the p95 lag may be")
	parts := fs.Int64("max-parts", 100, "the most active parts one partition may hold")
	buffer := fs.Float64("max-buffer", 0, "the most events one Vector buffer may hold (default a minute at the step's rate)")
	searchMs := fs.Float64("search-ms", 5000, "the slowest a search under load may be, in milliseconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return usageErr("usage: logline bench report [flags] <step dir>...")
	}
	var steps []bench.Step
	for _, dir := range fs.Args() {
		s, err := bench.ReadStep(dir)
		if err != nil {
			return err
		}
		steps = append(steps, s)
	}
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].Rate < steps[j].Rate })
	o := bench.CheckOptions{MinRateShare: *share, LagP95: *lag, MaxParts: *parts, MaxBuffer: *buffer, SearchMs: *searchMs}
	fmt.Println("## Sizing rows (INSTALL.md, \"Events per hour a host takes\")")
	fmt.Println()
	fmt.Print(bench.Rows(steps, *host, *profile, o))
	fmt.Println()
	fmt.Println("## Details")
	fmt.Println()
	fmt.Print(bench.Details(steps, o))
	fmt.Println()
	fmt.Println("## Verdict")
	fmt.Println()
	fmt.Print(bench.Verdict(steps, o))
	return nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func benchLoad(args []string) error {
	fs := flag.NewFlagSet("bench load", flag.ContinueOnError)
	syslogUDP := fs.String("syslog-udp", "", "send sshd lines as syslog datagrams to host:port")
	syslogTCP := fs.String("syslog-tcp", "", "send sshd lines as syslog over TCP to host:port")
	tcpJSON := fs.String("tcp-json", "", "send an application's JSON lines over TCP to host:port")
	var hecs stringList
	fs.Var(&hecs, "hec", "send nginx access lines as HEC events to this base URL, e.g. http://127.0.0.1:8088; repeat it for several nodes, which share the rate")
	hecToken := fs.String("hec-token", os.Getenv("LOGLINE_HEC_TOKEN"), "the HEC input's token (default $LOGLINE_HEC_TOKEN)")
	hosts := fs.Int("hosts", 0, "spread the HEC events over this many host names (bench-001...), so every shard of a cluster takes some; 0 keeps three web hosts")
	rate := fs.Int("rate", 2800, "events per second across the targets (2,800 a second is 10 million an hour)")
	duration := fs.Duration("duration", 10*time.Minute, "how long to send; 0 sends until interrupted")
	burst := fs.Float64("burst", 0, "multiply the rate by this for --burst-for out of every --burst-every (0: no bursts)")
	burstEvery := fs.Duration("burst-every", 5*time.Minute, "how often a burst starts")
	burstFor := fs.Duration("burst-for", 30*time.Second, "how long a burst lasts")
	seed := fs.Int64("seed", 1, "seed for the generated lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var targets []bench.Target
	for kind, addr := range map[string]string{"syslog-udp": *syslogUDP, "syslog-tcp": *syslogTCP, "tcp-json": *tcpJSON} {
		if addr != "" {
			targets = append(targets, bench.Target{Kind: kind, Addr: addr})
		}
	}
	for _, addr := range hecs {
		targets = append(targets, bench.Target{Kind: "hec", Addr: addr, Token: *hecToken, Hosts: *hosts})
	}
	sort.SliceStable(targets, func(i, j int) bool { return targets[i].Kind < targets[j].Kind })
	if len(targets) == 0 {
		return errors.New("name at least one target: --syslog-udp, --syslog-tcp, --tcp-json or --hec")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.Kind + " " + t.Addr
	}
	fmt.Fprintf(os.Stderr, "sending %d events a second to %s for %s\n", *rate, strings.Join(names, ", "), orForever(*duration))
	st, err := bench.Load(ctx, bench.LoadOptions{Targets: targets, Rate: *rate, Duration: *duration, BurstFactor: *burst, BurstEvery: *burstEvery, BurstFor: *burstFor, Seed: *seed,
		ReportEvery: 10 * time.Second, Report: func(s bench.Stats) { fmt.Fprintln(os.Stderr, loadLine(s)) }})
	if err != nil {
		return err
	}
	fmt.Println(loadLine(st))
	if st.Errors > 0 {
		return fmt.Errorf("%d events could not be sent", st.Errors)
	}
	return nil
}

func orForever(d time.Duration) string {
	if d == 0 {
		return "until interrupted"
	}
	return d.String()
}

// loadLine is one report: the interval since the previous one first, so
// a stall shows, then the run's totals.
func loadLine(s bench.Stats) string {
	line := fmt.Sprintf("%6.0fs  last %.0fs: sent %d (%.0f a second)", s.Elapsed.Seconds(), s.Interval.Seconds(), s.IntervalSent, s.IntervalRate)
	if s.IntervalErrors > 0 {
		line += fmt.Sprintf(" failed %d", s.IntervalErrors)
	}
	line += fmt.Sprintf("  total: sent %d (%.0f a second)", s.Sent, s.Rate)
	if s.Errors > 0 {
		line += fmt.Sprintf(" failed %d: %s", s.Errors, s.LastError)
	}
	if s.Reconnects > 0 {
		line += fmt.Sprintf("  reconnects %d", s.Reconnects)
	}
	return line
}

// benchSearch measures the skip indexes against needle searches over
// everything the table holds (docs/BENCH.md, "Searches over long
// ranges").
func benchSearch(args []string) error {
	fs := flag.NewFlagSet("bench search", flag.ContinueOnError)
	dsn := fs.String("dsn", defaultDSN(), "ClickHouse HTTP URL of the engine's account (default $LOGLINE_CH_DSN)")
	db := fs.String("db", "logline", "ClickHouse database")
	needles := fs.Int("needles", 3, "events planted for each needle, spread over the days the table holds")
	repeat := fs.Int("repeat", 3, "runs of each search; the median is reported")
	common := fs.String("common", "error", "a word in many events, searched for contrast")
	clean := fs.Bool("clean", false, "delete the planted events afterwards")
	asJSON := fs.Bool("json", false, "print the report as one JSON object")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	lim, err := searchLimits()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := bench.Search(ctx, bench.SearchOptions{Client: client, SearchClient: searchClient(client), Limits: lim, Database: *db, Needles: *needles, Repeat: *repeat, Common: *common, Clean: *clean})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSONValue(r)
	}
	fmt.Print(bench.FormatSearch(r))
	return nil
}

func benchMeasure(args []string) error {
	fs := flag.NewFlagSet("bench measure", flag.ContinueOnError)
	dsn := fs.String("dsn", defaultDSN(), "ClickHouse HTTP URL of the engine's account (default $LOGLINE_CH_DSN)")
	db := fs.String("db", "logline", "ClickHouse database")
	window := fs.Duration("window", 5*time.Minute, "how far back the ingest and insert figures look")
	sample := fs.Duration("sample", 10*time.Second, "how long to watch the processes' CPU")
	metrics := fs.String("vector-metrics", metricsURL(envOr("LOGLINE_VECTOR_METRICS", ingest.DefaultMetricsAddress)), "Vector's Prometheus exporter (default from $LOGLINE_VECTOR_METRICS, else "+ingest.DefaultMetricsAddress+"; empty skips Vector)")
	asJSON := fs.Bool("json", false, "print the report as one JSON object")
	every := fs.Duration("every", 0, "measure again at this interval, printing a JSON line each time (for a long run); 0 measures once")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	// The searches run as the engine's do: as the search account from
	// engine.env, under the limits set there.
	lim, err := searchLimits()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := bench.MeasureOptions{Client: client, SearchClient: searchClient(client), Limits: lim, Database: *db, Window: *window, Sample: *sample, VectorMetrics: *metrics}
	if *every > 0 {
		// On a fixed cadence, so the windows abut: a measurement takes
		// seconds (the CPU sample, the searches), and sleeping the
		// interval after each would leave that much uncounted between
		// windows, enough to drop a burst from one of them.
		next := time.Now()
		for {
			next = next.Add(*every)
			r, err := bench.Measure(ctx, o)
			if ctx.Err() != nil {
				// Stopped mid-measurement: the searches were cut short,
				// so the report is not one and is not printed.
				return nil
			}
			var b []byte
			if err == nil {
				b, err = json.Marshal(r)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "measure:", err)
			} else {
				fmt.Println(string(b))
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Until(next)):
			}
		}
	}
	r, err := bench.Measure(ctx, o)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSONValue(r)
	}
	printReport(r)
	return nil
}

func metricsURL(addr string) string {
	if addr == "" {
		return ""
	}
	return "http://" + addr + "/metrics"
}

func printReport(r *bench.Report) {
	in := r.Ingest
	fmt.Printf("Ingest, last %s\n", r.Window)
	fmt.Printf("  %d events, %.0f a second (%.1f million an hour)\n", in.Events, in.PerSecond, in.PerSecond*3600/1e6)
	idx := make([]string, 0, len(in.ByIndex))
	for k := range in.ByIndex {
		idx = append(idx, k)
	}
	sort.Strings(idx)
	for _, k := range idx {
		fmt.Printf("    %-12s %d\n", k, in.ByIndex[k])
	}
	fmt.Printf("  lag, send to stored: avg %s  p50 %s  p95 %s  p99 %s  max %s\n", ms(in.LagAvgMs), ms(in.LagP50Ms), ms(in.LagP95Ms), ms(in.LagP99Ms), ms(in.LagMaxMs))
	c := r.ClickHouse
	fmt.Println("ClickHouse")
	// A system table that could not be read prints its error in place of
	// its figures, so a missing grant never reads as a zero.
	failed := make([]string, 0, len(c.Errors))
	for table := range c.Errors {
		failed = append(failed, table)
	}
	sort.Strings(failed)
	for _, table := range failed {
		fmt.Printf("  %s: %s\n", table, c.Errors[table])
	}
	read := func(table string) bool { _, bad := c.Errors[table]; return !bad }
	if read("system.query_log") {
		fmt.Printf("  %d inserts, %.2f a second, %.0f rows each\n", c.Inserts, c.InsertsPerSecond, c.RowsPerInsert)
	}
	if read("system.parts") {
		fmt.Printf("  %d active parts (at most %d in a partition); events table %s on disk, compressed %.1fx\n", c.ActiveParts, c.MaxPartsInPart, bytesH(c.BytesOnDisk), c.Compression)
	}
	if read("system.merges") {
		fmt.Printf("  %d merges running\n", c.Merges)
	}
	if read("system.events") {
		fmt.Printf("  delayed inserts %d, rejected inserts %d (since ClickHouse started)\n", c.DelayedInserts, c.RejectedInserts)
	}
	if read("system.disks") {
		fmt.Printf("  disk %s free of %s\n", bytesH(c.DiskFree), bytesH(c.DiskTotal))
	}
	if read("system.metrics") {
		fmt.Printf("  memory %s\n", bytesH(c.MemoryUsed))
	}
	if v := r.Vector; v != nil {
		fmt.Println("Vector")
		if v.Error != "" {
			fmt.Printf("  %s\n", v.Error)
		} else {
			fmt.Printf("  received %.0f, sent %.0f, discarded %.0f, errors %.0f (since Vector started)\n", v.Received, v.Sent, v.Discarded, v.Errors)
			for k, n := range v.BufferEvents {
				fmt.Printf("  buffer %s: %.0f events, %s\n", k, n, bytesH(int64(v.BufferBytes[k])))
			}
		}
	}
	fmt.Println("Processes")
	if r.ProcessError != "" {
		fmt.Printf("  %s (run on the Linux host the services run on)\n", r.ProcessError)
	} else if len(r.Processes) == 0 {
		fmt.Println("  none found here (run on the host the services run on)")
	}
	for _, p := range r.Processes {
		fmt.Printf("  %-11s pid %-7d cpu %5.1f%%  memory %s\n", p.Name, p.PID, p.CPUPercent, bytesH(p.RSS))
	}
	if r.SearchBounded {
		fmt.Printf("Searches under load, as %s under the search profile's limits\n", r.SearchAs)
	} else {
		fmt.Printf("Searches under load, as %s: no search user configured, so without the search profile's limits\n", r.SearchAs)
	}
	for _, s := range r.Searches {
		if s.Error != "" {
			fmt.Printf("  %8s  %s  error: %s\n", ms(s.Ms), s.Query, s.Error)
			continue
		}
		cut := ""
		if s.LimitedBy != "" {
			cut = fmt.Sprintf(" (cut by the %s cap)", s.LimitedBy)
		}
		fmt.Printf("  %8s  %4d rows%s  %s\n", ms(s.Ms), s.Rows, cut, s.Query)
	}
}

func ms(v float64) string {
	if v >= 10000 {
		return fmt.Sprintf("%.1fs", v/1000)
	}
	return fmt.Sprintf("%.0fms", v)
}

func bytesH(b int64) string {
	const u = 1024
	if b < u {
		return fmt.Sprintf("%d B", b)
	}
	f, i := float64(b), 0
	for f >= u && i < 4 {
		f /= u
		i++
	}
	return fmt.Sprintf("%.1f %s", f, []string{"B", "KiB", "MiB", "GiB", "TiB"}[i])
}

// stringList is a flag that may be given more than once.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }
