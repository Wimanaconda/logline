// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/ingest/library"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/vector"
)

// parseMixed lets flags appear before or after positional arguments, which
// Go's flag package does not do on its own.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional, flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.Index(name, "="); eq >= 0 {
				continue
			}
			if f := fs.Lookup(name); f != nil {
				if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
					continue
				}
			}
			if i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		positional = append(positional, a)
	}
	if err := fs.Parse(flags); err != nil {
		return nil, err
	}
	return positional, nil
}

func defaultDataDir() string {
	if v := os.Getenv("LOGLINE_DATA"); v != "" {
		return v
	}
	return "data"
}

func openStore(dir string) (*ingest.Store, error) {
	st, err := openState(dir)
	if err != nil {
		return nil, err
	}
	s := ingest.NewStoreOn(st)
	s.Dir = dir
	s.Key = masterKey
	return s, nil
}

// ---- inputs ------------------------------------------------------------------

func inputsCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("inputs needs a subcommand: list, add, show, rm, enable, disable, tokens")
	}
	switch args[0] {
	case "tokens":
		return inputsTokens(args[1:])
	case "list":
		fs := flag.NewFlagSet("inputs list", flag.ContinueOnError)
		data := fs.String("data", defaultDataDir(), "data directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		s, err := openStore(*data)
		if err != nil {
			return err
		}
		inputs, err := s.Inputs()
		if err != nil {
			return err
		}
		if len(inputs) == 0 {
			fmt.Println("no inputs configured; add one with: logline inputs add --type hec --id hec --port 8088")
			return nil
		}
		fmt.Printf("%-16s %-9s %-8s %-28s %-10s %-16s %s\n", "ID", "TYPE", "ENABLED", "LISTENER", "INDEX", "SOURCETYPE", "HOST")
		for _, in := range inputs {
			enabled := "yes"
			if !in.Enabled {
				enabled = "no"
			}
			fmt.Printf("%-16s %-9s %-8s %-28s %-10s %-16s %s\n", in.ID, in.Type, enabled, in.Listener(), orDash(in.Index, "main"), orDash(in.Sourcetype, "-"), orDash(in.Host, "-"))
		}
		return nil
	case "add":
		return inputsAdd(args[1:])
	case "show":
		fs := flag.NewFlagSet("inputs show", flag.ContinueOnError)
		data := fs.String("data", defaultDataDir(), "data directory")
		pos, err := parseMixed(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("usage: logline inputs show <id>")
		}
		s, err := openStore(*data)
		if err != nil {
			return err
		}
		in, err := s.Input(pos[0])
		if err != nil {
			return err
		}
		return printJSONValue(in.Public())
	case "rm", "enable", "disable":
		fs := flag.NewFlagSet("inputs "+args[0], flag.ContinueOnError)
		data := fs.String("data", defaultDataDir(), "data directory")
		pos, err := parseMixed(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("usage: logline inputs %s <id>", args[0])
		}
		s, err := openStore(*data)
		if err != nil {
			return err
		}
		id := pos[0]
		if args[0] == "rm" {
			if err := s.RemoveInput(id); err != nil {
				return err
			}
			commitConfig(*data, "input.delete", id)
			fmt.Printf("removed input %s; run `logline vector apply` to update Vector\n", id)
			return nil
		}
		in, err := s.Input(id)
		if err != nil {
			return err
		}
		in.Enabled = args[0] == "enable"
		if err := s.UpdateInput(*in); err != nil {
			return err
		}
		commitConfig(*data, "input.update", id)
		fmt.Printf("input %s %sd; run `logline vector apply` to update Vector\n", id, args[0])
		return nil
	}
	return fmt.Errorf("unknown inputs subcommand %q", args[0])
}

func orDash(v, dash string) string {
	if v == "" {
		return dash
	}
	return v
}

func inputsAdd(args []string) error {
	fs := flag.NewFlagSet("inputs add", flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	var in ingest.Input
	var typ string
	fs.StringVar(&typ, "type", "", "syslog, tcp, udp, hec, http, file or journald")
	fs.StringVar(&in.ID, "id", "", "input id (lower-case slug)")
	fs.StringVar(&in.Bind, "bind", "", "listen address (default 0.0.0.0)")
	fs.IntVar(&in.Port, "port", 0, "listen port")
	fs.StringVar(&in.Protocol, "protocol", "", "syslog only: udp (default) or tcp")
	fs.BoolVar(&in.TLS, "tls", false, "syslog over tcp, tcp, hec, http: the listener speaks TLS with the host's certificate")
	fs.StringVar(&in.Path, "path", "", "file glob (file inputs)")
	fs.StringVar(&in.Multiline, "multiline", "", "regex that starts a new event (file inputs)")
	units := fs.String("units", "", "comma-separated systemd units to read (journald inputs); default the whole journal")
	fs.StringVar(&in.HTTPPath, "http-path", "", "URL path (http inputs, default /)")
	fs.StringVar(&in.Decoding, "decoding", "", "text (default), json or ndjson")
	fs.StringVar(&in.Index, "index", "", "default index (default main)")
	fs.StringVar(&in.Sourcetype, "sourcetype", "", "default sourcetype")
	fs.StringVar(&in.Host, "host", "", "fixed host for every event")
	fs.StringVar(&in.HostFrom, "host-from", "", "syslog, tcp, udp: name events after the sender's ip (default) or its dns name")
	fs.StringVar(&in.Source, "source", "", "default source")
	disabled := fs.Bool("disabled", false, "create the input disabled")
	if err := fs.Parse(args); err != nil {
		return err
	}
	in.Type = ingest.InputType(typ)
	in.Enabled = !*disabled
	for _, u := range strings.Split(*units, ",") {
		if u = strings.TrimSpace(u); u != "" {
			in.Units = append(in.Units, u)
		}
	}
	if in.ID == "" {
		return fmt.Errorf("--id is required")
	}
	if typ == "" {
		return fmt.Errorf("--type is required (one of %s)", joinTypes())
	}
	var minted string
	if in.Type == ingest.InputHEC {
		t, err := in.AddToken(ingest.HECToken{Name: ingest.DefaultTokenName})
		if err != nil {
			return err
		}
		minted = t.Secret
	}
	in.SetDefaults()
	s, err := openStore(*data)
	if err != nil {
		return err
	}
	if in.Sourcetype != "" {
		if _, err := s.Sourcetype(in.Sourcetype); err != nil {
			fmt.Fprintf(os.Stderr, "warning: sourcetype %q is not defined; events will keep the name but get no index-time parsing\n", in.Sourcetype)
		}
	}
	if err := s.AddInput(in); err != nil {
		return err
	}
	commitConfig(*data, "input.create", in.ID)
	fmt.Printf("added input %s (%s on %s)\n", in.ID, in.Type, in.Listener())
	if in.Type == ingest.InputHEC {
		fmt.Printf("HEC token %q: %s\n", ingest.DefaultTokenName, minted)
		fmt.Printf("send with: curl -H \"Authorization: Splunk %s\" -d '{\"event\":\"hello\",\"sourcetype\":\"syslog\"}' http://<host>:%d/services/collector/event\n", minted, in.Port)
		fmt.Println("more tokens, each with its own index and sourcetype: logline inputs tokens add " + in.ID + " --name <team> --index <index>")
	}
	fmt.Println("run `logline vector apply` to update Vector")
	return nil
}

func joinTypes() string {
	parts := make([]string, len(ingest.InputTypes))
	for i, t := range ingest.InputTypes {
		parts[i] = string(t)
	}
	return strings.Join(parts, ", ")
}

// ---- sourcetypes -------------------------------------------------------------------

func sourcetypesCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("sourcetypes needs a subcommand: list, show, vrl, add, rm, test, guess, library, import, upgrade")
	}
	fs := flag.NewFlagSet("sourcetypes "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	file := fs.String("file", "", "JSON definition (add) or sample events, one per line (test, guess)")
	host := fs.String("host", "test-host", "host to assume (test)")
	fromLibrary := fs.Bool("library", false, "test: the library entry of that name, before importing it")
	samples := fs.Bool("samples", false, "test: the library entry's own samples instead of --file or stdin")
	as := fs.String("as", "", "import: the name to import under (default the entry's)")
	yes := fs.Bool("yes", false, "upgrade: take the library's newer version, dropping changes made to the copy")
	keep := fs.Bool("keep", false, "upgrade: keep the copy as it is and stop offering this version")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	s, err := openStore(*data)
	if err != nil {
		return err
	}
	arg := func() string {
		if len(pos) == 1 {
			return pos[0]
		}
		return ""
	}
	switch args[0] {
	case "list":
		sts, err := s.Sourcetypes()
		if err != nil {
			return err
		}
		fmt.Printf("%-22s %-14s %-8s %-16s %s\n", "NAME", "ORIGIN", "DECODER", "CIM", "DESCRIPTION")
		updates := false
		for _, st := range sts {
			origin := "custom"
			if st.Builtin {
				origin = "builtin"
			}
			if state := library.StateOf(st); state != nil {
				origin = fmt.Sprintf("library v%d", state.Imported)
				if state.Update {
					origin += "*"
					updates = true
				}
			}
			cim := "-"
			if st.CIM != nil {
				cim = strings.Join(st.CIM.Models, ",")
			}
			fmt.Printf("%-22s %-14s %-8s %-16s %s\n", st.Name, origin, orDash(st.Decoder, "none"), cim, st.Description)
		}
		if updates {
			fmt.Println("(* a newer library version is there: logline sourcetypes upgrade <name>)")
		}
		return nil
	case "show":
		if arg() == "" {
			return fmt.Errorf("usage: logline sourcetypes show <name>")
		}
		st, err := s.Sourcetype(arg())
		if err != nil {
			return err
		}
		return printJSONValue(st)
	case "vrl":
		if arg() == "" {
			return fmt.Errorf("usage: logline sourcetypes vrl <name>")
		}
		st, err := s.Sourcetype(arg())
		if err != nil {
			return err
		}
		fmt.Print(ingest.SourcetypeVRL(st))
		return nil
	case "add":
		if *file == "" {
			return fmt.Errorf("usage: logline sourcetypes add --file definition.json")
		}
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		var st ingest.Sourcetype
		if err := json.Unmarshal(raw, &st); err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
		if err := s.SaveSourcetype(st); err != nil {
			return err
		}
		commitConfig(*data, "sourcetype.save", st.Name)
		fmt.Printf("saved sourcetype %s; run `logline vector apply` to update Vector\n", st.Name)
		return nil
	case "rm":
		if arg() == "" {
			return fmt.Errorf("usage: logline sourcetypes rm <name>")
		}
		if err := s.RemoveSourcetype(arg()); err != nil {
			return err
		}
		commitConfig(*data, "sourcetype.delete", arg())
		fmt.Printf("removed custom sourcetype %s\n", fs.Arg(0))
		return nil
	case "test":
		if arg() == "" {
			return fmt.Errorf("usage: logline sourcetypes test <name> [--library] [--samples | --file samples.log]  (or pipe samples on stdin)")
		}
		var st *ingest.Sourcetype
		var entry *library.Entry
		if *fromLibrary || *samples {
			e, ok := library.Get(arg())
			if !ok {
				return fmt.Errorf("no library entry %s; `logline sourcetypes library` lists them", arg())
			}
			entry = &e
		}
		if *fromLibrary {
			st = &entry.Sourcetype
		} else {
			if st, err = s.Sourcetype(arg()); err != nil {
				return err
			}
		}
		return sourcetypeTest(st, entry, *samples, *file, *host)
	case "guess":
		lines, err := readSampleLines(*file)
		if err != nil {
			return err
		}
		own, err := s.Sourcetypes()
		if err != nil {
			return err
		}
		got := library.Guess(lines, own)
		if len(got) == 0 {
			return fmt.Errorf("no sourcetype fits these %d lines; the workbench (Settings, Sourcetypes) is where a new one starts", len(lines))
		}
		fmt.Printf("%-6s %-24s %-9s %s\n", "SCORE", "SOURCETYPE", "FROM", "WHY")
		for _, c := range got {
			from := "host"
			if c.Library {
				from = "library"
			}
			fmt.Printf("%-6.2f %-24s %-9s %s\n", c.Score, c.Name, from, c.Why)
		}
		fmt.Println("\nlogline sourcetypes test <name> [--library] --file ...   what one makes of the lines, through Vector")
		return nil
	case "library":
		return libraryCmd(s, pos)
	case "import":
		if arg() == "" {
			return fmt.Errorf("usage: logline sourcetypes import <library entry> [--as NAME]")
		}
		st, err := library.Import(s, arg(), *as)
		if err != nil {
			return err
		}
		commitConfig(*data, "sourcetype.import", st.Name)
		fmt.Printf("imported %s as %s (library version %d); it is yours to change. Run `logline vector apply` to update Vector\n", arg(), st.Name, st.Library.Version)
		return nil
	case "upgrade":
		if arg() == "" || (*yes && *keep) {
			return fmt.Errorf("usage: logline sourcetypes upgrade <name> [--yes | --keep]")
		}
		have, next, diff, err := library.Pending(s, arg())
		if err != nil {
			return err
		}
		if !*yes && !*keep {
			fmt.Printf("%s is library %s version %d; version %d is there.\n", have.Name, have.Library.Name, have.Library.Version, next.Library.Version)
			if state := library.StateOf(have); state != nil {
				for _, c := range state.Changes {
					fmt.Printf("  version %d: %s\n", c.Version, c.Note)
				}
			}
			fmt.Println("--- your copy\n+++ the library's version")
			for _, l := range diff {
				fmt.Println(l.Op + " " + l.Text)
			}
			fmt.Println("\n--yes takes the library's version (your changes, the - lines, are dropped); --keep keeps yours and stops offering this version.")
			return nil
		}
		st, err := library.Upgrade(s, arg(), *keep)
		if err != nil {
			return err
		}
		commitConfig(*data, "sourcetype.upgrade", st.Name)
		if *keep {
			fmt.Printf("kept %s as it is; library version %d will not be offered again\n", st.Name, next.Library.Version)
		} else {
			fmt.Printf("%s is now library version %d. Run `logline vector apply` to update Vector\n", st.Name, st.Library.Version)
		}
		return nil
	}
	return fmt.Errorf("unknown sourcetypes subcommand %q", args[0])
}

// sourcetypeTest is the command-line form of the sourcetype workbench: feed
// sample lines through the exact VRL Vector will run and show the fields,
// time and CIM compliance that result. With an entry and ownSamples, the
// library entry's own samples are used.
// readSampleLines reads sample events, one per line, from the file or
// else from stdin, dropping blank lines.
func readSampleLines(file string) ([]string, error) {
	var r io.Reader = os.Stdin
	if file != "" {
		f, err := os.Open(file) // #nosec G304 -- the file the user names on the command line
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	} else {
		fmt.Fprintln(os.Stderr, "reading sample events from stdin")
	}
	var lines []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if line := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines, sc.Err()
}

func sourcetypeTest(st *ingest.Sourcetype, entry *library.Entry, ownSamples bool, file, host string) error {
	var samples []library.Sample
	inputType := ingest.InputType("")
	if ownSamples {
		var err error
		if samples, err = entry.SampleList(); err != nil {
			return err
		}
		inputType = entry.Input
	} else {
		lines, err := readSampleLines(file)
		if err != nil {
			return err
		}
		for _, line := range lines {
			samples = append(samples, library.Sample{Line: line})
		}
	}
	if len(samples) == 0 {
		return fmt.Errorf("no sample events")
	}
	runner, err := vector.Find()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	fmt.Fprintf(os.Stderr, "running %d event(s) through %s\n", len(samples), runner.Describe())
	trials, err := library.Run(ctx, runner, st, inputType, samples, host)
	if err != nil {
		return err
	}
	for i, tr := range trials {
		ev := tr.Event
		fmt.Printf("--- event %d\n", i+1)
		fmt.Printf("_time      %v\n", ev["_time"])
		fmt.Printf("host       %v\n", ev["host"])
		fmt.Printf("sourcetype %v\n", ev["sourcetype"])
		if pe := tr.ParseError; pe != nil {
			fmt.Printf("NOT PARSED: the %s decoder cannot read this line (%s); it is kept as _raw with no decoded fields\n", pe.Decoder, pe.Error)
		}
		fields, _ := ev["fields"].(map[string]any)
		names := make([]string, 0, len(fields))
		for k := range fields {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Printf("  %-22s %s\n", k, exec.Format(fields[k]))
		}
		if st.CIM != nil {
			for _, model := range st.CIM.Models {
				if missing := tr.Missing[model]; len(missing) > 0 {
					fmt.Printf("CIM %s: missing required %s\n", model, strings.Join(missing, ", "))
				} else {
					fmt.Printf("CIM %s: compliant\n", model)
				}
			}
		}
	}
	return nil
}

// libraryCmd lists the library, or shows one entry.
func libraryCmd(s *ingest.Store, pos []string) error {
	mine := map[string]ingest.Sourcetype{}
	sts, err := s.Sourcetypes()
	if err != nil {
		return err
	}
	for _, st := range sts {
		if st.Library != nil {
			mine[st.Library.Name] = st
		}
	}
	if len(pos) == 0 || pos[0] == "list" {
		fmt.Printf("%-22s %-4s %-11s %-18s %s\n", "NAME", "VER", "CATEGORY", "IMPORTED", "TITLE")
		for _, e := range library.All() {
			imported := "-"
			if st, ok := mine[e.Name]; ok {
				state := library.StateOf(st)
				imported = fmt.Sprintf("v%d as %s", state.Imported, st.Name)
				if state.Update {
					imported += "*"
				}
			} else if e.Shipped {
				imported = "(built in)"
			}
			fmt.Printf("%-22s %-4d %-11s %-18s %s\n", e.Name, e.Version, e.Category, imported, e.Title)
		}
		fmt.Println("\nlogline sourcetypes library show <name>     the definition, samples and docs")
		fmt.Println("logline sourcetypes test <name> --library --samples   run its samples through Vector")
		fmt.Println("logline sourcetypes import <name> [--as NAME]   copy it into your sourcetypes")
		return nil
	}
	if pos[0] != "show" || len(pos) < 2 {
		return fmt.Errorf("usage: logline sourcetypes library [list | show <name>]")
	}
	e, ok := library.Get(pos[1])
	if !ok {
		return fmt.Errorf("no library entry %s", pos[1])
	}
	return printJSONValue(e)
}

func printJSONValue(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// ---- vector ---------------------------------------------------------------------------

func vectorCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("vector needs a subcommand: render or apply")
	}
	fs := flag.NewFlagSet("vector "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	// On an installed host every default below comes from /etc/logline/engine.env.
	out := fs.String("out", os.Getenv("LOGLINE_VECTOR_CONFIG"), "directory to write vector.yaml and secrets.json (apply; default $LOGLINE_VECTOR_CONFIG or <data>/vector)")
	chEndpoint := fs.String("ch-endpoint", "http://127.0.0.1:8123", "ClickHouse URL as seen from Vector")
	chDB := fs.String("ch-db", "logline", "ClickHouse database")
	chTable := fs.String("ch-table", defaultVectorTable(), "ClickHouse table the sink writes: events, or on a cluster node the Distributed table over the shards (default events_all when /etc/logline/cluster.json says this host is a data node)")
	chUser := fs.String("ch-user", envOr("LOGLINE_CH_USER", "default"), "ClickHouse user (default $LOGLINE_CH_USER)")
	chPassword := fs.String("ch-password", os.Getenv("LOGLINE_CH_PASSWORD"), "ClickHouse password (default $LOGLINE_CH_PASSWORD)")
	vectorData := fs.String("vector-data", envOr("LOGLINE_VECTOR_DATA", "/var/lib/vector"), "Vector data_dir for disk buffers (default $LOGLINE_VECTOR_DATA)")
	vectorDir := fs.String("vector-dir", envOr("LOGLINE_VECTOR_CONFIG", "/etc/vector"), "where Vector sees the written files (mount --out there when running in Docker)")
	api := fs.String("api", os.Getenv("LOGLINE_VECTOR_API"), "Vector API bind address, e.g. 127.0.0.1:8686 (empty disables; default $LOGLINE_VECTOR_API)")
	metrics := fs.String("metrics", os.Getenv("LOGLINE_VECTOR_METRICS"), "loopback address where Vector's own metrics are exposed in the Prometheus format, for `logline bench measure` (default $LOGLINE_VECTOR_METRICS, else "+ingest.DefaultMetricsAddress+"; any other host is refused)")
	buffer := fs.Int64("buffer", envInt64("LOGLINE_VECTOR_BUFFER", 0), "disk buffer bytes for the ClickHouse sink (default $LOGLINE_VECTOR_BUFFER or 1 GiB)")
	noValidate := fs.Bool("no-validate", false, "skip vector validate")
	defCert, defKey := hostTLSFiles()
	tlsCert := fs.String("tls-cert", defCert, "the host's certificate, copied next to vector.yaml for inputs with TLS (default $LOGLINE_TLS_CERT, or the one ACME exported)")
	tlsKey := fs.String("tls-key", defKey, "its private key (default $LOGLINE_TLS_KEY)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	s, err := openStore(*data)
	if err != nil {
		return err
	}
	ropts := ingest.RenderOptions{
		ClickHouseEndpoint: *chEndpoint, ClickHouseDatabase: *chDB, ClickHouseTable: *chTable, ClickHouseUser: *chUser, DataDir: *vectorData, ConfigDir: *vectorDir, APIAddress: *api, BufferBytes: *buffer, MetricsAddress: *metrics,
	}
	if *tlsCert != "" && *tlsKey != "" {
		ropts.TLSCert, ropts.TLSKey = path.Join(*vectorDir, ingest.TLSCertFileName), path.Join(*vectorDir, ingest.TLSKeyFileName)
	}
	switch args[0] {
	case "render":
		rendered, err := s.RenderStored(*chPassword, ropts)
		if err != nil {
			return err
		}
		fmt.Print(rendered.YAML)
		return nil
	case "apply":
		dir := *out
		if dir == "" {
			dir = filepath.Join(*data, "vector")
		}
		var validate func(context.Context, string) error
		if !*noValidate {
			runner, err := vector.Find()
			if err != nil {
				return fmt.Errorf("%v (use --no-validate to write the config anyway)", err)
			}
			validate = func(ctx context.Context, staged string) error {
				fmt.Fprintf(os.Stderr, "validating with %s\n", runner.Describe())
				return runner.Validate(ctx, staged, *vectorDir)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		// Vector may run as another user in the file's group (the installed layout).
		metricsAddr := ropts.MetricsAddress
		if metricsAddr == "" {
			metricsAddr = ingest.DefaultMetricsAddress
		}
		before := vector.ReadReloads(ctx, metricsAddr)
		wrote := time.Now()
		// On a cluster node the apply is recorded for the other nodes'
		// engines, which bring their own Vector in step.
		node := ""
		if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
			node = loc.This
		}
		// While the engine's resource protection halts ingestion on this
		// node, the inputs stay held (docs/RESOURCE-PROTECTION.md); a
		// status the engine has not refreshed lately (it is down) is not
		// followed, and the apply says so.
		if st, err := openState(*data); err == nil {
			gs, ok, _ := guard.ReadNodeStatus(st, node) // best effort: an unreadable status writes the inputs as they are
			if ok && gs.Halted {
				if time.Since(gs.Checked) <= guard.StaleAfter {
					ropts.Halted = true
					fmt.Fprintf(os.Stderr, "resource protection halts ingestion on this node (%s): the inputs are written held, and the engine puts them back once there is room\n", gs.Reason)
				} else {
					fmt.Fprintf(os.Stderr, "the engine's last status (%s) says ingestion was halted, but it has not reported since; the inputs are written as they are\n", gs.Checked.Format(time.RFC3339))
				}
			}
			st.Close() // best effort: the status was read
		}
		_, cfgPath, err := ingest.Apply(ctx, s, ingest.ApplyOptions{RenderOptions: ropts, Password: *chPassword, OutDir: dir, SecretsMode: 0o640, Validate: validate, TLSCert: *tlsCert, TLSKey: *tlsKey, Node: node})
		if err != nil {
			return err
		}
		fmt.Printf("wrote %s and %s\n", cfgPath, filepath.Join(dir, ingest.SecretsFileName))
		// Vector started with --watch-config reloads on its own; its own
		// counters say whether it took the configuration or refused it
		// and kept the old one running.
		switch res := vector.AwaitReload(ctx, metricsAddr, before, install.VectorUnit, wrote, 10*time.Second); res.Outcome {
		case "reloaded":
			fmt.Println("Vector reloaded the configuration")
		case "refused", "down":
			why := res.Error
			if why == "" {
				why = "see journalctl -u " + install.VectorUnit
			}
			if res.Outcome == "down" {
				return fmt.Errorf("Vector stopped after taking the configuration (systemd restarts it into the same failure until the input is fixed): %s", why)
			}
			return fmt.Errorf("Vector refused the configuration and kept the old one running: %s", why)
		default:
			fmt.Println("Vector started with --watch-config reloads automatically (no reload was counted within 10 s: its metrics are not readable here, or it is not running)")
		}
		return nil
	}
	return fmt.Errorf("unknown vector subcommand %q", args[0])
}

// defaultVectorTable is the table Vector's sink writes on this host:
// the Distributed table over the shards on a cluster's data or ingest
// node, as the engine and the installer render it (docs/CLUSTER.md,
// "Shards"), else events.
func defaultVectorTable() string {
	if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
		return install.EventsTable(&loc)
	}
	return "events"
}
