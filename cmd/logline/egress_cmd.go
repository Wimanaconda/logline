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
	"net"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/install"
)

// lazyEgress is the outbound setting as a CLI process reads it: the
// state store is opened at the first outbound call, not before, so a
// command that never calls out never touches it, and a host without a
// data directory (a fresh install) is the environment mode.
type lazyEgress struct {
	dir   string
	once  sync.Once
	store *egress.Store
	err   error
}

func (l *lazyEgress) open() {
	l.once.Do(func() {
		if _, err := os.Stat(l.dir); err != nil {
			return
		}
		st, err := openState(l.dir)
		if err != nil {
			l.err = err
			fmt.Fprintf(os.Stderr, "warning: the outbound setting could not be read (%v); calling out with this process's environment\n", err)
			return
		}
		l.store = egress.OpenStore(st, masterKey)
	})
}

func (l *lazyEgress) Load() (egress.Settings, string, error) {
	l.open()
	if l.store == nil {
		return egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}}, "", l.err
	}
	s, v, err := l.store.Load()
	if errors.Is(err, egress.ErrPassword) {
		fmt.Fprintf(os.Stderr, "warning: %v; the proxy is asked without it\n", err)
	}
	return s, v, err
}

func (l *lazyEgress) Version() string {
	l.open()
	if l.store == nil {
		return ""
	}
	return l.store.Version()
}

// installEgress makes every outbound call of this process follow the
// outbound setting (docs/OUTBOUND.md): the backup, an upgrade's fetch,
// the installer's downloads, a license check-in, an ops job. In the
// environment mode the process's own variables apply; every command
// has engine.env's already (loadInstalledEnv), the nightly backup's
// unit included (D404-1).
func installEgress() {
	egress.Default.Install(&lazyEgress{dir: defaultDataDir()})
	egress.SetAlwaysDirect(alwaysDirectHosts(defaultDSN()))
	egress.SetProtectedPorts(protectedPorts(envOr("LOGLINE_ADDR", "127.0.0.1:8000"), defaultDSN()))
}

// protectedPorts are the ports of this deployment's own services, which
// the outbound address policy refuses for every purpose (#416), by
// where they listen: ClickHouse's HTTP and native ports (and the DSN's)
// and Vector's API on loopback; the engine's on every address of the
// host; on a cluster, where ClickHouse listens on the node's address
// too, every ClickHouse and Keeper port on every node. Read again at
// most once a minute.
func protectedPorts(addr, dsn string) func() egress.Ports {
	return func() egress.Ports {
		var p egress.Ports
		port := func(hostport string) int {
			if _, ps, err := net.SplitHostPort(hostport); err == nil {
				if n, err := strconv.Atoi(ps); err == nil && n > 0 {
					return n
				}
			}
			return 0
		}
		ch := []int{install.ClickHouseHTTPPort, install.ClickHouseTCPPort}
		if u, err := url.Parse(dsn); err == nil && u.Port() != "" {
			if n := port(u.Host); n > 0 {
				ch = append(ch, n)
			}
		}
		vec := install.VectorAPIPort
		if v := os.Getenv("LOGLINE_VECTOR_API"); v != "" {
			hp := v
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				hp = u.Host
			}
			if n := port(hp); n > 0 {
				vec = n
			}
		}
		p.Local = append(ch, vec)
		if n := port(addr); n > 0 {
			p.Node = append(p.Node, n)
		}
		if _, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
			p.Node = append(p.Node, ch...)
			p.Node = append(p.Node, cluster.HTTPSPort, cluster.TCPSecurePort, cluster.InterserverPort, cluster.KeeperPort, cluster.KeeperSecurePort, cluster.KeeperRaftPort)
		}
		return p
	}
}

// alwaysDirectHosts are the hosts no proxy may divert (D-PX-5): the
// ClickHouse DSN's host and the cluster's node addresses, read again
// at most once a minute.
func alwaysDirectHosts(dsn string) func() []string {
	var mu sync.Mutex
	var cached []string
	var at time.Time
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		if !at.IsZero() && time.Since(at) < time.Minute {
			return cached
		}
		var hosts []string
		if u, err := url.Parse(dsn); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		}
		if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
			for _, n := range loc.Nodes {
				if n.Addr != "" {
					hosts = append(hosts, n.Addr)
				}
			}
		}
		cached, at = hosts, time.Now()
		return cached
	}
}

func egressUsage() error {
	return usageErr("egress needs a subcommand: show, mode environment|manual|off, proxy <url> [--user NAME] [--password-file FILE], no-proxy [ENTRY...], ca add <file>|remove <sha256>, allow show|off|monitor|add ENTRY... [--note TEXT]|remove ENTRY..., policy show|private MODE|internal add|remove ENTRY..., clickhouse show|apply, test [<url>]")
}

// egressAllowCmd is `logline egress allow`: the outbound allow-list
// from a shell. off is the break-glass on the host; monitor, add and
// remove cannot break a call that works now, except remove under
// enforce, which is refused. Enforcing is the page's or the API's,
// which check the destinations the configuration names first (D-PX-14):
// those live in many stores the command does not open.
func egressAllowCmd(rest []string, cur egress.Settings, note string, asJSON bool, printJSON func(any) error, save func(egress.Allow) error) error {
	if len(rest) == 0 {
		return usageErr("egress allow show | off | monitor | add ENTRY... [--note TEXT] | remove ENTRY...")
	}
	a := cur.Allow
	if a.Mode == "" {
		a.Mode = egress.AllowOff
	}
	switch rest[0] {
	case "show":
		if asJSON {
			return printJSON(a)
		}
		printAllow(a)
		return nil
	case "off":
		a.Mode = egress.AllowOff
		return save(a)
	case "monitor":
		a.Mode = egress.AllowMonitor
		return save(a)
	case "enforce":
		return errors.New("enforcing the allow-list checks the destinations the configuration names first, which the engine does: use Settings, Outbound and proxy, or PUT /api/egress with allow.mode enforce")
	case "add":
		if len(rest) < 2 {
			return usageErr("egress allow add ENTRY... [--note TEXT]: a host, *.suffix, an address or a CIDR")
		}
		next := egress.Allow{Mode: "", Hosts: append([]egress.AllowEntry(nil), a.Hosts...)}
		if a.Mode != egress.AllowOff {
			next.Mode = a.Mode
		}
		for _, m := range rest[1:] {
			next.Hosts = append(next.Hosts, egress.AllowEntry{Match: m, Note: note})
		}
		return save(next)
	case "remove":
		if len(rest) < 2 {
			return usageErr("egress allow remove ENTRY...")
		}
		if a.Mode == egress.AllowEnforce {
			return errors.New("the allow-list is enforced, and removing an entry could block a configured destination: set it to monitor first (logline egress allow monitor), or use Settings, Outbound and proxy")
		}
		drop := map[string]bool{}
		for _, m := range rest[1:] {
			x := egress.Allow{Hosts: []egress.AllowEntry{{Match: m}}}
			if err := x.Validate(); err != nil {
				return err
			}
			drop[x.Hosts[0].Match] = true
		}
		next := egress.Allow{Mode: a.Mode}
		for _, e := range a.Hosts {
			if drop[e.Match] {
				delete(drop, e.Match)
				continue
			}
			next.Hosts = append(next.Hosts, e)
		}
		if len(drop) > 0 {
			missing := make([]string, 0, len(drop))
			for m := range drop {
				missing = append(missing, m)
			}
			sort.Strings(missing)
			return fmt.Errorf("not in the allow-list: %s", strings.Join(missing, ", "))
		}
		return save(next)
	}
	return usageErr("egress allow show | off | monitor | add ENTRY... [--note TEXT] | remove ENTRY...")
}

// egressPolicyCmd is `logline egress policy`: the outbound address
// policy (#416) from a shell. private allow is the way back when
// enforcing it stops a webhook or a destination inside the network.
func egressPolicyCmd(rest []string, cur egress.Settings, note string, asJSON bool, printJSON func(any) error, save func(egress.Policy) error) error {
	const usage = "egress policy show | private monitor|enforce|allow | internal add ENTRY... [--note TEXT] | internal remove ENTRY... | internal reviewed"
	if len(rest) == 0 {
		return usageErr(usage)
	}
	p := cur.Policy
	switch rest[0] {
	case "show":
		if asJSON {
			return printJSON(p)
		}
		printPolicy(p)
		return nil
	case "private":
		if len(rest) != 2 {
			return usageErr("egress policy private monitor|enforce|allow")
		}
		p.Private = rest[1]
		return save(p)
	case "internal":
		if len(rest) == 2 && rest[1] == "reviewed" {
			// The entries kept from before 1.6 stay, without the mark
			// (D416-15).
			p.Kept = []string{}
			return save(p)
		}
		if len(rest) < 3 || (rest[1] != "add" && rest[1] != "remove") {
			return usageErr("egress policy internal add ENTRY... [--note TEXT] | internal remove ENTRY... | internal reviewed")
		}
		if rest[1] == "add" {
			p.Internal = append([]egress.AllowEntry(nil), p.Internal...)
			for _, m := range rest[2:] {
				p.Internal = append(p.Internal, egress.AllowEntry{Match: m, Note: note})
			}
			return save(p)
		}
		drop := map[string]bool{}
		for _, m := range rest[2:] {
			x := egress.Policy{Internal: []egress.AllowEntry{{Match: m}}}
			if err := x.Validate(); err != nil {
				return err
			}
			drop[x.Internal[0].Match] = true
		}
		var keep []egress.AllowEntry
		for _, e := range p.Internal {
			if drop[e.Match] {
				delete(drop, e.Match)
				continue
			}
			keep = append(keep, e)
		}
		if len(drop) > 0 {
			missing := make([]string, 0, len(drop))
			for m := range drop {
				missing = append(missing, m)
			}
			sort.Strings(missing)
			return fmt.Errorf("not an internal service: %s", strings.Join(missing, ", "))
		}
		p.Internal = keep
		return save(p)
	}
	return usageErr(usage)
}

func printPolicy(p egress.Policy) {
	fmt.Printf("address policy: private addresses for webhooks, destinations and connectors %s; %d internal services\n", p.PrivateMode(), len(p.Internal))
	for _, e := range p.Internal {
		mark := ""
		if slices.Contains(p.Kept, e.Match) {
			mark = " [kept from before 1.6: review, then remove it or run: logline egress policy internal reviewed]"
		}
		if e.Note != "" {
			fmt.Printf("  %-40s %s%s\n", e.Match, e.Note, mark)
		} else {
			fmt.Printf("  %s%s\n", e.Match, mark)
		}
	}
}

func printAllow(a egress.Allow) {
	mode := a.Mode
	if mode == "" {
		mode = egress.AllowOff
	}
	fmt.Printf("allow-list %s, %d hosts\n", mode, len(a.Hosts))
	for _, e := range a.Hosts {
		if e.Note != "" {
			fmt.Printf("  %-40s %s\n", e.Match, e.Note)
		} else {
			fmt.Printf("  %s\n", e.Match)
		}
	}
}

// egressClickHouseCmd is `logline egress clickhouse`: whether
// ClickHouse's own outbound files (the cold tier's bucket) match the
// setting on this host, and applying it, which restarts ClickHouse.
func egressClickHouseCmd(rest []string, cur egress.Settings, asJSON bool, printJSON func(any) error) error {
	p := install.Paths{Root: "/"}
	sub := "show"
	if len(rest) > 0 {
		sub = rest[0]
	}
	switch sub {
	case "show":
		st := install.ClickHouseEgressState(p, cur, os.Getenv)
		if asJSON {
			return printJSON(st)
		}
		switch {
		case st.Error != "":
			fmt.Println("cannot render: " + st.Error)
		case st.Applies && st.Current:
			fmt.Println("ClickHouse follows the outbound setting: " + st.Reason)
		case st.Applies:
			fmt.Println("ClickHouse uses an older proxy setting: " + st.Reason + "; run: sudo logline egress clickhouse apply (ClickHouse restarts)")
		case !st.Current:
			fmt.Println("ClickHouse still has outbound files the setting no longer needs (" + st.Reason + "); run: sudo logline egress clickhouse apply")
		default:
			fmt.Println("nothing to apply: " + st.Reason)
		}
		for _, n := range st.Notes {
			fmt.Println("note: " + n)
		}
		if st.RestartMillis > 0 {
			fmt.Printf("the last apply's restart took %.1f s\n", float64(st.RestartMillis)/1000)
		}
		return nil
	case "apply":
		ctx, cancel := context.WithTimeout(context.Background(), install.ClickHouseEgressTimeout+10*time.Second)
		defer cancel()
		var msg string
		var err error
		if os.Geteuid() == 0 {
			// The copy root renders from, from the store this command read.
			if werr := egress.WriteCache(p.EgressCache(), cur); werr != nil {
				return werr
			}
			msg, err = install.ApplyClickHouseEgress(ctx, p, &install.Sys{Log: &install.Log{Out: io.Discard}}, nil)
		} else {
			msg, err = install.HelperClient{SocketPath: p.HelperSocket()}.ApplyClickHouseEgress(ctx)
		}
		if err != nil {
			return err
		}
		fmt.Println(msg)
		return nil
	}
	return usageErr("egress clickhouse show | apply")
}

// egressCmd is `logline egress`: the outbound proxy and trusted CAs
// from a shell, as the Outbound and proxy page sets them.
func egressCmd(args []string) error {
	if len(args) == 0 {
		return egressUsage()
	}
	fs := flag.NewFlagSet("egress "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	asJSON := fs.Bool("json", false, "show, test: print as JSON")
	as := fs.String("as", "", "the account the change is recorded as (default: who ran the command)")
	user := fs.String("user", "", "proxy: the proxy's user name (Basic)")
	pwFile := fs.String("password-file", "", "proxy: a file holding the proxy's password (- for standard input; an empty file clears it)")
	note := fs.String("note", "", "allow add: the note the entries carry (the feature that needs them)")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	who := *as
	if who == "" {
		who = actor()
	}
	st, err := openState(*data)
	if err != nil {
		return err
	}
	store := egress.OpenStore(st, masterKey)
	audit := auth.NewAudit(*data)
	cur, version, lerr := store.Load()
	if lerr != nil && !errors.Is(lerr, egress.ErrPassword) {
		return lerr
	}
	printJSON := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	save := func(next egress.Settings, password *string) error {
		saved, _, err := store.Set(egress.Change{Settings: next, Password: password, Version: version}, who)
		details := map[string]any{"before": egress.Public(cur), "password_changed": password != nil}
		if err == nil {
			details["after"] = egress.Public(saved)
		}
		audit.Log(auth.AuditEvent{Event: "egress.update", Actor: who, Via: "cli", OK: err == nil, Error: errString(err), Details: details})
		if err != nil {
			return errors.New(egress.Redact(err.Error()))
		}
		commitConfig(*data, "egress.update", "")
		printEgress(egress.ViewOf(saved, "", time.Now()))
		fmt.Println("saved; a running engine uses it within seconds. Test it: logline egress test")
		return nil
	}
	switch args[0] {
	case "show":
		v := egress.ViewOf(cur, version, time.Now())
		if *asJSON {
			return printJSON(v)
		}
		printEgress(v)
		if lerr != nil {
			fmt.Printf("warning: %v\n", lerr)
		}
		return nil
	case "mode":
		if len(rest) != 1 {
			return usageErr("egress mode needs one of environment, manual, off")
		}
		next := cur
		next.Proxy.Mode = rest[0]
		return save(next, nil)
	case "proxy":
		if len(rest) != 1 {
			return usageErr("egress proxy needs the proxy's URL: http://host:port, https://host:port or socks5://host:port")
		}
		next := cur
		next.Proxy.Mode, next.Proxy.URL = egress.ModeManual, rest[0]
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if set["user"] {
			next.Proxy.Username = *user
		}
		var password *string
		if set["password-file"] {
			p, err := readSecretFile(*pwFile)
			if err != nil {
				return fmt.Errorf("--password-file: %w", err)
			}
			password = &p
		}
		return save(next, password)
	case "no-proxy":
		next := cur
		next.Proxy.NoProxy = rest
		if len(rest) == 1 && rest[0] == "none" {
			next.Proxy.NoProxy = nil
		}
		return save(next, nil)
	case "ca":
		if len(rest) != 2 || (rest[0] != "add" && rest[0] != "remove") {
			return usageErr("egress ca add <file> | ca remove <sha256>")
		}
		next := cur
		if rest[0] == "add" {
			b, err := os.ReadFile(rest[1])
			if err != nil {
				return err
			}
			next.CABundle = cur.CABundle + "\n" + string(b)
		} else {
			bundle, ok := egress.RemoveCA(cur.CABundle, rest[1])
			if !ok {
				return fmt.Errorf("no certificate in the trusted CA bundle has the SHA-256 %s (logline egress show lists them)", rest[1])
			}
			next.CABundle = bundle
		}
		return save(next, nil)
	case "allow":
		return egressAllowCmd(rest, cur, *note, *asJSON, printJSON, func(a egress.Allow) error {
			saved, _, err := store.Set(egress.Change{Settings: cur, Allow: &a, Version: version}, who)
			details := map[string]any{"before": egress.Public(cur), "password_changed": false}
			if err == nil {
				details["after"] = egress.Public(saved)
			}
			audit.Log(auth.AuditEvent{Event: "egress.update", Actor: who, Via: "cli", OK: err == nil, Error: errString(err), Details: details})
			if err != nil {
				return errors.New(egress.Redact(err.Error()))
			}
			commitConfig(*data, "egress.update", "")
			printAllow(saved.Allow)
			fmt.Println("saved; a running engine uses it within seconds")
			return nil
		})
	case "policy":
		return egressPolicyCmd(rest, cur, *note, *asJSON, printJSON, func(p egress.Policy) error {
			saved, _, err := store.Set(egress.Change{Settings: cur, Policy: &p, Version: version}, who)
			details := map[string]any{"before": egress.Public(cur), "password_changed": false}
			if err == nil {
				details["after"] = egress.Public(saved)
			}
			audit.Log(auth.AuditEvent{Event: "egress.update", Actor: who, Via: "cli", OK: err == nil, Error: errString(err), Details: details})
			if err != nil {
				return errors.New(egress.Redact(err.Error()))
			}
			commitConfig(*data, "egress.update", "")
			printPolicy(saved.Policy)
			fmt.Println("saved; a running engine uses it within seconds")
			return nil
		})
	case "clickhouse":
		return egressClickHouseCmd(rest, cur, *asJSON, printJSON)
	case "test":
		target := "https://logline.cloud"
		if len(rest) > 0 {
			target = rest[0]
		}
		m := &egress.Manager{}
		if err := m.Use(store); err != nil && !errors.Is(err, egress.ErrPassword) {
			return err
		}
		m.SetAlwaysDirect(alwaysDirectHosts(defaultDSN()))
		ctx, cancel := context.WithTimeout(context.Background(), egress.TestTimeout+2*time.Second)
		defer cancel()
		res := m.Test(ctx, target)
		var terr error
		if !res.OK {
			terr = errors.New(res.Error)
		}
		audit.Log(auth.AuditEvent{Event: "egress.test", Actor: who, Via: "cli", Target: res.URL, OK: res.OK, Error: errString(terr), Details: map[string]any{"via": res.Route.Via, "status": res.Status, "issuer": res.Issuer}})
		if *asJSON {
			return printJSON(res)
		}
		printEgressTest(os.Stdout, res)
		if !res.OK {
			return exitStatus(1)
		}
		return nil
	}
	return egressUsage()
}

// readSecretFile reads a secret from a file, or standard input for -.
func readSecretFile(path string) (string, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path) // #nosec G304 -- the file the administrator names on the command line
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func printEgress(v egress.View) {
	fmt.Printf("mode       %s\n", v.Mode)
	if v.URL != "" {
		fmt.Printf("proxy      %s\n", v.URL)
	}
	if v.Username != "" {
		set := "not set"
		if v.PasswordSet {
			set = "set"
		}
		fmt.Printf("user       %s (password %s)\n", v.Username, set)
	}
	if len(v.NoProxy) > 0 {
		fmt.Printf("no_proxy   %s\n", strings.Join(v.NoProxy, ", "))
	}
	if v.Mode == egress.ModeEnvironment {
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"} {
			val := os.Getenv(k)
			if val == "" {
				val = os.Getenv(strings.ToLower(k))
			}
			if val != "" {
				fmt.Printf("%-10s %s (this process's environment)\n", strings.ToLower(k), egress.Redact(val))
			}
		}
	}
	if len(v.CAs) == 0 {
		fmt.Println("trusted CA none beyond the system's")
	}
	for _, c := range v.CAs {
		note := ""
		switch {
		case c.Expired:
			note = ", EXPIRED"
		case c.ExpiresSoon:
			note = ", expires within 30 days"
		}
		if c.InSystem {
			note += ", the system trusts it already"
		}
		fmt.Printf("trusted CA %s (issuer %s, until %s%s)\n           sha256 %s\n", c.Subject, c.Issuer, c.NotAfter.Format("2006-01-02"), note, c.SHA256)
	}
	fmt.Printf("policy     private addresses %s, %d internal services (logline egress policy show)\n", v.Policy.PrivateMode(), len(v.Policy.Internal))
	if !v.Updated.IsZero() {
		fmt.Printf("updated    %s by %s\n", v.Updated.Format(time.RFC3339), v.UpdatedBy)
	}
}

func printEgressTest(w io.Writer, r egress.TestResult) {
	route := r.Route.Via
	if r.Route.Proxy != "" {
		route += " through " + r.Route.Proxy
	}
	if r.Route.Reason != "" {
		route += " (" + r.Route.Reason + ")"
	}
	fmt.Fprintf(w, "%s: %s\n", r.URL, route)
	for _, s := range r.Steps {
		mark := "ok  "
		if !s.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(w, "  %s %-9s %5d ms  %s\n", mark, s.Name, s.Millis, s.Detail)
	}
	if r.OK {
		fmt.Fprintf(w, "answered HTTP %d in %d ms\n", r.Status, r.Millis)
	} else {
		fmt.Fprintf(w, "failed: %s\n", r.Error)
	}
	if r.Message != "" {
		fmt.Fprintln(w, r.Message)
	}
}
