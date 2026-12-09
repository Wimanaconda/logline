// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/ops"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/support"
)

type namesFlag []string

func (n *namesFlag) String() string     { return strings.Join(*n, ",") }
func (n *namesFlag) Set(v string) error { *n = append(*n, v); return nil }

func installCmd(args []string) error {
	systemUmask() // folders the service users enter must not be root-only (umask_unix.go)
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	root := fs.String("root", "/", "install under this directory instead of / (a rehearsal: files only, no users or services)")
	addr := fs.String("addr", "0.0.0.0:443", "engine listen address")
	var names namesFlag
	fs.Var(&names, "name", "extra DNS name for the certificate (repeatable)")
	pwStdin := fs.Bool("admin-password-stdin", false, "read the admin password from stdin instead of generating one")
	profile := fs.String("profile", "auto", "memory profile: auto, small, medium or large")
	cache := fs.String("cache-dir", "", "where downloads are kept (default /var/cache/logline); pre-populate it for offline installs")
	hec := fs.Int("hec-port", 8088, "HEC listener port")
	syslog := fs.Int("syslog-port", 514, "syslog listener port (udp and tcp)")
	backupKeep := fs.Int("backup-keep", 0, "nightly backups to keep (default: the previous choice, or 7)")
	acmeEmail := fs.String("acme-email", "", "get a public certificate for the --name names from Let's Encrypt, with this contact (accepts the CA's terms; the previous choice is kept when empty)")
	licenseFile := fs.String("license", "", "ignored: Logline is open source and needs no license since 1.9.0; the file is not copied (goes away in 2.0)")
	noStart := fs.Bool("no-start", false, "write everything but do not enable or start services")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	acceptLicense := fs.Bool("accept-license", false, "ignored: there is no agreement to accept since 1.9.0 (goes away in 2.0)")
	artifacts := fs.Bool("artifacts", false, "print the files an offline install needs in the cache directory, then exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *artifacts {
		for _, arch := range []string{"amd64", "arm64"} {
			chArt, vecArt, _ := install.Artifacts(arch)
			fmt.Printf("# %s\n%s\n  %s\n  sha512 %s\n%s\n  %s\n  sha256 %s\n", arch, chArt.Name, chArt.URL, chArt.SHA512, vecArt.Name, vecArt.URL, vecArt.SHA256)
		}
		return nil
	}
	opt := install.Options{
		Root: *root, Addr: *addr, Names: names, Profile: *profile, CacheDir: *cache,
		HECPort: *hec, SyslogPort: *syslog, BackupKeep: *backupKeep, NoStart: *noStart, Yes: *yes, AcceptLicense: *acceptLicense, ACMEEmail: *acmeEmail, License: *licenseFile,
		Out: os.Stderr, In: os.Stdin,
	}
	if *pwStdin {
		pw, err := readLine(os.Stdin)
		if err != nil {
			return fmt.Errorf("admin password: %w", err)
		}
		opt.AdminPassword = pw
		opt.In = strings.NewReader("") // stdin was the password; the prompt would otherwise read nothing
		if !*yes {
			return fmt.Errorf("--admin-password-stdin needs --yes (stdin carries the password, not the confirmation)")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return install.New(opt, version).Run(ctx)
}

func readLine(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", err
		}
		return "", fmt.Errorf("no input")
	}
	return strings.TrimRight(sc.Text(), "\r\n"), nil
}

func doctorCmd(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	root := fs.String("root", "/", "install root")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	sys := &install.Sys{Log: stepLog(), Rehearsal: *root != "/"}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	rep := install.Doctor(ctx, p, sys)
	if *asJSON {
		if err := rep.JSON(os.Stdout); err != nil {
			return err
		}
	} else {
		rep.Print(os.Stdout)
	}
	if rep.Failed() {
		return fmt.Errorf("doctor found failures")
	}
	return nil
}

func uninstallCmd(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	root := fs.String("root", "/", "install root")
	purge := fs.Bool("purge", false, "also remove configuration (the CA and passwords), data, logs and the system users")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	if !p.Installed() {
		return fmt.Errorf("no install found at %s", p.State())
	}
	if !*yes {
		what := "stop and remove the services and binaries (configuration and data stay)"
		if *purge {
			what = "stop the services and remove binaries, configuration, ALL DATA including the backups, logs and the system users"
		}
		fmt.Fprintf(os.Stderr, "This will %s. Proceed? [y/N] ", what)
		ans, _ := readLine(os.Stdin) // best effort: no answer (EOF or a read error) is a no
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			return fmt.Errorf("cancelled")
		}
	}
	log := &install.Log{Out: os.Stderr}
	sys := &install.Sys{Log: log, Rehearsal: *root != "/"}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return install.Uninstall(ctx, p, sys, *purge)
}

// helperCmd runs the root helper; started by logline-helper.service.
func helperCmd(args []string) error {
	fs := flag.NewFlagSet("helper", flag.ContinueOnError)
	socket := fs.String("socket", install.Paths{Root: "/"}.HelperSocket(), "Unix socket to listen on")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The support bundle needs root for the units and the journals; the
	// engine asks for it here (docs/SELF-LOGGING.md, "Sending a bundle").
	install.RegisterHelperAction(support.HelperAction, support.HelperTimeout, support.HelperFunc(install.Paths{Root: "/"}))
	// The Outbound page's Apply to ClickHouse: ClickHouse's proxy and CA
	// file for the cold tier's bucket (docs/OUTBOUND.md).
	install.RegisterHelperAction(install.ClickHouseEgressAction, install.ClickHouseEgressTimeout, install.ClickHouseEgressHelper(install.Paths{Root: "/"}))
	// The engine's twice-daily check of the backup target inside the
	// nightly backup's sandbox (docs/BACKUP.md).
	install.RegisterHelperAction(install.BackupCheckAction, install.BackupCheckTimeout, install.BackupCheckHelper(install.Paths{Root: "/"}))
	// The Settings pages' steps (backups, the target, tune, the cluster):
	// each a logline command in a unit of its own (docs/SETTINGS.md,
	// "Steps through the helper").
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	runner := &ops.Runner{Paths: install.Paths{Root: "/"}, Launch: ops.SystemdLauncher(exe), Alive: ops.SystemdAlive}
	install.RegisterHelperAction(ops.HelperAction, 0, ops.HelperFunc(runner))
	return install.ServeHelper(ctx, *socket, logx.New(os.Stderr, logx.Format()))
}

// serviceCmd controls the platform's units with the short names people
// remember. As root it runs systemctl and journalctl itself; as anyone
// else it asks the root helper over its socket, which answers the
// engine's user and root alone (docs/INSTALL.md, "The helper"): an
// operator runs it with sudo.
func serviceCmd(args []string) error {
	usage := "usage: logline service status|start|stop|restart|logs [engine|vector|clickhouse|helper]"
	if len(args) == 0 {
		return usageErr("%s", usage)
	}
	var names []string
	for _, a := range args[1:] {
		if _, ok := install.ServiceUnits[a]; !ok {
			return fmt.Errorf("unknown service %q; %s", a, usage)
		}
		names = append(names, a)
	}
	switch args[0] {
	case "status", "start", "stop", "restart", "logs":
	default:
		return usageErr("%s", usage)
	}
	if os.Geteuid() != 0 {
		return serviceViaHelper(args[0], names)
	}
	targets := make([]string, 0, len(names))
	for _, n := range names {
		targets = append(targets, install.ServiceUnits[n])
	}
	if len(targets) == 0 {
		targets = install.Units
	}
	var cmd *exec.Cmd
	switch args[0] {
	case "status":
		cmd = exec.Command("systemctl", append([]string{"status", "--no-pager", "--lines=5"}, targets...)...) // #nosec G204 -- systemctl with the platform's own unit names, without a shell
	case "start", "stop", "restart":
		cmd = exec.Command("systemctl", append([]string{args[0]}, targets...)...) // #nosec G204 -- systemctl with a subcommand from a fixed list and the platform's own unit names, without a shell
	default:
		jargs := []string{"--no-pager", "-n", "200"}
		for _, t := range targets {
			jargs = append(jargs, "-u", t)
		}
		cmd = exec.Command("journalctl", jargs...)
	}
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	if verbose {
		fmt.Fprintf(os.Stderr, "$ %s\n", strings.Join(cmd.Args, " "))
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", cmd.Args[0], err)
	}
	return nil
}

// serviceViaHelper is serviceCmd for a user who is not root: the helper
// runs systemctl and journalctl for the units it allows, when the caller
// is the engine's user; anyone else is told to use sudo.
func serviceViaHelper(action string, names []string) error {
	hc := install.HelperClient{SocketPath: install.Paths{Root: "/"}.HelperSocket()}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	explain := func(err error) error {
		if errors.Is(err, install.ErrNoHelper) {
			return fmt.Errorf("%w; run `logline service` as root, or start it with `sudo systemctl start %s`", err, install.HelperUnit)
		}
		if errors.Is(err, install.ErrHelperRefused) || errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
			return fmt.Errorf("`logline service` needs root: run `sudo logline service %s`", action)
		}
		return err
	}
	if action == "status" {
		var all []install.UnitState
		if len(names) == 0 {
			names = []string{""}
		}
		for _, n := range names {
			st, err := hc.Status(ctx, n)
			if err != nil {
				return explain(err)
			}
			all = append(all, st...)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SERVICE\tUNIT\tSTATE\tPID\tRESTARTS\tSINCE")
		for _, st := range all {
			state := st.Active
			if st.Sub != "" && st.Sub != st.Active {
				state += " (" + st.Sub + ")"
			}
			if st.Active == "failed" && st.Result != "" && st.Result != "success" {
				state += ": " + st.Result
			}
			pid := st.PID
			if pid == "0" {
				pid = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", st.Name, st.Unit, state, pid, st.Restarts, st.Since)
		}
		return tw.Flush()
	}
	if len(names) == 0 {
		names = install.ServiceNames
	}
	for _, n := range names {
		if action == "logs" {
			out, err := hc.Logs(ctx, n, 200)
			if err != nil {
				return explain(err)
			}
			if len(names) > 1 {
				fmt.Printf("== %s\n", install.ServiceUnits[n])
			}
			fmt.Print(out)
			if out != "" && !strings.HasSuffix(out, "\n") {
				fmt.Println()
			}
			continue
		}
		out, err := hc.Control(ctx, action, n)
		if err != nil {
			return explain(err)
		}
		fmt.Println(out)
	}
	return nil
}

// stepLog is the installer log for the commands that are quiet by
// default (doctor, storage): under --verbose it says on stderr what it
// runs and writes, as `logline install` always does.
func stepLog() *install.Log {
	if verbose {
		return &install.Log{Out: os.Stderr}
	}
	return &install.Log{Out: io.Discard}
}

// masterKey is the key stored secrets are encrypted with, found once at
// start (systemd's credentials directory, LOGLINE_MASTER_KEY, or
// /etc/logline/master.key); nil when this process has none, and secrets
// are then stored in the clear.
var masterKey secrets.Key

// masterKeySource is where masterKey came from, for the engine's log.
var masterKeySource string

// loadInstalledEnv makes every subcommand see the installed engine's
// settings (data directory, ClickHouse DSN, Vector paths) without the
// operator sourcing the file. Variables already set win. It also finds
// the master key and decrypts the passwords in the environment, which
// systemd hands the engine as they stand in engine.env.
func loadInstalledEnv() {
	defer revealProcessEnv()
	env, err := install.ReadEnv(install.Paths{Root: "/"}.EngineEnv())
	if err != nil {
		// No file is the usual case: not an installed host. A file that
		// is there but cannot be read (a user outside the logline group,
		// say) is said once, because the command then runs with defaults
		// that are wrong for this host.
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "warning: %v; running with default settings\n", err)
		}
		return
	}
	var skipped []string
	for k, v := range env {
		// Root runs this binary too (the helper, the nightly backup, an
		// operations job's steps), and its children inherit what it sets:
		// a line that changes how programs are loaded or found stays in
		// the file, for the engine's unit, whatever wrote it (D417-15).
		if !install.ProcessEnvName(k) {
			skipped = append(skipped, k)
			continue
		}
		if os.Getenv(k) == "" {
			os.Setenv(k, v)
		}
	}
	if len(skipped) > 0 && verbose {
		sort.Strings(skipped)
		fmt.Fprintf(os.Stderr, "note: engine.env sets %s, which commands do not take from the file (only LOGLINE_*, the proxy, the CA bundle, TZ and Go's memory and thread settings)\n", strings.Join(skipped, ", "))
	}
}

// revealProcessEnv finds the master key and decrypts the ClickHouse
// passwords the environment holds encrypted. A key that is there but
// unusable, or a password that does not decrypt, is said once; the
// command then runs without it, and fails where it needs the value.
func revealProcessEnv() {
	key, from, err := secrets.Find(install.Paths{Root: "/"}.MasterKey())
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: master key: %v\n", err)
		return
	}
	masterKey, masterKeySource = key, from
	if err := key.RevealEnv(secrets.PurposeClickHouse, "LOGLINE_CH_DSN", "LOGLINE_CH_PASSWORD", "LOGLINE_CH_SEARCH_PASSWORD"); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
}
