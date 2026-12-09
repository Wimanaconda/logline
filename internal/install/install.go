// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vector"
)

// Options drive an install.
type Options struct {
	Root          string   // "/" for a real install; anything else is a rehearsal
	Addr          string   // engine listen address, default 0.0.0.0:443
	Names         []string // extra DNS names for the certificate
	AdminPassword string   // "" generates one and prints it once
	Profile       string   // auto, small, medium, large
	CacheDir      string   // where downloads are kept; default /var/cache/logline
	HECPort       int
	SyslogPort    int
	BackupKeep    int // nightly backups to keep; 0 keeps the previous choice or the default
	// ACMEEmail turns ACME on for the --name names, with this contact
	// (accepting the CA's terms); "" keeps the previous choice.
	ACMEEmail string
	// License is --license FILE. Logline is open source since 1.9.0 and
	// needs no license: the run says so and copies nothing; the flag goes
	// away in 2.0.
	License string
	NoStart bool // write everything but do not touch systemd
	Yes     bool // no confirmation prompt
	// AcceptLicense is --accept-license, accepted and ignored since 1.9.0
	// (no agreement to accept); it goes away in 2.0.
	AcceptLicense bool
	Out           io.Writer
	In            io.Reader
	// Command names the run in install.log and in the summary the engine
	// logs: "install" (the default) or "upgrade" (Upgrade runs the steps).
	Command string
	// TuneOnly runs the configuration steps the profile feeds and the
	// restarts, nothing else: logline tune (D135-1).
	TuneOnly bool
	// cluster is set by ClusterJoin: the host joins a cluster, with the
	// cluster's keys and passwords and the extra steps (cluster_join.go).
	cluster *clusterJoin
}

// State is /etc/logline/install.json: what was installed and the choices
// a re-run must keep.
type State struct {
	EngineVersion     string    `json:"engine_version"`
	ClickHouseVersion string    `json:"clickhouse_version"`
	VectorVersion     string    `json:"vector_version"`
	InstalledAt       time.Time `json:"installed_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	Addr              string    `json:"addr"`
	Names             []string  `json:"names"`
	HECPort           int       `json:"hec_port"`
	SyslogPort        int       `json:"syslog_port"`
	Profile           Profile   `json:"profile"`
	// ForcedProfile is the profile --profile chose, kept for upgrades and
	// tunes; "" lets the RAM decide.
	ForcedProfile string `json:"forced_profile,omitempty"`
	// TunedAt is when logline tune last ran.
	TunedAt    time.Time `json:"tuned_at,omitempty"`
	CHPassword string    `json:"clickhouse_password"`
	// CHSearchPassword is the password of the search user, added by the
	// first install (or re-run) that knew about it.
	CHSearchPassword string `json:"clickhouse_search_password,omitempty"`
	// SelfInputs records that the self-monitoring inputs were added once,
	// so an operator who removes one does not get it back on a re-run.
	SelfInputs bool `json:"self_inputs"`
	// BackupKeep is the nightly backup retention the timer passes on.
	BackupKeep int `json:"backup_keep,omitempty"`
	// BackupAt is the nightly backup's local time, HH:MM; empty is
	// DefaultBackupTime (`logline backup schedule`).
	BackupAt string `json:"backup_at,omitempty"`
	// ACMEEmail is the ACME account's contact; set, the engine gets a
	// public certificate for Names from the CA (engine.env's LOGLINE_ACME_*).
	ACMEEmail string `json:"acme_email,omitempty"`
	// Store is the state backend engine.env names (LOGLINE_STORE), "" for
	// files; `logline store migrate` sets it, and a re-run keeps it.
	Store string `json:"store,omitempty"`
}

// Installer runs the steps.
type Installer struct {
	opt       Options
	p         Paths
	sys       *Sys
	log       *Log
	facts     Facts
	state     State
	profile   Profile
	rehearsal bool
	version   string
	key       secrets.Key // the master key: loaded when the host has one, made by the Master key step otherwise

	adminPassword   string // generated this run, shown once
	previousVersion string // the engine version an existing install had, "" on a fresh host
	report          health.Report
}

// New prepares an installer; nothing is touched until Run.
func New(opt Options, engineVersion string) *Installer {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Addr == "" {
		opt.Addr = "0.0.0.0:443"
	}
	if opt.HECPort == 0 {
		opt.HECPort = 8088
	}
	if opt.SyslogPort == 0 {
		opt.SyslogPort = 514
	}
	if opt.Out == nil {
		opt.Out = os.Stderr
	}
	if opt.In == nil {
		opt.In = os.Stdin
	}
	if opt.Command == "" {
		opt.Command = "install"
	}
	p := Paths{Root: opt.Root}
	if opt.CacheDir == "" {
		opt.CacheDir = p.Cache()
	}
	rehearsal := filepath.Clean(opt.Root) != string(filepath.Separator) && opt.Root != "/"
	log := &Log{Out: opt.Out}
	return &Installer{
		opt: opt, p: p, log: log, rehearsal: rehearsal, version: engineVersion,
		sys: &Sys{Log: log, Rehearsal: rehearsal},
	}
}

// Paths exposes the layout.
func (i *Installer) Paths() Paths { return i.p }

// insertAfter puts a step after the one named.
func insertAfter(steps []step, after string, s step) []step {
	for n, have := range steps {
		if have.name == after {
			return append(steps[:n+1], append([]step{s}, steps[n+1:]...)...)
		}
	}
	return append(steps, s)
}

type step struct {
	name string
	run  func(context.Context) error
}

// Run performs the install. Every step is idempotent; on failure the error
// says what to fix, and running again continues from the top, skipping
// what is already done.
func (i *Installer) Run(ctx context.Context) (err error) {
	i.log.Open(i.p.InstallLog(), i.opt.Command)
	defer func() {
		if err != nil {
			i.log.line("", "")
			i.log.line("", "%s failed: %v", i.opt.Command, err)
			i.log.line("", "fix the cause and run `logline %s` again; the log is %s", i.opt.Command, i.p.InstallLog())
			if i.adminPassword != "" {
				// Shown now because a re-run will not generate it again.
				fmt.Fprintf(i.opt.Out, "\n  The admin account was created this run. One-time password: %s\n\n", i.adminPassword)
			}
		}
		i.writeSummary(i.log.Finish(err), err)
	}()

	i.log.Step("Looking at this host")
	i.facts = Gather(ctx, i.sys)
	if i.rehearsal && i.facts.Arch != "amd64" && i.facts.Arch != "arm64" {
		i.facts.Arch = "amd64"
	}
	ram := i.facts.RAM
	if ram == 0 {
		ram = 4 * gib
	}
	if exists(i.p.MasterKey()) {
		k, err := secrets.Load(i.p.MasterKey())
		if err != nil {
			return fmt.Errorf("master key: %w (move it aside to generate a new one; the stored secrets are then lost)", err)
		}
		i.key = k
	}
	if exists(i.p.State()) {
		if err := readJSON(i.p.State(), &i.state); err != nil {
			return fmt.Errorf("%s: %w", i.p.State(), err)
		}
		i.previousVersion = i.state.EngineVersion
		i.unsealState()
	}
	if i.opt.cluster != nil {
		i.opt.cluster.prepare(i)
	}
	// A profile forced at install (--profile) is remembered, so an
	// upgrade or a tune keeps it; "auto" goes back to deciding by RAM.
	name := i.opt.Profile
	switch name {
	case "":
		name = i.state.ForcedProfile
	case "auto":
		i.state.ForcedProfile, name = "", ""
	default:
		i.state.ForcedProfile = name
	}
	i.profile = Tune(ram, i.facts.CPUs, name)
	i.log.Infof("%s, %s, %s RAM, %d CPUs, host %s", i.facts.OSPretty, i.facts.Arch, Human(ram), i.facts.CPUs, i.hostName())

	i.log.Step("Preflight")
	i.report = i.Preflight(ctx)
	i.report.Print(i.opt.Out)
	if i.report.Failed() {
		return errors.New("preflight failed")
	}
	if i.opt.License != "" && !i.opt.TuneOnly {
		i.log.Infof("%s", LicenseFileNote(i.opt.License))
	}
	if !i.opt.Yes {
		i.printPlan()
		if !i.confirm() {
			return errors.New("cancelled")
		}
	}

	steps := []step{
		{"System users", i.users},
		{"Directories", i.dirs},
		{"Master key", i.masterKey},
		{"Binaries", i.binaries},
		{"Git", i.gitTools},
		{"TLS certificates", i.tls},
		{"ClickHouse configuration", i.clickhouseConfig},
		{"Engine configuration", i.engineConfig},
		{"Ingestion configuration", i.vectorConfig},
		{"Systemd units", i.units},
		{"ClickHouse: start and create the schema", i.startClickHouse},
		{"Admin account", i.admin},
		{"Ingestion and engine: start", i.startRest},
		{"Doctor", i.doctor},
	}
	if i.opt.cluster != nil {
		steps = insertAfter(steps, "ClickHouse configuration", step{"Cluster configuration", i.clusterConfig})
		steps = insertAfter(steps, "ClickHouse: start and create the schema", step{"Cluster membership", i.clusterMembership})
	}
	if i.opt.TuneOnly {
		// logline tune: only what the profile and the overrides decide,
		// then the restarts (D135-1).
		steps = []step{
			{"ClickHouse configuration", i.clickhouseConfig},
			{"Engine configuration", i.engineConfig},
			{"Ingestion configuration", i.vectorConfig},
			{"ClickHouse: start and create the schema", i.startClickHouse},
			{"Ingestion and engine: start", i.startRest},
			{"Doctor", i.doctor},
		}
		i.state.TunedAt = time.Now().UTC()
	}
	for _, s := range steps {
		i.log.Step(s.name)
		if err := s.run(ctx); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	i.state.EngineVersion = i.version
	i.state.UpdatedAt = time.Now().UTC()
	if err := i.saveState(); err != nil {
		return err
	}
	i.printSummary()
	return nil
}

func (i *Installer) hostName() string {
	if i.facts.FQDN != "" {
		return i.facts.FQDN
	}
	if i.facts.Hostname != "" {
		return i.facts.Hostname
	}
	return "localhost"
}

func (i *Installer) printPlan() {
	w := i.opt.Out
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  This will:")
	fmt.Fprintf(w, "    create system users %s, %s, %s\n", EngineUser, VectorUser, ClickHouseUser)
	fmt.Fprintf(w, "    install ClickHouse %s and Vector %s into %s (downloads verified against pinned checksums)\n", ClickHouseVersion, VectorVersion, i.p.Host(i.p.OptBin()))
	fmt.Fprintf(w, "    keep configuration in %s and data in %s\n", i.p.Host(i.p.Etc()), i.p.Host(i.p.Data()))
	fmt.Fprintf(w, "    generate a local CA and a certificate for %s\n", strings.Join(i.certNames(), ", "))
	if i.key == nil {
		fmt.Fprintf(w, "    generate the master key at %s; stored secrets are encrypted with it\n", i.p.Host(i.p.MasterKey()))
	}
	fmt.Fprintf(w, "    serve the UI on https://%s, HEC on %d, syslog on %d\n", i.urlHost(), i.opt.HECPort, i.opt.SyslogPort)
	fmt.Fprintf(w, "    size memory for the %s profile: ClickHouse %s, Vector buffer %s\n", i.profile.Name, Human(i.profile.CHMaxServerMemory), Human(i.profile.VectorBufferBytes))
	if i.opt.NoStart {
		fmt.Fprintln(w, "    not start any service (--no-start)")
	} else {
		fmt.Fprintln(w, "    enable and start four systemd services and a nightly backup timer")
	}
	fmt.Fprintln(w)
}

func (i *Installer) confirm() bool {
	fmt.Fprint(i.opt.Out, "  Proceed? [y/N] ")
	sc := bufio.NewScanner(i.opt.In)
	if !sc.Scan() {
		fmt.Fprintln(i.opt.Out)
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(sc.Text()))
	return ans == "y" || ans == "yes"
}

func (i *Installer) urlHost() string {
	host, port, _ := net.SplitHostPort(i.opt.Addr) // cannot fail: preflight refused a malformed --addr
	name := i.hostName()
	if host != "" && host != "0.0.0.0" && host != "::" && host != "[::]" {
		name = host
	}
	if port != "" && port != "443" {
		return net.JoinHostPort(name, port)
	}
	return name
}

// ---- steps --------------------------------------------------------------

func (i *Installer) users(ctx context.Context) error {
	for _, u := range []string{EngineUser, VectorUser, ClickHouseUser} {
		if err := i.sys.EnsureUser(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) dirs(ctx context.Context) error {
	type d struct {
		path  string
		mode  os.FileMode
		owner string
		group string
	}
	dirs := []d{
		{i.p.Bin(), 0o755, "", ""},
		{i.p.OptBin(), 0o755, "", ""},
		{i.p.Etc(), 0o755, "", ""}, // traversable; every file inside carries its own owner and mode
		{i.p.ClickHouseEtc(), 0o750, "", ClickHouseUser},
		{i.p.TLS(), 0o751, "", EngineUser}, // others may open ca.crt and server.crt (0644) but not list it; the keys stay 0600 and 0640
		{i.p.Data(), 0o751, "", ""},
		{i.p.EngineData(), 0o751, EngineUser, EngineUser}, // traversable so Vector reaches its config below
		{i.p.VectorConfig(), 0o750 | os.ModeSetgid, EngineUser, VectorUser},
		{i.p.AuditDir(), 0o750 | os.ModeSetgid, EngineUser, VectorUser}, // the engine writes, Vector tails
		{i.p.VectorData(), 0o750, VectorUser, VectorUser},
		{i.p.ClickHouseData(), 0o750, ClickHouseUser, ClickHouseUser},
		{i.p.Backups(), 0o700, "", ""},                                   // root only: archives hold secrets.json and the CA key
		{i.p.ClickHouseBackups(), 0o700, ClickHouseUser, ClickHouseUser}, // ClickHouse's backups disk
		{i.p.Logs(), 0o755, "", ""},
		{i.p.ClickHouseLogs(), 0o750 | os.ModeSetgid, ClickHouseUser, VectorUser}, // ClickHouse writes, Vector tails
		{i.p.Units(), 0o755, "", ""},
		{i.opt.CacheDir, 0o750, "", ""},
	}
	for _, x := range dirs {
		dir := i.sys.Dir
		if inside(i.p.EngineData(), x.path) {
			// The engine's user writes there: never through a link
			// (system_inside.go).
			dir = func(path string, mode os.FileMode, owner, group string) error {
				return i.sys.DirInside(i.p.EngineData(), path, mode, owner, group)
			}
		}
		if err := dir(x.path, x.mode, x.owner, x.group); err != nil {
			return err
		}
	}
	i.log.Infof("directories under %s, %s, %s ready", i.p.Host(i.p.Etc()), i.p.Host(i.p.Data()), i.p.Host(i.p.Logs()))
	return nil
}

func (i *Installer) binaries(ctx context.Context) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if same, _ := sameFile(self, i.p.Engine()); same { // best effort: a destination that is not there is not the same file
		i.log.Infof("engine already at %s", i.p.Host(i.p.Engine()))
	} else {
		i.log.Infof("copy %s -> %s", self, i.p.Host(i.p.Engine()))
		if err := CopyFile(self, i.p.Engine(), 0o755); err != nil {
			return err
		}
	}

	chArt, vecArt, ok := Artifacts(i.facts.Arch)
	if !ok {
		return fmt.Errorf("no artifacts for %s", i.facts.Arch)
	}
	var have map[string]string
	_ = readJSON(i.p.Versions(), &have) // best effort: no versions.json means nothing is installed yet
	for _, a := range []Artifact{chArt, vecArt} {
		dest := filepath.Join(i.p.OptBin(), a.Dest)
		want := map[string]string{"clickhouse": ClickHouseVersion, "vector": VectorVersion}[a.Dest]
		if exists(dest) && have[a.Dest] == want {
			i.log.Infof("%s %s already installed", a.Dest, want)
			continue
		}
		if i.rehearsal && !exists(filepath.Join(i.opt.CacheDir, a.Name)) {
			i.log.Infof("rehearsal: not downloading %s (put it in %s to include it)", a.Name, i.opt.CacheDir)
			continue
		}
		tarball, err := Fetch(ctx, i.log, a, i.opt.CacheDir)
		if err != nil {
			return err
		}
		if err := ExtractMember(tarball, a, dest); err != nil {
			return err
		}
		if have == nil {
			have = map[string]string{}
		}
		have[a.Dest] = want
		i.log.Infof("installed %s %s at %s", a.Dest, want, i.p.Host(dest))
	}
	if have != nil {
		data, _ := json.MarshalIndent(have, "", "  ") // cannot fail: a map of strings
		if err := i.sys.WriteFile(i.p.Versions(), data, 0o644, "", ""); err != nil {
			return err
		}
	}
	return nil
}

// acmeDomains are the names ACME asks the CA for: the --name ones, which
// the CA must resolve to this host; never the hostname or localhost.
func (i *Installer) acmeDomains() []string {
	return acmeNames(i.opt.Names, i.state.Names)
}

// acmeNames are the names ACME asks a certificate for, from the lists
// given: DNS names only (a dot, not localhost), lower case, once each.
func acmeNames(lists ...[]string) []string {
	seen := map[string]bool{}
	var names []string
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	for _, n := range all {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || n == "localhost" || !strings.Contains(n, ".") || seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	return names
}

func (i *Installer) certNames() []string {
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		names = append(names, n)
	}
	add(i.facts.FQDN)
	add(i.facts.Hostname)
	for _, n := range i.opt.Names {
		add(n)
	}
	for _, n := range i.state.Names {
		add(n)
	}
	add("localhost")
	return names
}

// masterKey makes the key stored secrets are encrypted with, once; a
// re-run keeps it and repairs its mode and owner. The file is readable
// by root and the logline group (0440): the engine gets its copy through
// systemd's LoadCredential, and the CLI, run as root or as the logline
// user, reads the file.
func (i *Installer) masterKey(ctx context.Context) error {
	if i.key != nil {
		// Never rewritten: a key is not something to replace by accident.
		// Its mode and owner are put right, as for every other file.
		if !i.sys.Rehearsal {
			if err := os.Chmod(i.p.MasterKey(), 0o440); err != nil {
				return err
			}
			if err := i.sys.Chown(i.p.MasterKey(), "", EngineUser); err != nil {
				return err
			}
		}
		i.log.Infof("using the existing master key")
		return nil
	}
	i.key = secrets.Generate()
	if err := i.sys.WriteFile(i.p.MasterKey(), []byte(secrets.Encode(i.key)), 0o440, "", EngineUser); err != nil {
		return err
	}
	i.log.Infof("generated the master key at %s (root:%s, 0440); the ClickHouse passwords, HEC tokens and SSO secrets are encrypted with it", i.p.Host(i.p.MasterKey()), EngineUser)
	return nil
}

// unsealState decrypts the passwords install.json keeps. One that does
// not open (the key was replaced) is dropped, so a new one is generated
// and written to engine.env and users.xml alike.
func (i *Installer) unsealState() {
	for name, f := range map[string]*string{"ClickHouse password": &i.state.CHPassword, "search password": &i.state.CHSearchPassword} {
		if !secrets.IsSealed(*f) {
			continue
		}
		v, err := i.key.Open(secrets.PurposeClickHouse, *f)
		if err != nil {
			i.log.Warnf("the stored %s does not decrypt (%v); a new one is generated", name, err)
			*f = ""
			continue
		}
		*f = v
	}
}

func (i *Installer) tls(ctx context.Context) error {
	var ca *LocalCA
	if exists(i.p.CACert()) && exists(i.p.CAKey()) {
		var err error
		if ca, err = LoadLocalCA(i.p.CACert(), i.p.CAKey()); err != nil {
			return fmt.Errorf("existing CA: %w (move %s aside to regenerate)", err, i.p.Host(i.p.TLS()))
		}
		i.log.Infof("using the existing local CA")
	} else {
		var certPEM, keyPEM []byte
		var err error
		ca, certPEM, keyPEM, err = NewLocalCA(i.hostName())
		if err != nil {
			return err
		}
		if err := i.sys.WriteFile(i.p.CAKey(), keyPEM, 0o600, "", ""); err != nil {
			return err
		}
		if err := i.sys.WriteFile(i.p.CACert(), certPEM, 0o644, "", ""); err != nil {
			return err
		}
		i.log.Infof("generated a local CA valid for ten years")
	}
	names := i.certNames()
	ips := append([]net.IP{net.ParseIP("127.0.0.1")}, i.facts.IPs...)
	if exists(i.p.ServerCert()) && exists(i.p.ServerKey()) {
		haveNames, haveIPs, notAfter, err := CertInfo(i.p.ServerCert())
		if err == nil && covers(haveNames, names) && coversIPs(haveIPs, ips) && time.Until(notAfter) > 30*24*time.Hour {
			i.log.Infof("server certificate covers %s until %s", strings.Join(names, ", "), notAfter.Format("2006-01-02"))
			return nil
		}
		i.log.Infof("reissuing the server certificate (names or expiry changed)")
	}
	certPEM, keyPEM, err := ca.ServerCert(names, ips)
	if err != nil {
		return err
	}
	if err := i.sys.WriteFile(i.p.ServerKey(), keyPEM, 0o640, "", EngineUser); err != nil {
		return err
	}
	if err := i.sys.WriteFile(i.p.ServerCert(), certPEM, 0o644, "", ""); err != nil {
		return err
	}
	i.state.Names = i.opt.Names
	i.log.Infof("issued a certificate for %s and %d addresses", strings.Join(names, ", "), len(ips))
	return i.clusterCert(names, ips)
}

// clusterCert keeps ClickHouse's own certificate on a cluster node (the
// cluster's TLS ports use it; `cluster init` issued it first).
func (i *Installer) clusterCert(names []string, ips []net.IP) error {
	loc, ok, err := LoadCluster(i.p)
	if err != nil || !ok {
		return err
	}
	if self := loc.Self(); self != nil {
		if ip := net.ParseIP(self.Addr); ip != nil {
			ips = append(ips, ip)
		}
	}
	return clickhouseCert(i.sys, i.p, names, ips)
}

func covers(have, want []string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[strings.ToLower(h)] = true
	}
	for _, w := range want {
		if !set[strings.ToLower(w)] {
			return false
		}
	}
	return true
}

func coversIPs(have, want []net.IP) bool {
	for _, w := range want {
		found := false
		for _, h := range have {
			if h.Equal(w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (i *Installer) clickhouseConfig(ctx context.Context) error {
	if i.state.CHPassword == "" {
		i.state.CHPassword = randomSecret(32)
		i.log.Infof("generated the ClickHouse password for user %s", ClickHouseDBUser)
	}
	if i.state.CHSearchPassword == "" {
		i.state.CHSearchPassword = randomSecret(32)
		i.log.Infof("generated the ClickHouse password for user %s, which runs searches", ClickHouseSearchUser)
	}
	i.state.Profile = i.profile
	// On a cluster node the listen hosts and the accounts' networks come
	// from the membership (docs/CLUSTER.md); a re-run keeps them.
	var loc *cluster.Local
	if l, ok, err := LoadCluster(i.p); err != nil {
		return err
	} else if ok {
		loc = &l
	}
	if err := i.sys.WriteFile(i.p.ClickHouseConfig(), []byte(ClickHouseConfigOn(i.p, i.profile, clusterListen(loc))), 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	lim, err := i.searchLimits()
	if err != nil {
		return err
	}
	if err := i.sys.WriteFile(i.p.ClickHouseUsers(), []byte(ClickHouseUsersFrom(i.state.CHPassword, i.state.CHSearchPassword, i.profile, lim, clusterNetworks(loc), loc != nil)), 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	// ClickHouse's own outbound calls, a cold tier's bucket: its proxy
	// and CA file from the engine's copy of the outbound setting
	// (docs/OUTBOUND.md, "The cold tier").
	if _, err := writeClickHouseEgressFor(i.p, i.sys); err != nil {
		i.log.Warnf("ClickHouse's outbound configuration was not written: %v (sudo logline egress clickhouse apply writes it)", err)
	}
	if !exists(i.p.EngineLocalEnv()) {
		if err := i.sys.WriteFile(i.p.EngineLocalEnv(), []byte(localEnvTemplate(i.profile.Search)), 0o640, "", EngineUser); err != nil {
			return err
		}
	}
	i.log.Infof("ClickHouse listens on %s; memory limit %s, query limit %s", strings.Join(clusterListen(loc), " and "), Human(i.profile.CHMaxServerMemory), Human(i.profile.CHMaxQueryMemory))
	i.log.Infof("searches run as %s: %s", ClickHouseSearchUser, lim.Summary())
	if lim != i.profile.Search {
		i.log.Infof("search limits include overrides from %s", i.p.Host(i.p.EngineLocalEnv()))
	}
	return i.saveState()
}

// searchLimits are the limits searches get on this host: the profile's,
// with whatever the operator set in engine.local.env on top.
func (i *Installer) searchLimits() (limits.Limits, error) {
	over, err := readLocalLimits(i.p)
	if err != nil {
		return limits.Limits{}, err
	}
	return over.WithDefaults(i.profile.Search), nil
}

// readLocalLimits reads the operator's overrides; a missing file is none.
func readLocalLimits(p Paths) (limits.Limits, error) {
	env, err := ReadEnv(p.EngineLocalEnv())
	if errors.Is(err, os.ErrNotExist) {
		return limits.Limits{}, nil
	}
	if err != nil {
		return limits.Limits{}, err
	}
	l, err := limits.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		return l, fmt.Errorf("%s: %w", p.Host(p.EngineLocalEnv()), err)
	}
	return l, nil
}

// WriteLimitOverrides sets limit variables in engine.local.env: a value
// replaces the variable's line (commented out or not), "" comments it
// out, back to the derived value. Only the limit variables, and only
// whole numbers above zero, are taken; every other line stays as it was.
func WriteLimitOverrides(p Paths, over map[string]string) error {
	if err := ValidateLimitOverrides(over); err != nil {
		return err
	}
	data, err := os.ReadFile(p.EngineLocalEnv())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(data) == 0 {
		lines = nil
	}
	done := map[string]bool{}
	for i, line := range lines {
		name, _, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "#"), "=")
		name = strings.TrimSpace(name)
		v, set := over[name]
		if !ok || !set || done[name] {
			continue
		}
		done[name] = true
		if v == "" {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				lines[i] = "#" + line
			}
			continue
		}
		lines[i] = name + "=" + v
	}
	for _, kv := range limits.Defaults().Env() {
		if v := over[kv[0]]; v != "" && !done[kv[0]] {
			lines = append(lines, kv[0]+"="+v)
		}
	}
	rehearsal := filepath.Clean(p.Root) != string(filepath.Separator) && p.Root != "/"
	quiet := &Sys{Log: &Log{}, Rehearsal: rehearsal}
	return quiet.WriteFile(p.EngineLocalEnv(), []byte(strings.Join(lines, "\n")+"\n"), 0o640, "", EngineUser)
}

// ValidateLimitOverrides refuses a variable that is not a search limit
// and a value that is not a whole number above zero ("" clears one).
func ValidateLimitOverrides(over map[string]string) error {
	known := map[string]bool{}
	for _, kv := range limits.Defaults().Env() {
		known[kv[0]] = true
	}
	for k, v := range over {
		if !known[k] {
			return fmt.Errorf("%s is not a search limit", k)
		}
		if v == "" {
			continue
		}
		if _, err := limits.FromEnv(func(n string) string {
			if n == k {
				return v
			}
			return ""
		}); err != nil {
			return err
		}
	}
	return nil
}

// LimitOverrides reads the overrides set in engine.local.env, by name.
func LimitOverrides(p Paths) (map[string]string, error) {
	env, err := ReadEnv(p.EngineLocalEnv())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, kv := range limits.Defaults().Env() {
		if v, ok := env[kv[0]]; ok && v != "" {
			out[kv[0]] = v
		}
	}
	return out, nil
}

// localEnvTemplate is engine.local.env as the installer first writes it:
// every override commented out, with this host's derived value.
func localEnvTemplate(derived limits.Limits) string {
	var b strings.Builder
	b.WriteString("# Overrides for the search limits the installer derives from host RAM.\n")
	b.WriteString("# Uncomment and change a line, then run: sudo logline tune\n")
	b.WriteString("# which writes the limits to engine.env and to ClickHouse's users.xml and\n")
	b.WriteString("# restarts the services. The installer never rewrites this file.\n")
	b.WriteString("# The values shown are this host's derived ones. Times are seconds, sizes bytes.\n")
	for _, kv := range derived.Env() {
		fmt.Fprintf(&b, "#%s=%s\n", kv[0], kv[1])
	}
	return b.String()
}

func (i *Installer) dsn() string { return i.dsnWith(i.state.CHPassword) }

func (i *Installer) dsnWith(password string) string {
	u := url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", ClickHouseHTTPPort), User: url.UserPassword(ClickHouseDBUser, password)}
	return u.String()
}

func (i *Installer) engineConfig(ctx context.Context) error {
	i.state.Addr = i.opt.Addr
	i.state.HECPort = i.opt.HECPort
	i.state.SyslogPort = i.opt.SyslogPort
	if i.opt.ACMEEmail != "" {
		i.state.ACMEEmail = i.opt.ACMEEmail
	}
	lim, err := i.searchLimits()
	if err != nil {
		return err
	}
	// engine.env carries the passwords encrypted; the engine and the CLI
	// decrypt them with the master key (install.ReadEnv, the engine's
	// start).
	pw, err := i.key.Seal(secrets.PurposeClickHouse, i.state.CHPassword)
	if err != nil {
		return err
	}
	spw, err := i.key.Seal(secrets.PurposeClickHouse, i.state.CHSearchPassword)
	if err != nil {
		return err
	}
	store := i.state.Store
	if store == "" {
		store = state.BackendFiles
	}
	env := EngineEnvFile(i.p, i.dsnWith(pw), i.opt.Addr, i.profile, pw, spw, lim, store)
	if i.state.ACMEEmail != "" {
		env += ACMEEnv(i.p, i.acmeDomains(), i.state.ACMEEmail)
		i.log.Infof("ACME on for %s (contact %s); the local CA's certificate is served until the CA issues one", strings.Join(i.acmeDomains(), ", "), i.state.ACMEEmail)
	}
	// The operator's own lines in the file this replaces are kept (#366).
	env, kept, err := mergeEngineEnv(i.p.EngineEnv(), env)
	if err != nil {
		return err
	}
	if len(kept) > 0 {
		i.log.Infof("engine.env keeps %d setting(s) of your own: %s", len(kept), strings.Join(kept, ", "))
	}
	if err := i.sys.WriteFile(i.p.EngineEnv(), []byte(env), 0o640, "", EngineUser); err != nil {
		return err
	}
	return i.saveState()
}

// LicenseFileNote is what install says to --license FILE: Logline needs
// no license since 1.9.0, and the file is not copied. A license file a
// host already has stays where it is, untouched and unread, for a
// rollback to 1.8.
func LicenseFileNote(file string) string {
	return file + " is not needed: Logline is open source under the Apache License 2.0 since 1.9.0 and needs no license, so the file is not copied; --license goes away in 2.0"
}

func (i *Installer) vectorConfig(ctx context.Context) error {
	store, err := ingest.NewStore(i.p.EngineData())
	if err != nil {
		return err
	}
	store.Key = i.key
	if n, err := store.EncryptSecrets(); err != nil {
		return err
	} else if n > 0 {
		i.log.Infof("encrypted the HEC token secrets of %d input(s) in inputs.json with the master key", n)
	}
	inputs, err := store.Inputs()
	if err != nil {
		return err
	}
	if len(inputs) == 0 && i.opt.cluster != nil {
		i.log.Infof("the inputs are the cluster's, in the shared store; the engine applies them to Vector once it starts")
	} else if len(inputs) == 0 {
		defaults := []ingest.Input{
			{ID: "hec", Type: ingest.InputHEC, Enabled: true, Port: i.opt.HECPort, Index: "main", Token: ingest.NewToken()},
			{ID: "syslog", Type: ingest.InputSyslog, Enabled: true, Port: i.opt.SyslogPort, Protocol: "udp", Index: "os", Sourcetype: "syslog"},
			{ID: "syslog-tcp", Type: ingest.InputSyslog, Enabled: true, Port: i.opt.SyslogPort, Protocol: "tcp", Index: "os", Sourcetype: "syslog"},
		}
		for _, in := range defaults {
			if err := store.AddInput(in); err != nil {
				return fmt.Errorf("default input %s: %w", in.ID, err)
			}
			i.log.Infof("added input %s (%s on %d)", in.ID, in.Type, in.Port)
		}
	} else {
		i.log.Infof("%d inputs already defined", len(inputs))
	}
	if err := i.selfInputs(store); err != nil {
		return err
	}
	var validate func(context.Context, string) error
	if !i.rehearsal && exists(i.p.VectorBinary()) {
		r := &vector.Runner{Binary: i.p.VectorBinary()}
		validate = func(ctx context.Context, staged string) error {
			i.log.Infof("validating with %s", i.p.Host(i.p.VectorBinary()))
			return r.Validate(ctx, staged, i.p.Host(i.p.VectorConfig()))
		}
	}
	// On a cluster node the sink writes through the Distributed table,
	// as the engine renders it. A configuration naming events here runs
	// until the engine's own render, and on an ingest node the batches
	// Vector sends meanwhile are lost (#270).
	var loc *cluster.Local
	if l, ok, err := LoadCluster(i.p); err != nil {
		return err
	} else if ok {
		loc = &l
	}
	_, cfg, err := ingest.Apply(ctx, store, ingest.ApplyOptions{
		RenderOptions: ingest.RenderOptions{
			ClickHouseEndpoint: fmt.Sprintf("http://127.0.0.1:%d", ClickHouseHTTPPort),
			ClickHouseDatabase: "logline",
			ClickHouseTable:    EventsTable(loc),
			ClickHouseUser:     ClickHouseDBUser,
			DataDir:            i.p.Host(i.p.VectorData()),
			ConfigDir:          i.p.Host(i.p.VectorConfig()),
			APIAddress:         fmt.Sprintf("127.0.0.1:%d", VectorAPIPort),
			BufferBytes:        i.profile.VectorBufferBytes,
			TLSCert:            path.Join(i.p.Host(i.p.VectorConfig()), ingest.TLSCertFileName),
			TLSKey:             path.Join(i.p.Host(i.p.VectorConfig()), ingest.TLSKeyFileName),
		},
		Password: i.state.CHPassword,
		OutDir:   i.p.VectorConfig(),
		// Root writes where the engine's user does: every file inside
		// an os.Root of the engine's data directory, never through a
		// link swapped in after the directory step (F-417-11).
		Inside:      i.p.EngineData(),
		SecretsMode: 0o640,
		Validate:    validate,
		TLSCert:     i.p.ServerCert(),
		TLSKey:      i.p.ServerKey(),
	})
	if err != nil {
		return err
	}
	if t := EventsTable(loc); t != "events" {
		i.log.Infof("wrote %s; the sink writes through %s, the Distributed table over the shards", i.p.Host(cfg), t)
	} else {
		i.log.Infof("wrote %s", i.p.Host(cfg))
	}
	return i.ownEngineData()
}

// ownEngineData gives the engine its files and lets Vector read its config.
func (i *Installer) ownEngineData() error {
	if err := i.sys.ChownTree(i.p.EngineData(), EngineUser, EngineUser); err != nil {
		return err
	}
	if err := i.sys.DirInside(i.p.EngineData(), i.p.VectorConfig(), 0o750|os.ModeSetgid, EngineUser, VectorUser); err != nil {
		return err
	}
	// The audit log is tailed by Vector: its directory carries Vector's
	// group, and a file written before this install run is fixed up too.
	if err := i.sys.DirInside(i.p.EngineData(), i.p.AuditDir(), 0o750|os.ModeSetgid, EngineUser, VectorUser); err != nil {
		return err
	}
	// Both live where the engine's user writes: never through a link
	// (system_inside.go).
	if exists(i.p.AuditFile()) {
		if err := i.sys.OwnInside(i.p.EngineData(), i.p.AuditFile(), 0o640, EngineUser, VectorUser); err != nil {
			return err
		}
	}
	// Names only: each entry is chowned through OwnInside, which refuses a path that leaves the engine's directory.
	// nosemgrep: logline-root-follows-engine-path
	entries, err := os.ReadDir(i.p.VectorConfig())
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(i.p.VectorConfig(), e.Name())
		if err := i.sys.OwnInside(i.p.EngineData(), path, 0o640, EngineUser, VectorUser); err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) units(ctx context.Context) error {
	files := map[string]string{
		EngineUnit:     EngineUnitFile(i.p),
		VectorUnit:     VectorUnitFile(i.p),
		ClickHouseUnit: ClickHouseUnitFile(i.p),
		HelperUnit:     HelperUnitFile(i.p),
		BackupUnit:     BackupUnitFile(i.p, i.backupKeep()),
		BackupTimer:    BackupTimerFile(i.backupAt()),
	}
	for name, body := range files {
		if err := i.sys.WriteFile(i.p.Unit(name), []byte(body), 0o644, "", ""); err != nil {
			return err
		}
	}
	// A path target set before 1.6.0 gets its drop-in here (#414). One
	// that cannot be named in a unit is a warning: the install goes on.
	if _, err := writeBackupTargetDropIn(i.p, i.sys); err != nil {
		i.log.Warnf("the nightly backup's access to the target (%s): %v", i.p.Host(i.p.BackupTargetDropIn()), err)
	}
	if i.opt.NoStart {
		return nil
	}
	return i.sys.Systemctl(ctx, "daemon-reload")
}

// backupKeep is the retention for the nightly backup: the flag, else the
// previous install's choice, else the default.
func (i *Installer) backupKeep() int {
	switch {
	case i.opt.BackupKeep > 0:
		i.state.BackupKeep = i.opt.BackupKeep
	case i.state.BackupKeep <= 0:
		i.state.BackupKeep = DefaultBackupKeep
	}
	return i.state.BackupKeep
}

func (i *Installer) startClickHouse(ctx context.Context) error {
	if i.opt.NoStart || i.rehearsal {
		i.log.Infof("skipped (%s)", skipReason(i))
		return nil
	}
	if err := i.sys.Systemctl(ctx, "enable", ClickHouseUnit); err != nil {
		return err
	}
	if err := i.sys.Systemctl(ctx, "restart", ClickHouseUnit); err != nil {
		return fmt.Errorf("%w\n    journalctl -u %s -n 50 shows why", err, ClickHouseUnit)
	}
	client, err := ch.Open(i.dsn(), "")
	if err != nil {
		return err
	}
	i.log.Infof("waiting for ClickHouse on 127.0.0.1:%d", ClickHouseHTTPPort)
	deadline := time.Now().Add(90 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		v, err := client.Ping(pctx)
		cancel()
		if err == nil {
			i.log.Infof("ClickHouse %s is up", v)
			lastErr = nil
			break
		}
		lastErr = err
		if !i.sys.UnitActive(ctx, ClickHouseUnit) {
			return fmt.Errorf("%s stopped: %v\n    journalctl -u %s -n 50 and %s/clickhouse-server.err.log show why", ClickHouseUnit, err, ClickHouseUnit, i.p.Host(i.p.ClickHouseLogs()))
		}
		time.Sleep(time.Second)
	}
	if lastErr != nil {
		return fmt.Errorf("ClickHouse did not answer within 90s: %v", lastErr)
	}
	if i.opt.cluster != nil {
		// A joining node's tables are replicas of the cluster's, created
		// from their definitions once its Keeper is in the quorum.
		return i.clusterTables(ctx, client)
	}
	for _, stmt := range schema.Statements("logline") {
		if err := client.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("schema: %w", err)
		}
	}
	// An existing table (an upgrade, a re-run) gets this version's
	// indexes and codecs; the indexes are built over the existing
	// events in the background.
	applied, err := schema.Reconcile(ctx, client, "logline")
	if err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	for _, s := range applied {
		i.log.Infof("schema: %s", s)
	}
	if len(applied) > 0 {
		i.log.Infof("the events table is being brought to this version's indexes and codecs; the index build runs in the background and logline doctor shows it")
	}
	i.log.Infof("database logline and table events are in place")
	return nil
}

func skipReason(i *Installer) string {
	if i.rehearsal {
		return "rehearsal"
	}
	return "--no-start"
}

func (i *Installer) admin(ctx context.Context) error {
	if i.opt.cluster != nil {
		i.log.Infof("the accounts are the cluster's, in the shared store; the admin password is the one it has")
		return i.ownEngineData()
	}
	store, err := auth.Open(i.p.EngineData())
	if err != nil {
		return err
	}
	audit := auth.NewAudit(i.p.EngineData())
	pw, created, err := store.EnsureAdmin()
	if err != nil {
		return err
	}
	switch {
	case created && i.opt.AdminPassword != "":
		if err := store.SetPassword("admin", i.opt.AdminPassword, false); err != nil {
			return fmt.Errorf("admin password: %w", err)
		}
		i.log.Infof("created the admin account with the supplied password")
	case created:
		i.adminPassword = pw
		i.log.Infof("created the admin account; the one-time password is printed at the end")
	case i.opt.AdminPassword != "":
		if err := store.SetPassword("admin", i.opt.AdminPassword, false); err != nil {
			return fmt.Errorf("admin password: %w", err)
		}
		i.log.Infof("admin account exists; password set from --admin-password-stdin")
	default:
		i.log.Infof("admin account exists")
	}
	if created {
		audit.Log(auth.AuditEvent{Event: "user.create", Actor: "installer", Via: "cli", Target: "admin", OK: true, Details: map[string]any{"role": "admin", "first_run": true}})
	}
	return i.ownEngineData()
}

func (i *Installer) startRest(ctx context.Context) error {
	if i.opt.NoStart || i.rehearsal {
		i.log.Infof("skipped (%s)", skipReason(i))
		return nil
	}
	for _, u := range []string{HelperUnit, VectorUnit, EngineUnit} {
		if err := i.sys.Systemctl(ctx, "enable", u); err != nil {
			return err
		}
		if err := i.sys.Systemctl(ctx, "restart", u); err != nil {
			return fmt.Errorf("%w\n    journalctl -u %s -n 50 shows why", err, u)
		}
	}
	if err := i.sys.Systemctl(ctx, "enable", "--now", BackupTimer); err != nil {
		return err
	}
	i.log.Infof("nightly backup enabled (%s, keeping %d)", BackupTimer, i.state.BackupKeep)
	i.log.Infof("waiting for the helper, Vector and the engine")
	deadline := time.Now().Add(30 * time.Second)
	vectorUp, engineUp, helperUp := false, false, false
	for time.Now().Before(deadline) && !(vectorUp && engineUp && helperUp) {
		if !helperUp {
			hctx, hcancel := context.WithTimeout(ctx, 2*time.Second)
			if err := (HelperClient{SocketPath: i.p.HelperSocket()}).Ping(hctx); err == nil {
				i.log.Infof("helper answers")
				helperUp = true
			}
			hcancel()
		}
		if !vectorUp {
			if err := vectorHealth(ctx, fmt.Sprintf("127.0.0.1:%d", VectorAPIPort)); err == nil {
				i.log.Infof("Vector answers")
				vectorUp = true
			} else if state, _ := i.sys.Quiet(ctx, "systemctl", "is-active", VectorUnit); state == "failed" { // best effort: an unanswered probe is not "failed"
				return fmt.Errorf("%s failed\n    journalctl -u %s -n 50 shows why", VectorUnit, VectorUnit)
			}
		}
		if !engineUp {
			if status, err := engineHealth(ctx, i.p, i.opt.Addr); err == nil {
				i.log.Infof("engine answers: %s", status)
				engineUp = true
			} else if state, _ := i.sys.Quiet(ctx, "systemctl", "is-active", EngineUnit); state == "failed" { // best effort: as above
				return fmt.Errorf("%s failed\n    journalctl -u %s -n 50 shows why", EngineUnit, EngineUnit)
			}
		}
		if !(vectorUp && engineUp && helperUp) {
			time.Sleep(time.Second)
		}
	}
	if !vectorUp || !engineUp || !helperUp {
		i.log.Warnf("not everything answered within 30s; doctor will say more")
	}
	return nil
}

func (i *Installer) doctor(ctx context.Context) error {
	if i.opt.NoStart || i.rehearsal {
		i.log.Infof("skipped (%s); run `logline doctor` once the services are up", skipReason(i))
		return nil
	}
	rep := Doctor(ctx, i.p, i.sys)
	rep.Print(i.opt.Out)
	if rep.Failed() {
		return errors.New("doctor reports failures")
	}
	return nil
}

func (i *Installer) printSummary() {
	w := i.opt.Out
	fmt.Fprintln(w)
	if i.rehearsal {
		fmt.Fprintf(w, "  Rehearsal complete. The files are under %s; nothing on this host was changed.\n\n", i.p.Root)
		return
	}
	if i.opt.TuneOnly {
		forced := ""
		if i.state.ForcedProfile != "" {
			forced = ", forced"
		}
		fmt.Fprintf(w, "  Tuned for %s of RAM and %d CPUs: profile %s%s. The search limits are in %s, the overrides in %s.\n\n",
			Human(i.profile.RAM), i.profile.CPUs, i.profile.Name, forced, i.p.Host(i.p.EngineEnv()), i.p.Host(i.p.EngineLocalEnv()))
		return
	}
	fmt.Fprintln(w, "  Logline is installed.")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "    Web UI       https://%s/\n", i.urlHost())
	if i.adminPassword != "" {
		fmt.Fprintf(w, "    Sign in      admin / %s   (one-time; you must change it on first login)\n", i.adminPassword)
	} else {
		fmt.Fprintln(w, "    Sign in      admin (existing password)")
	}
	fmt.Fprintf(w, "    Trust the UI the local CA is %s; install it on client machines and browsers\n", i.p.Host(i.p.CACert()))
	fmt.Fprintf(w, "    HEC          http://%s:%d/services/collector  token in %s\n", i.hostName(), i.opt.HECPort, i.p.Host(filepath.Join(i.p.VectorConfig(), ingest.SecretsFileName)))
	fmt.Fprintf(w, "    Syslog       %s:%d udp and tcp\n", i.hostName(), i.opt.SyslogPort)
	fmt.Fprintf(w, "    Backups      nightly into %s, keeping %d; sudo logline backup takes one now\n", i.p.Host(i.p.Backups()), i.state.BackupKeep)
	switch kind, location, _ := BackupTargetSummary(i.p); kind { // best effort: an unreadable target file is doctor's finding
	case "":
		fmt.Fprintln(w, "                 they stay on this host until a target is set: sudo logline backup target set --path DIR | --bucket B ... | --host H ... (docs/BACKUP.md)")
	case TargetNone:
		fmt.Fprintln(w, "                 they stay on this host, as chosen (logline backup target none)")
	default:
		fmt.Fprintf(w, "                 each one is copied to %s\n", location)
	}
	fmt.Fprintf(w, "    Own logs     index=_internal (engine, helper, Vector, ClickHouse) and index=_audit\n")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "    logline doctor                     health checks")
	fmt.Fprintln(w, "    sudo logline service status        the services")
	fmt.Fprintln(w, "    sudo -u logline logline inputs ... manage inputs")
	fmt.Fprintln(w, "    sudo -u logline logline vector apply   render and validate the inputs; Vector then reloads on its own")
	fmt.Fprintf(w, "    %s   engine settings (the passwords in it are encrypted)\n", i.p.Host(i.p.EngineEnv()))
	fmt.Fprintf(w, "    %s   master key: every stored secret needs it; the backups carry it\n", i.p.Host(i.p.MasterKey()))
	if i.opt.NoStart {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "    Services were not started. When systemd is available: systemctl enable --now %s %s %s %s %s\n", ClickHouseUnit, HelperUnit, VectorUnit, EngineUnit, BackupTimer)
	}
	fmt.Fprintln(w)
}

// writeSummary leaves the install summary for the engine to log into
// index=_internal on its next start. A run that failed before the
// engine's data directory existed has nowhere to leave it, which the log
// says; a failed run on an installed host is recorded like any other.
func (i *Installer) writeSummary(t Timing, runErr error) {
	s := InstallSummary{
		Command: i.opt.Command, Version: i.version, PreviousVersion: i.previousVersion,
		Upgrade: i.previousVersion != "" && i.previousVersion != i.version, Rehearsal: i.rehearsal,
		Started: t.Started.UTC(), DurationMS: t.Elapsed.Milliseconds(), Phases: t.Phases, Outcome: "ok",
	}
	if s.Phases == nil {
		s.Phases = []PhaseTime{}
	}
	if runErr != nil {
		s.Outcome, s.FailedPhase, s.Error = "failed", t.FailedIn, runErr.Error()
	}
	if !exists(i.p.EngineData()) {
		return // nothing is installed yet, so no engine will start to log it
	}
	if err := WriteInstallSummary(i.sys, i.p.InstallSummary(), s); err != nil {
		i.log.Warnf("cannot leave the install summary at %s for the engine to log: %v", i.p.Host(i.p.InstallSummary()), err)
	}
}

// ---- helpers --------------------------------------------------------------

func (i *Installer) saveState() error {
	if i.state.InstalledAt.IsZero() {
		i.state.InstalledAt = time.Now().UTC()
	}
	i.state.ClickHouseVersion = ClickHouseVersion
	i.state.VectorVersion = VectorVersion
	if i.state.EngineVersion == "" {
		i.state.EngineVersion = i.version
	}
	st := i.state
	for _, f := range []*string{&st.CHPassword, &st.CHSearchPassword} {
		v, err := i.key.Seal(secrets.PurposeClickHouse, *f)
		if err != nil {
			return err
		}
		*f = v
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return i.sys.WriteFile(i.p.State(), append(data, '\n'), 0o600, "", "")
}

// marshalIndent is the JSON the installer writes: indented, a final
// newline.
func marshalIndent(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path) // #nosec G304 -- the install's own state files
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func sameFile(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(fa, fb), nil
}

const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// randomSecret returns n characters from a URL-safe alphabet.
func randomSecret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// ReadEnv parses a KEY=VALUE file as written by EngineEnvFile.
func ReadEnv(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the install's own environment files
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		env[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return env, revealEnv(env, filepath.Join(filepath.Dir(path), secrets.FileName))
}

// revealEnv decrypts the values engine.env holds encrypted (the
// ClickHouse passwords, on their own and inside the DSN) with the master
// key, found where systemd or LOGLINE_MASTER_KEY puts it, else next to
// the file. Encrypted values with no key to be found are an error, since
// the caller would otherwise use a ciphertext as a password.
func revealEnv(env map[string]string, keyPath string) error {
	sealed := false
	for _, v := range env {
		if secrets.IsSealed(v) || strings.Contains(v, "%3A") && strings.Contains(v, "enc%3Av1%3A") || strings.Contains(v, "enc:v1:") {
			sealed = true
			break
		}
	}
	if !sealed {
		return nil
	}
	key, _, err := secrets.Find(keyPath)
	if err != nil {
		return err
	}
	if key == nil {
		return fmt.Errorf("the passwords in the environment file are encrypted with %s, which cannot be read here: run as root or as the %s user", keyPath, EngineUser)
	}
	for k, v := range env {
		switch {
		case strings.Contains(v, "://"):
			if env[k], err = key.OpenURL(v); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		case secrets.IsSealed(v):
			if env[k], err = key.Open(secrets.PurposeClickHouse, v); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	return nil
}

// SortedKeys is a small helper for deterministic output.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
