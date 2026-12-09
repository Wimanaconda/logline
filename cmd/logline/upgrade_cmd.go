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
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/release"
)

// upgradeCmd runs `logline upgrade`: the installed host moves to this
// binary's versions after a compatibility check and a backup, or goes
// back with --rollback (docs/INSTALL.md, "Upgrading"). `upgrade fetch`,
// `upgrade stage` and `--staged` are the UI's way (docs/decisions/
// UPGRADE-UI.md): a release taken in from logline.cloud or an upload,
// verified, staged root-only, then run from there.
func upgradeCmd(args []string) error {
	systemUmask() // as install: a strict shell umask must not reach the files it writes
	if len(args) > 0 {
		switch args[0] {
		case "fetch":
			return upgradeFetchCmd(args[1:])
		case "stage":
			return upgradeStageCmd(args[1:])
		case "staged":
			return upgradeStagedCmd(args[1:])
		}
	}
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	cache := fs.String("cache-dir", "", "where downloads are kept (default /var/cache/logline)")
	check := fs.Bool("check", false, "print the compatibility report and exit; change nothing")
	asJSON := fs.Bool("json", false, "with --check: the report as JSON on standard output")
	noBackup := fs.Bool("no-backup", false, "skip the pre-upgrade backup")
	force := fs.Bool("force", false, "allow an engine, ClickHouse or Vector downgrade")
	rollback := fs.Bool("rollback", false, "go back to the versions of before the last upgrade")
	expect := fs.String("expect", "", "with --rollback: refuse unless the rollback goes back to this version")
	staged := fs.String("staged", "", "run the upgrade of a release staged with upgrade fetch or upgrade stage, verified again first")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	acceptLicense := fs.Bool("accept-license", false, "ignored: there is no agreement to accept since 1.9.0; --yes alone upgrades (goes away in 2.0)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErr("unexpected argument %q; usage: logline upgrade [--check [--json]] [--no-backup] [--force] [--yes] [--accept-license] [--staged VERSION] | --rollback [--check [--json]] [--expect VERSION] [--yes] | fetch | stage | staged", fs.Arg(0))
	}
	if *staged != "" {
		if *rollback {
			return usageErr("--staged runs an upgrade; a rollback runs with the binary that is installed: logline upgrade --rollback")
		}
		var pass []string
		for _, f := range []struct {
			on   bool
			flag string
		}{{*check, "--check"}, {*asJSON, "--json"}, {*noBackup, "--no-backup"}, {*force, "--force"}, {*yes, "--yes"}, {*acceptLicense, "--accept-license"}} {
			if f.on {
				pass = append(pass, f.flag)
			}
		}
		if *root != "/" {
			pass = append(pass, "--root", *root)
		}
		if *cache != "" {
			pass = append(pass, "--cache-dir", *cache)
		}
		return runStaged(*root, *staged, *force, pass)
	}
	actorName, via := upgradeActor(*root)
	opt := install.UpgradeOptions{Root: *root, CacheDir: *cache, NoBackup: *noBackup, Force: *force, Yes: *yes, AcceptLicense: *acceptLicense, Expect: *expect, Actor: actorName, Via: via, Out: os.Stderr, In: os.Stdin}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *rollback {
		if *check {
			rep, rec := install.RollbackCheck(ctx, opt)
			return printCheck(rep, rec, "rollback", *asJSON, install.Paths{Root: *root}, "the rollback would be refused")
		}
		return install.Rollback(ctx, opt)
	}
	if *check {
		p := install.Paths{Root: *root}
		sys := &install.Sys{Log: stepLog(), Rehearsal: *root != "/"}
		rep, rec := install.UpgradeCheck(ctx, p, sys, version, *force)
		return printCheck(rep, rec, "upgrade", *asJSON, p, "the upgrade would be refused")
	}
	return install.Upgrade(ctx, opt, version)
}

// upgradeActor names who runs an upgrade for its history: the account
// that asked on the page (the job runner's LOGLINE_ACTOR, which only
// root's runner sets on a host; any in a rehearsal, which records
// nothing real) through the UI, else the shell's user.
func upgradeActor(root string) (string, string) {
	if u := os.Getenv("LOGLINE_ACTOR"); u != "" && (os.Geteuid() == 0 || root != "/") {
		return u, "ui"
	}
	return actor(), "cli"
}

// checkReport is `upgrade --check --json` and `upgrade --rollback
// --check --json`: the report the text form prints, with the versions
// and, for an upgrade, the agreement the page asked about before 1.9.0:
// it stays until 2.0, never pending (there is no agreement to accept).
type checkReport struct {
	Kind    string                `json:"kind"` // upgrade or rollback
	OK      bool                  `json:"ok"`   // nothing refused
	Binary  string                `json:"binary"`
	Checks  health.Report         `json:"checks"`
	Record  install.UpgradeRecord `json:"record"`
	License *checkAgreement       `json:"agreement,omitempty"`
}

type checkAgreement struct {
	Pending bool   `json:"pending"`
	Version string `json:"version"`
	Title   string `json:"title"`
	URL     string `json:"url"`
}

func printCheck(rep health.Report, rec install.UpgradeRecord, kind string, asJSON bool, p install.Paths, refused string) error {
	if asJSON {
		out := checkReport{Kind: kind, OK: !rep.Failed(), Binary: version, Checks: rep, Record: rec}
		if out.Checks == nil {
			out.Checks = health.Report{}
		}
		if kind == "upgrade" && p.Installed() {
			out.License = &checkAgreement{Pending: false, Version: "2.0", Title: "the Apache License 2.0", URL: "https://www.apache.org/licenses/LICENSE-2.0"}
		}
		b, _ := json.MarshalIndent(out, "", "  ") // cannot fail: plain fields
		fmt.Println(string(b))
	} else {
		rep.Print(os.Stdout)
	}
	if rep.Failed() {
		return errors.New(refused)
	}
	if asJSON {
		return nil
	}
	switch {
	case kind == "rollback":
		fmt.Printf("\nengine %s -> %s, ClickHouse %s -> %s, Vector %s -> %s\n", rec.ToEngine, dashIfEmpty(rec.FromEngine), rec.ToClickHouse, dashIfEmpty(rec.FromClickHouse), rec.ToVector, dashIfEmpty(rec.FromVector))
	case rec.FromVector == "" && rec.ToVector == "":
		// A witness runs no Vector.
		fmt.Printf("\nengine %s -> %s, ClickHouse %s -> %s\n", rec.FromEngine, rec.ToEngine, rec.FromClickHouse, rec.ToClickHouse)
	default:
		fmt.Printf("\nengine %s -> %s, ClickHouse %s -> %s, Vector %s -> %s\n", rec.FromEngine, rec.ToEngine, rec.FromClickHouse, rec.ToClickHouse, rec.FromVector, rec.ToVector)
	}
	return nil
}

// exitStatus ends the process with a status and no message of its own:
// the staged binary said why already, and its words are the ones the
// page shows.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// diskFree reports a filesystem's free bytes for the staging steps'
// room check; the tests stand in for a full disk.
var diskFree = install.DiskFree

// minStaged is the oldest release `--staged` runs: the first whose
// `upgrade --check --json` the page reads.
const minStaged = "1.4.0"

// takeRelease says whether this host may take release m (D-SEC-6,
// #415): never one whose minimum version is newer than this binary's,
// and a downgrade only from a shell on the host, as root, with --force.
// The page and the operations jobs (LOGLINE_ACTOR in the environment)
// are refused a downgrade whatever force says; their force passes the
// cluster's order alone. staging is a fetch or a stage, which a shell
// may do for a downgrade it runs later with --force.
func takeRelease(m release.Manifest, force, staging bool) error {
	err := m.CheckFrom(version)
	var down *release.DowngradeError
	if !errors.As(err, &down) {
		return err
	}
	// Any LOGLINE_ACTOR, even an empty one, is a job the page started;
	// a shell that set it by hand unsets it.
	_, fromJob := os.LookupEnv("LOGLINE_ACTOR")
	switch {
	case fromJob:
		return fmt.Errorf("%w; a downgrade is not run from the page or an operations job. From a shell on the host, as root: sudo logline upgrade --staged %s --force", err, m.Version)
	case staging:
		fmt.Fprintf(os.Stderr, "    %v: a downgrade, which runs only from a shell as root with --force\n", err)
		return nil
	case force:
		fmt.Fprintf(os.Stderr, "    %v: a downgrade, allowed by --force\n", err)
		return nil
	}
	return fmt.Errorf("%w; a downgrade needs --force, from a shell on the host as root: sudo logline upgrade --staged %s --force", err, m.Version)
}

// runStaged verifies a staged release again (the manifest's signature
// and expiry, the binary's sum, the versions it may come from) and runs
// its `upgrade` with the flags given; its output and exit status are the
// command's.
func runStaged(root, ver string, force bool, pass []string) error {
	p := install.Paths{Root: root}
	st := release.Staging{Dir: p.Upgrades()}
	fmt.Fprintf(os.Stderr, "==> Verifying the staged release %s\n", ver)
	rec, err := st.Get(ver)
	if err != nil {
		return release.Explain(err)
	}
	fmt.Fprintf(os.Stderr, "    %s %s, SHA-256 %s: the sum the release's manifest gives, signed %s (%s)\n", rec.File, install.Human(rec.Size), rec.SHA256, rec.Manifest.Signed.UTC().Format("2006-01-02 15:04 UTC"), rec.Source)
	if c, ok := install.CompareVersions(ver, minStaged); ok && c < 0 {
		return fmt.Errorf("release %s is older than %s, the first the page runs; an older release runs from a shell: sudo ./logline upgrade with its binary", ver, minStaged)
	}
	if err := takeRelease(rec.Manifest, force, false); err != nil {
		return err
	}
	if os.Geteuid() != 0 && root == "/" && runtime.GOOS != "windows" {
		return errors.New("not running as root: sudo logline upgrade --staged " + ver)
	}
	cmd := exec.Command(rec.Binary, append([]string{"upgrade"}, pass...)...) // #nosec G204 -- the staged binary, verified against its signed manifest above, root's, without a shell
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, strings.NewReader("")
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() > 0 {
			return exitStatus(ee.ExitCode())
		}
		return fmt.Errorf("running the staged %s: %w", ver, err)
	}
	return nil
}

// upgradeRoot checks the privileges a staging step needs.
func upgradeRoot(root, what string) error {
	if root == "/" && os.Geteuid() != 0 && runtime.GOOS != "windows" {
		return fmt.Errorf("not running as root: sudo logline upgrade %s", what)
	}
	return nil
}

// upgradeFetchCmd is `logline upgrade fetch [--version V]`: the
// release's manifest from logline.cloud, verified, then its binary for
// this host, presenting the host's license, checked against the
// manifest's sum and staged.
func upgradeFetchCmd(args []string) error {
	fs := flag.NewFlagSet("upgrade fetch", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	ver := fs.String("version", "latest", "the release to fetch, or latest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErr("unexpected argument %q; usage: logline upgrade fetch [--version VERSION|latest]", fs.Arg(0))
	}
	if err := upgradeRoot(*root, "fetch"); err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	client := release.Client{Version: version}
	fmt.Printf("==> [1/3] The release's manifest from %s\n", release.Server())
	m, err := client.Manifest(ctx, *ver)
	if err != nil {
		return fmt.Errorf("the release's manifest: %w", release.Explain(err))
	}
	printManifest(m)
	if err := takeRelease(*m, false, true); err != nil {
		return fmt.Errorf("%w; nothing was downloaded or staged", err)
	}
	name := release.BinaryName(runtime.GOARCH)
	want, ok := m.File(name)
	if !ok {
		return fmt.Errorf("release %s has no %s for this host", m.Version, name)
	}
	st := release.Staging{Dir: p.Upgrades()}
	if have, err := st.Get(m.Version); err == nil && have.SHA256 == strings.ToLower(want.SHA256) {
		fmt.Printf("==> [2/3] Downloading %s\n    staged already (%s), verified again: nothing to download\n", name, have.At.Format(time.RFC3339))
		fmt.Printf("==> [3/3] Verifying and staging\n    %s\n", st.Binary(m.Version))
		return nil
	}
	size := ""
	if want.Size > 0 {
		size = " (" + install.Human(want.Size) + ")"
	}
	fmt.Printf("==> [2/3] Downloading %s%s\n", name, size)
	if err := os.MkdirAll(st.Dir, 0o755); err != nil {
		return err
	}
	if err := release.CheckRoom(st.Dir, release.RoomFor(want.Size), diskFree); err != nil {
		return release.Explain(err)
	}
	tmp, err := st.Temp()
	if err != nil {
		return release.Explain(err)
	}
	defer os.Remove(tmp.Name()) // best effort: staging copies it; a partial download goes
	defer tmp.Close()
	next := int64(10)
	n, err := client.Download(ctx, m.Version, name, tmp, func(done, total int64) {
		if total <= 0 {
			return
		}
		if pct := done * 100 / total; pct >= next {
			fmt.Printf("    %d%% of %s\n", pct, install.Human(total))
			for next <= pct {
				next += 10
			}
		}
	})
	if err != nil {
		return fmt.Errorf("downloading %s: %w", name, release.Explain(err))
	}
	fmt.Printf("    %s arrived\n", install.Human(n))
	fmt.Printf("==> [3/3] Verifying and staging\n")
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	who, _ := upgradeActor(*root)
	rec, err := st.Put(tmp, *m, runtime.GOARCH, "logline.cloud", who, time.Now())
	if err != nil {
		return release.Explain(err)
	}
	st.Prune(2, m.Version)
	fmt.Printf("    %s, SHA-256 %s as the signed manifest says; staged at %s\n", name, rec.SHA256, p.Host(rec.Binary))
	fmt.Printf("    next: sudo logline upgrade --staged %s --check\n", m.Version)
	return nil
}

// printManifest says what a release is.
func printManifest(m *release.Manifest) {
	released := ""
	if m.Released != "" {
		released = ", released " + m.Released
	}
	fmt.Printf("    release %s%s; its manifest's signature verifies (signed %s)\n", m.Version, released, m.Signed.UTC().Format("2006-01-02 15:04 UTC"))
}

// upgradeStageCmd is `logline upgrade stage`: a release from a file on
// the host (--from) or one the page uploaded (--upload ID, from the
// engine's directory, opened as a file someone else placed), with its
// manifest from --manifest, from inside a tarball, from the upload, or
// fetched from logline.cloud; verified and staged.
func upgradeStageCmd(args []string) error {
	fs := flag.NewFlagSet("upgrade stage", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	from := fs.String("from", "", "the release's binary (logline-linux-<arch>) or a .tar.gz that holds it")
	upload := fs.String("upload", "", "a release the page uploaded, by its id")
	manifest := fs.String("manifest", "", "the release's signed manifest (as logline.cloud/api/releases/<version> serves it); fetched when not given")
	ver := fs.String("version", "", "the release's version, to fetch its manifest; default the latest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || (*from == "") == (*upload == "") {
		return usageErr("usage: logline upgrade stage --from FILE | --upload ID [--manifest FILE] [--version VERSION]")
	}
	if err := upgradeRoot(*root, "stage"); err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	st := release.Staging{Dir: p.Upgrades()}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	arch := runtime.GOARCH

	fmt.Printf("==> [1/3] Reading the release\n")
	var src *os.File
	var manifestData []byte
	source := ""
	if *upload != "" {
		if !release.ValidUploadID(*upload) {
			return fmt.Errorf("%q is not an upload's id", *upload)
		}
		f, fi, err := release.OpenRegular(p.EngineData(), filepath.Base(p.UpgradeUploads()), *upload, release.UploadFile)
		if err != nil {
			return fmt.Errorf("the upload %s: %w", *upload, err)
		}
		defer f.Close()
		src = f
		source = "upload"
		var meta release.UploadMeta
		if mf, _, err := release.OpenRegular(p.EngineData(), filepath.Base(p.UpgradeUploads()), *upload, release.UploadMetaFile); err == nil {
			data, _ := io.ReadAll(io.LimitReader(mf, 64<<10)) // best effort: the name is for the record alone
			mf.Close()
			if json.Unmarshal(data, &meta) == nil && meta.Name != "" {
				source = "upload " + meta.Name
			}
		}
		if mf, _, err := release.OpenRegular(p.EngineData(), filepath.Base(p.UpgradeUploads()), *upload, release.UploadManifestFile); err == nil {
			manifestData, _ = io.ReadAll(io.LimitReader(mf, 4<<20)) // best effort: an unreadable manifest is fetched instead
			mf.Close()
		}
		fmt.Printf("    the upload %s, %s\n", source, install.Human(fi.Size()))
	} else {
		f, err := os.Open(*from)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
		source = "file " + filepath.Base(*from)
		fmt.Printf("    %s\n", *from)
	}
	if err := os.MkdirAll(st.Dir, 0o755); err != nil {
		return err
	}
	if fi, err := src.Stat(); err == nil {
		if err := release.CheckRoom(st.Dir, release.RoomFor(fi.Size()), diskFree); err != nil {
			return release.Explain(err)
		}
	}
	tmp, err := st.Temp()
	if err != nil {
		return release.Explain(err)
	}
	defer os.Remove(tmp.Name()) // best effort: staging copies what it needs
	defer tmp.Close()
	u, err := release.Unpack(src, arch, tmp)
	if err != nil {
		return release.Explain(err)
	}
	if u.Manifest != nil {
		manifestData = u.Manifest
	}
	fmt.Printf("    a %s\n", map[string]string{"binary": "bare binary", "tarball": "release tarball"}[u.Kind])

	fmt.Printf("==> [2/3] The release's manifest\n")
	var m *release.Manifest
	switch {
	case *manifest != "":
		data, err := os.ReadFile(*manifest)
		if err != nil {
			return err
		}
		mm, err := release.ParseManifest(data)
		if err != nil {
			return fmt.Errorf("%s: %w", *manifest, release.Explain(err))
		}
		m = &mm
		fmt.Printf("    from %s\n", *manifest)
	case manifestData != nil:
		mm, err := release.ParseManifest(manifestData)
		if err != nil {
			return fmt.Errorf("the manifest that came with the release: %w", release.Explain(err))
		}
		m = &mm
		fmt.Printf("    the one that came with the release\n")
	default:
		want := *ver
		if want == "" {
			want = "latest"
		}
		mm, err := release.Client{Version: version}.Manifest(ctx, want)
		if err != nil {
			return fmt.Errorf("the release's manifest from %s: %w (an offline host stages with --manifest, the file logline.cloud/api/releases/<version> serves)", release.Server(), release.Explain(err))
		}
		m = mm
		fmt.Printf("    from %s\n", release.Server())
	}
	if *ver != "" && m.Version != *ver {
		return fmt.Errorf("the manifest is release %s, not %s", m.Version, *ver)
	}
	printManifest(m)
	if err := takeRelease(*m, false, true); err != nil {
		return fmt.Errorf("%w; nothing was staged", err)
	}

	fmt.Printf("==> [3/3] Verifying and staging\n")
	who, _ := upgradeActor(*root)
	rec, err := st.Put(u.Binary, *m, arch, source, who, time.Now())
	if err != nil {
		return release.Explain(err)
	}
	st.Prune(2, m.Version)
	if *upload != "" {
		os.RemoveAll(filepath.Join(p.UpgradeUploads(), *upload)) // best effort: the engine prunes old uploads too
	}
	fmt.Printf("    %s, SHA-256 %s as the signed manifest says; staged at %s\n", rec.File, rec.SHA256, p.Host(rec.Binary))
	fmt.Printf("    next: sudo logline upgrade --staged %s --check\n", m.Version)
	return nil
}

// upgradeStagedCmd is `logline upgrade staged [--json]`: the releases
// waiting in the staging directory.
func upgradeStagedCmd(args []string) error {
	fs := flag.NewFlagSet("upgrade staged", flag.ContinueOnError)
	root := fs.String("root", "/", "install root")
	asJSON := fs.Bool("json", false, "as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	list, err := release.Staging{Dir: p.Upgrades()}.List()
	if err != nil {
		return err
	}
	if *asJSON {
		if list == nil {
			list = []release.Staged{}
		}
		b, _ := json.MarshalIndent(list, "", "  ") // cannot fail: plain fields
		fmt.Println(string(b))
		return nil
	}
	if len(list) == 0 {
		fmt.Println("no release is staged; logline upgrade fetch, or logline upgrade stage --from FILE")
		return nil
	}
	for _, r := range list {
		fmt.Printf("%-12s %s  %s  %s  %s\n", r.Manifest.Version, r.At.Format(time.RFC3339), install.Human(r.Size), r.Source, p.Host(r.Binary))
	}
	return nil
}
