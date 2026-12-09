// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/state"
)

// `logline upgrade` moves an installed host to the engine binary that
// runs it (and to the ClickHouse and Vector versions it pins), the way a
// re-run of `logline install` does, with what a re-run lacks: a
// compatibility check first (no engine or ClickHouse downgrade without
// --force, the running ClickHouse answering and at the version the host
// recorded), a pre-upgrade backup, a copy of the engine binary it
// replaces, and a record of all of it for `logline upgrade --rollback`,
// which puts the previous engine binary back, re-extracts the previous
// ClickHouse and Vector when their versions moved, and runs that binary's
// own `install --yes` so the configuration is the previous version's too.
// The events table is left as it is: a rollback that also needs the data
// of before is `logline restore` of the pre-upgrade backup.

// UpgradeOptions drive an upgrade.
type UpgradeOptions struct {
	Root     string
	CacheDir string // downloads; default Paths.Cache()
	NoBackup bool   // skip the pre-upgrade backup
	Force    bool   // allow an engine or ClickHouse downgrade
	Yes      bool   // no confirmation prompt
	// AcceptLicense is --accept-license. Logline is open source since
	// 1.9.0 and asks for no agreement: the flag is accepted and ignored,
	// so scripts written for 1.8 keep working, and goes away in 2.0.
	AcceptLicense bool
	// Expect is --expect on a rollback: the version the rollback must
	// go back to, so the page's confirm, which names it, cannot roll back
	// another upgrade than the one it showed.
	Expect string
	// Actor and Via say who ran it and through what (cli, ui, cluster),
	// for the history; "" is the shell's user and cli.
	Actor, Via string
	Out        io.Writer
	In         io.Reader
	// now is the clock; nil is time.Now.
	now func() time.Time
}

// UpgradeRecord is upgrade.json in the data directory: what the last
// upgrade replaced, for the rollback and for the operator.
type UpgradeRecord struct {
	At time.Time `json:"at"`
	// FromEngine is the version the engine binary the upgrade kept
	// reports (`<binary> version`), which a rollback puts back; an
	// upgrade.json written before 1.4.0's fix of #361 has install.json's
	// version here, which the rollback's check compares with the binary.
	FromEngine string `json:"from_engine"`
	// FromEngineRecorded is install.json's engine version when it said
	// otherwise than the binary (a binary replaced by hand since the
	// install wrote it); "" when the two agreed.
	FromEngineRecorded string `json:"from_engine_recorded,omitempty"`
	ToEngine           string `json:"to_engine"`
	FromClickHouse     string `json:"from_clickhouse"`
	ToClickHouse       string `json:"to_clickhouse"`
	FromVector         string `json:"from_vector"`
	ToVector           string `json:"to_vector"`
	PreviousBinary     string `json:"previous_binary"`  // the engine binary that was replaced, kept for the rollback
	Backup             string `json:"backup,omitempty"` // the pre-upgrade archive
	Outcome            string `json:"outcome"`          // running, ok, failed, rolled-back
	Error              string `json:"error,omitempty"`
}

// PreUpgradePrefix names the pre-upgrade backups; preUpgradeKeep is how
// many are kept.
const (
	PreUpgradePrefix = "pre-upgrade"
	preUpgradeKeep   = 2
	previousBinary   = "logline.previous"
)

// UpgradeRecordFile is where the record lives.
func (p Paths) UpgradeRecord() string { return filepath.Join(p.Data(), "upgrade.json") }

// UpgradeHistory is every upgrade and rollback this host ran since
// 1.4.0, one JSON line each (HistoryEntry), oldest first.
func (p Paths) UpgradeHistory() string { return filepath.Join(p.Data(), "upgrade-history.jsonl") }

// Upgrades is the staging directory of releases fetched or uploaded for
// an upgrade from the UI (internal/release; root's).
func (p Paths) Upgrades() string { return filepath.Join(p.Data(), "upgrades") }

// UpgradeUploads is where the engine keeps a release uploaded on the
// page until the helper stages it: the engine's, so nothing in it is
// trusted (release.OpenRegular, the signature, the sum).
func (p Paths) UpgradeUploads() string { return filepath.Join(p.EngineData(), "upgrade-uploads") }

// HistoryEntry is one line of the upgrade history: the record as the
// run left it, what kind of run, when it ended and who ran it.
type HistoryEntry struct {
	UpgradeRecord
	Kind  string    `json:"kind"` // upgrade or rollback
	Ended time.Time `json:"ended"`
	Actor string    `json:"actor,omitempty"`
	Via   string    `json:"via,omitempty"`
}

// appendHistory adds a line to the history; a failure is a warning in
// the log, never the run's failure.
func appendHistory(p Paths, sys *Sys, kind string, rec UpgradeRecord, opt UpgradeOptions) {
	e := HistoryEntry{UpgradeRecord: rec, Kind: kind, Ended: time.Now().UTC(), Actor: opt.Actor, Via: opt.Via}
	if e.Via == "" {
		e.Via = "cli"
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	if err := os.MkdirAll(p.Data(), 0o751); err != nil {
		sys.Log.Warnf("the upgrade history: %v", err)
		return
	}
	f, err := os.OpenFile(p.UpgradeHistory(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		sys.Log.Warnf("the upgrade history: %v", err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		sys.Log.Warnf("the upgrade history: %v", err)
	}
}

// ReadUpgradeHistory reads the history, newest first, at most max
// entries (0: all); a host without one has an empty history.
func ReadUpgradeHistory(p Paths, max int) ([]HistoryEntry, error) {
	data, err := os.ReadFile(p.UpgradeHistory())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var e HistoryEntry
		if json.Unmarshal([]byte(lines[i]), &e) != nil || e.Kind == "" {
			continue
		}
		out = append(out, e)
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out, nil
}

// PreviousEngine is the copy of the engine binary the last upgrade replaced.
func (p Paths) PreviousEngine() string { return filepath.Join(p.OptBin(), previousBinary) }

// ReadUpgradeRecord reads the record; os.ErrNotExist when there is none.
func ReadUpgradeRecord(p Paths) (UpgradeRecord, error) {
	var r UpgradeRecord
	err := readJSON(p.UpgradeRecord(), &r)
	return r, err
}

func writeUpgradeRecord(p Paths, sys *Sys, r UpgradeRecord) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return sys.WriteFile(p.UpgradeRecord(), append(data, '\n'), 0o644, "", "")
}

// installedVersions is what the host has: the engine from install.json,
// ClickHouse and Vector from versions.json (or install.json when that
// file is missing).
func installedVersions(p Paths) (engine, clickhouse, vector string, err error) {
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return "", "", "", fmt.Errorf("%s: %w", p.Host(p.State()), err)
	}
	have := map[string]string{}
	_ = readJSON(p.Versions(), &have) // best effort: install.json has the versions too
	clickhouse, vector = have["clickhouse"], have["vector"]
	if clickhouse == "" {
		clickhouse = st.ClickHouseVersion
	}
	if vector == "" {
		vector = st.VectorVersion
	}
	return st.EngineVersion, clickhouse, vector, nil
}

// binaryVersion is what an engine binary says it is (`<path> version`),
// "" when it is not there or does not answer with a version within ten
// seconds. It is where an upgrade says it came from and what a rollback
// goes back to: install.json's version is the install's, and a binary
// replaced by hand since does not change it (#361). A rehearsal runs no
// binary (its engine may be the test's own executable), as Sys.Quiet
// runs no command. A variable so the tests stand in for a binary.
var binaryVersion = func(ctx context.Context, path string, rehearsal bool) string {
	if rehearsal || path == "" || !exists(path) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(out))
	if v == "" || len(v) > 64 || strings.ContainsAny(v, " \t\n") {
		return "" // not the one line `version` prints
	}
	return v
}

// BinaryVersion is binaryVersion for the engine's Upgrade page, which
// labels the rollback with the version the kept binary reports.
func BinaryVersion(ctx context.Context, path string) string { return binaryVersion(ctx, path, false) }

// CompareVersions orders two version strings by their numeric parts
// ("0.0.2-dev", "v1.2", "26.8.34.13"): -1, 0 or 1, and false when either
// has no leading number to compare.
func CompareVersions(a, b string) (int, bool) {
	pa, oka := versionParts(a)
	pb, okb := versionParts(b)
	if !oka || !okb {
		return 0, false
	}
	for len(pa) < len(pb) {
		pa = append(pa, 0)
	}
	for len(pb) < len(pa) {
		pb = append(pb, 0)
	}
	for i := range pa {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func versionParts(v string) ([]int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	if v == "" {
		return nil, false
	}
	var out []int
	for _, part := range strings.Split(v, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// UpgradeCheck is the compatibility report an upgrade starts with: what
// moves, and what refuses to. It changes nothing.
func UpgradeCheck(ctx context.Context, p Paths, sys *Sys, version string, force bool) (health.Report, UpgradeRecord) {
	var r health.Report
	rec := UpgradeRecord{ToEngine: version, ToClickHouse: ClickHouseVersion, ToVector: VectorVersion}
	if !p.Installed() {
		if loc, ok := witnessHost(p); ok {
			return witnessCheck(ctx, p, sys, loc, version, force)
		}
		r.Add("installed", health.Fail, "no install found at "+p.Host(p.State()), "logline install sets a host up; upgrade moves one that is set up")
		return r, rec
	}
	if !sys.Rehearsal && os.Geteuid() != 0 {
		r.Add("privileges", health.Fail, "not running as root", "sudo logline upgrade")
	}
	eng, chv, vec, err := installedVersions(p)
	if err != nil {
		r.Add("installed", health.Fail, err.Error(), "")
		return r, rec
	}
	// Where the upgrade comes from is the binary it keeps for the
	// rollback, by its own word; install.json is the install's, and a
	// binary replaced by hand since does not change it.
	if bin := binaryVersion(ctx, p.Engine(), sys.Rehearsal); bin != "" && bin != eng {
		r.Add("engine binary", health.Warn, fmt.Sprintf("%s reports %s while %s records %s (the binary was replaced since the install wrote it); the upgrade records %s as the version it comes from, and a rollback goes back to it", p.Host(p.Engine()), bin, p.Host(p.State()), orDash(eng), bin), "")
		rec.FromEngineRecorded = eng
		eng = bin
	}
	rec.FromEngine, rec.FromClickHouse, rec.FromVector = eng, chv, vec

	compareVersions(&r, "engine", eng, version, "run the upgrade with the newer binary, or add --force to go back to this one", force)
	compareVersions(&r, "clickhouse", chv, ClickHouseVersion, "a ClickHouse downgrade can leave data it wrote unreadable; --force goes ahead, with the pre-upgrade backup as the way back", force)
	if from, ok := versionParts(chv); ok {
		if to, ok := versionParts(ClickHouseVersion); ok && len(from) > 0 && len(to) > 0 && to[0]-from[0] > 1 {
			r.Add("clickhouse releases", health.Warn, fmt.Sprintf("%s to %s skips more than a year of releases; ClickHouse upgrades best one year at a time", chv, ClickHouseVersion), "")
		}
	}
	compareVersions(&r, "vector", vec, VectorVersion, "--force goes back to this Vector; its disk buffer format may not be readable by an older release", force)
	// A retention past the maximum, which releases before 1.2.0 stored:
	// said here so the operator hears it before the upgrade, not after.
	if over := retention.OverMaxDir(p.EngineData()); len(over) > 0 {
		r.Add("retention maximum", health.Warn, overMaxMessage(over), "nothing to do before the upgrade; afterwards logline retention set <index|default> <days|forever> saves a number within the maximum")
	}

	// The running ClickHouse: answering, and at the version the host recorded.
	var client *ch.Client
	if sys.Rehearsal {
		r.Add("clickhouse running", health.OK, "rehearsal: not asked", "")
	} else if c, err := installedClient(p); err != nil {
		r.Add("clickhouse running", health.Fail, err.Error(), "")
	} else {
		client = c
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		running, err := client.Ping(pctx)
		cancel()
		switch {
		case err != nil:
			r.Add("clickhouse running", health.Fail, "ClickHouse is not answering: "+err.Error(), "systemctl start "+ClickHouseUnit+"; the pre-upgrade backup and the schema step need it")
		case chv != "" && !strings.HasPrefix(running, chv):
			r.Add("clickhouse running", health.Warn, fmt.Sprintf("the running ClickHouse is %s while the host recorded %s", running, chv), "systemctl restart "+ClickHouseUnit+" first, so the upgrade starts from a known version")
		default:
			r.Add("clickhouse running", health.OK, running, "")
		}
	}
	// Resource protection, new in 1.7.0 and on by default: what its first
	// start will find, said before the upgrade (D448-21).
	if c, ok := CompareVersions(rec.FromEngine, guard.FirstVersion); ok && c < 0 {
		if client != nil {
			r.Add(guardUpgradeCheck(ctx, p, client))
		} else if sys.Rehearsal {
			r.Add("resource protection", health.OK, "rehearsal: not measured", "")
		}
	}
	if exists(p.PreviousEngine()) {
		if prev, err := ReadUpgradeRecord(p); err == nil && prev.Outcome == "running" {
			r.Add("last upgrade", health.Warn, fmt.Sprintf("the upgrade started at %s did not finish (%s); this run replaces its record and its rollback copy", prev.At.Format(time.RFC3339), orDash(prev.Error)), "")
		}
	}
	// On a cluster node, the other nodes (upgrade_cluster.go).
	if loc, ok, cerr := LoadCluster(p); cerr != nil {
		r.Add("cluster", health.Fail, cerr.Error(), "check "+p.Host(p.ClusterState()))
	} else if ok {
		switch {
		case sys.Rehearsal:
			r.Add("cluster", health.OK, "rehearsal: the other nodes are not asked", "")
		case client == nil:
			r.Add("cluster", health.Fail, "the cluster checks need this node's ClickHouse", "")
		default:
			st, _, err := OpenState(ctx, p, client)
			if err != nil {
				r.Add("cluster", health.Fail, "the cluster's state store: "+err.Error(), "")
				break
			}
			facts := gatherClusterFacts(ctx, p, loc, client, st, time.Now())
			st.Close()
			r = append(r, clusterRefusals(facts, rec.FromEngine, version, force)...)
		}
	}
	return r, rec
}

// compareVersions adds the check for one component moving from one
// version to another: a downgrade is refused unless force.
func compareVersions(r *health.Report, name, from, to, downgradeHint string, force bool) {
	c, ok := CompareVersions(from, to)
	switch {
	case from == to:
		r.Add(name, health.OK, from+" stays", "")
	case !ok:
		r.Add(name, health.Warn, fmt.Sprintf("%s -> %s (the versions do not compare; going ahead)", orDash(from), to), "")
	case c > 0 && force:
		r.Add(name, health.Warn, fmt.Sprintf("%s -> %s is a downgrade, allowed by --force", from, to), "")
	case c > 0:
		r.Add(name, health.Fail, fmt.Sprintf("%s -> %s is a downgrade", from, to), downgradeHint)
	case c == 0:
		r.Add(name, health.OK, fmt.Sprintf("%s -> %s (the same version, built differently)", from, to), "")
	default:
		r.Add(name, health.OK, fmt.Sprintf("%s -> %s", from, to), "")
	}
}

// Upgrade moves the host to this binary's versions. In a rehearsal
// (Root not /) it writes files and runs no services, like install.
func Upgrade(ctx context.Context, opt UpgradeOptions, version string) (err error) {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Out == nil {
		opt.Out = os.Stderr
	}
	if opt.In == nil {
		opt.In = os.Stdin
	}
	if opt.now == nil {
		opt.now = time.Now
	}
	p := Paths{Root: opt.Root}
	rehearsal := filepath.Clean(opt.Root) != string(filepath.Separator) && opt.Root != "/"
	log := &Log{Out: opt.Out}
	sys := &Sys{Log: log, Rehearsal: rehearsal}
	log.Open(p.InstallLog(), "upgrade")

	log.Step("Compatibility")
	report, rec := UpgradeCheck(ctx, p, sys, version, opt.Force)
	report.Print(opt.Out)
	if report.Failed() {
		log.Finish(errors.New("compatibility check failed"))
		return errors.New("the compatibility check failed; nothing was changed")
	}
	if loc, ok := witnessHost(p); ok {
		return upgradeWitness(ctx, opt, p, sys, log, loc, rec)
	}
	rec.At = opt.now().UTC()
	rec.PreviousBinary = p.PreviousEngine()
	moves := rec.FromEngine != rec.ToEngine || rec.FromClickHouse != rec.ToClickHouse || rec.FromVector != rec.ToVector
	// On a cluster node the round's record and the shard's backup
	// (upgrade_cluster.go); the store is this node's ClickHouse.
	var round *clusterUpgrade
	var chClient *ch.Client
	if loc, ok, _ := LoadCluster(p); ok && !rehearsal { // best effort: an unreadable cluster.json failed the check above
		self := loc.Self()
		c, err := installedClient(p)
		if err != nil {
			return err
		}
		st, _, err := OpenState(ctx, p, c)
		if err != nil {
			return fmt.Errorf("the cluster's state store: %w", err)
		}
		defer st.Close()
		round, chClient = &clusterUpgrade{loc: loc, st: st, self: *self}, c
	}
	if !opt.Yes {
		fmt.Fprintf(opt.Out, "\n  Upgrade: engine %s -> %s, ClickHouse %s -> %s, Vector %s -> %s.\n", rec.FromEngine, rec.ToEngine, rec.FromClickHouse, rec.ToClickHouse, rec.FromVector, rec.ToVector)
		if !moves {
			fmt.Fprintf(opt.Out, "  Nothing moves: the configuration is rewritten and the services restarted where it changed.\n")
		}
		switch b, covered := round.covered(); {
		case opt.NoBackup:
			fmt.Fprintf(opt.Out, "  No pre-upgrade backup (--no-backup).\n")
		case covered:
			fmt.Fprintf(opt.Out, "  A pre-upgrade backup of this node's files goes to %s first; shard %d's events are in %s's backup %s.\n", p.Host(p.Backups()), round.self.Shard, b.Node, b.Name)
		default:
			fmt.Fprintf(opt.Out, "  A pre-upgrade backup goes to %s first.\n", p.Host(p.Backups()))
		}
		fmt.Fprintf(opt.Out, "  The services restart; searches and ingestion pause for a few seconds. Proceed? [y/N] ")
		if !confirmFrom(opt.In) {
			log.Finish(errors.New("cancelled"))
			return errors.New("cancelled")
		}
	}

	defer func() {
		if err != nil {
			rec.Outcome, rec.Error = "failed", err.Error()
			if werr := writeUpgradeRecord(p, sys, rec); werr != nil {
				log.Warnf("cannot write %s: %v", p.Host(p.UpgradeRecord()), werr)
			}
			appendHistory(p, sys, "upgrade", rec, opt)
			log.line("", "")
			log.line("", "upgrade failed: %v", err)
			if exists(rec.PreviousBinary) {
				log.line("", "to go back to %s: sudo logline upgrade --rollback; the log is %s", orDash(rec.FromEngine), p.Host(p.InstallLog()))
			}
		}
	}()

	if round != nil {
		log.Step("Cluster round")
		msg, err := round.start(version, rec.FromEngine, round.self.Name, opt.now())
		if err != nil {
			log.Finish(err)
			return err
		}
		log.Infof("%s", msg)
	}

	if !opt.NoBackup {
		log.Step("Pre-upgrade backup")
		// On a cluster the events table is backed up once per shard, by
		// the first node of the shard to upgrade (D234-8); the others back
		// up their files, which carry a copy of the state store.
		withEvents := !rehearsal
		if round != nil {
			switch b, covered := round.covered(); {
			case !round.self.Has(cluster.RoleData):
				withEvents = false
				log.Infof("this node holds no events: its files alone")
			case covered:
				withEvents = false
				log.Infof("shard %d's events are in %s's pre-upgrade backup %s; this node backs up its files", round.self.Shard, b.Node, b.Name)
			default:
				log.Infof("the first node of shard %d to upgrade: this backup covers the shard's events", round.self.Shard)
			}
		}
		res, err := Backup(ctx, p, sys, BackupOptions{Prefix: PreUpgradePrefix, Keep: preUpgradeKeep, ClickHouse: withEvents, Actor: "upgrade", Via: "cli", Version: rec.FromEngine, Now: opt.now})
		if err != nil {
			log.Finish(err)
			return fmt.Errorf("pre-upgrade backup: %w (fix it, or --no-backup to upgrade without one)", err)
		}
		rec.Backup = res.Archive
		log.Infof("%s (%s, %d files%s)", p.Host(res.Archive), Human(res.Size), res.Files, map[bool]string{true: ", the events table", false: ""}[res.ClickHouse])
		if round != nil && res.ClickHouse {
			if err := round.recordBackup(res.Name, opt.now()); err != nil {
				log.Warnf("not recorded as shard %d's pre-upgrade backup: %v", round.self.Shard, err)
			} else {
				log.Infof("recorded as shard %d's pre-upgrade backup in %s", round.self.Shard, cluster.UpgradeDocument)
			}
		}
	}

	log.Step("Keeping the engine binary that is replaced")
	if exists(p.Engine()) {
		if err := CopyFile(p.Engine(), rec.PreviousBinary, 0o755); err != nil {
			log.Finish(err)
			return fmt.Errorf("keeping %s: %w", p.Host(p.Engine()), err)
		}
		log.Infof("%s -> %s", p.Host(p.Engine()), p.Host(rec.PreviousBinary))
	} else {
		rec.PreviousBinary = ""
		log.Warnf("%s is not there; nothing to keep for a rollback", p.Host(p.Engine()))
	}
	rec.Outcome = "running"
	if err := writeUpgradeRecord(p, sys, rec); err != nil {
		log.Finish(err)
		return err
	}
	log.Finish(nil)

	// The install steps, with the choices the host recorded; the
	// installer opens the same log under its own header.
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return err
	}
	inst := New(Options{
		Root: opt.Root, Addr: st.Addr, Names: st.Names, HECPort: st.HECPort, SyslogPort: st.SyslogPort, CacheDir: opt.CacheDir,
		Yes: true, Out: opt.Out, In: strings.NewReader(""), Command: "upgrade",
	}, version)
	if err := inst.Run(ctx); err != nil {
		return err
	}
	rec.Outcome = "ok"
	if err := writeUpgradeRecord(p, sys, rec); err != nil {
		return err
	}
	appendHistory(p, sys, "upgrade", rec, opt)
	fmt.Fprintf(opt.Out, "  Upgraded: engine %s -> %s, ClickHouse %s -> %s, Vector %s -> %s.\n", rec.FromEngine, rec.ToEngine, rec.FromClickHouse, rec.ToClickHouse, rec.FromVector, rec.ToVector)
	if round != nil {
		if msg, err := round.finish(ctx, chClient, version, rec.FromEngine, opt.now()); err != nil {
			fmt.Fprintf(opt.Out, "  Cluster: the round record was not updated: %v\n", err)
		} else {
			fmt.Fprintf(opt.Out, "  Cluster: %s\n", msg)
		}
	}
	if rec.Backup != "" {
		fmt.Fprintf(opt.Out, "  Pre-upgrade backup: %s\n", p.Host(rec.Backup))
	}
	fmt.Fprintf(opt.Out, "  Back to %s if need be: sudo logline upgrade --rollback\n\n", orDash(rec.FromEngine))
	return nil
}

// Rollback puts the engine binary the last upgrade replaced back, the
// previous ClickHouse and Vector when their versions moved (from the
// download cache, or downloaded), and runs that binary's `install --yes`
// so the configuration and the units are the previous version's. The
// events table stays; the record says where the pre-upgrade backup is.
func Rollback(ctx context.Context, opt UpgradeOptions) (err error) {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Out == nil {
		opt.Out = os.Stderr
	}
	if opt.In == nil {
		opt.In = os.Stdin
	}
	p := Paths{Root: opt.Root}
	rehearsal := filepath.Clean(opt.Root) != string(filepath.Separator) && opt.Root != "/"
	log := &Log{Out: opt.Out}
	sys := &Sys{Log: log, Rehearsal: rehearsal}
	if opt.CacheDir == "" {
		opt.CacheDir = p.Cache()
	}
	report, rec := RollbackCheck(ctx, opt)
	for _, c := range report {
		if c.Status == health.Fail {
			return errors.New(c.Message)
		}
	}
	if loc, ok := witnessHost(p); ok {
		return rollbackWitness(ctx, opt, p, sys, log, loc, rec)
	}
	var loc cluster.Local
	var inCluster bool
	if l, ok, _ := LoadCluster(p); ok && !rehearsal { // best effort: an unreadable cluster.json is the engine's problem, not the rollback's
		loc, inCluster = l, true
	}
	if !opt.Yes {
		fmt.Fprintf(opt.Out, "\n  Roll back the upgrade of %s: engine %s -> %s, ClickHouse %s -> %s, Vector %s -> %s.\n", rec.At.Format(time.RFC3339), rec.ToEngine, rec.FromEngine, rec.ToClickHouse, rec.FromClickHouse, rec.ToVector, rec.FromVector)
		fmt.Fprintf(opt.Out, "  The events table stays as it is now. Proceed? [y/N] ")
		if !confirmFrom(opt.In) {
			return errors.New("cancelled")
		}
	}
	log.Open(p.InstallLog(), "upgrade --rollback")
	defer func() {
		log.Finish(err)
		if err != nil {
			log.line("", "")
			log.line("", "rollback failed: %v", err)
		}
	}()

	log.Step("Previous ClickHouse and Vector")
	facts := Gather(ctx, sys)
	if rehearsal && facts.Arch != "amd64" && facts.Arch != "arm64" {
		facts.Arch = "amd64"
	}
	chArt, vecArt, ok := ArtifactsFor(facts.Arch, rec.FromClickHouse, rec.FromVector)
	if !ok {
		return fmt.Errorf("no artifacts for %s", facts.Arch)
	}
	sums := keptSums(ctx, rec.PreviousBinary)
	chArt, chPinned := withKeptSum(chArt, sums)
	vecArt, vecPinned := withKeptSum(vecArt, sums)
	have := map[string]string{}
	_ = readJSON(p.Versions(), &have) // best effort: rewritten below
	for _, a := range []struct {
		art      Artifact
		pinned   bool
		from, to string
	}{{chArt, chPinned, rec.FromClickHouse, rec.ToClickHouse}, {vecArt, vecPinned, rec.FromVector, rec.ToVector}} {
		if a.from == a.to || a.from == "" {
			log.Infof("%s %s stays", a.art.Dest, orDash(a.to))
			continue
		}
		if rehearsal && !exists(filepath.Join(opt.CacheDir, a.art.Name)) {
			log.Infof("rehearsal: not fetching %s", a.art.Name)
			have[a.art.Dest] = a.from
			continue
		}
		if a.pinned {
			log.Infof("%s %s: checked against the sum %s pins", a.art.Dest, a.from, p.Host(rec.PreviousBinary))
		} else {
			log.Warnf("%s %s: %s pins no sum for %s; the download is trusted as fetched", a.art.Dest, a.from, p.Host(rec.PreviousBinary), a.art.Name)
		}
		tarball, err := Fetch(ctx, log, a.art, opt.CacheDir)
		if err != nil {
			return fmt.Errorf("%s %s: %w (put %s in %s to roll back offline)", a.art.Dest, a.from, err, a.art.Name, p.Host(opt.CacheDir))
		}
		if err := ExtractMember(tarball, a.art, filepath.Join(p.OptBin(), a.art.Dest)); err != nil {
			return err
		}
		have[a.art.Dest] = a.from
		log.Infof("%s %s back at %s", a.art.Dest, a.from, p.Host(filepath.Join(p.OptBin(), a.art.Dest)))
	}
	data, _ := json.MarshalIndent(have, "", "  ") // cannot fail: a map of strings
	if err := sys.WriteFile(p.Versions(), data, 0o644, "", ""); err != nil {
		return err
	}

	log.Step("Previous engine binary")
	if err := CopyFile(rec.PreviousBinary, p.Engine(), 0o755); err != nil {
		return fmt.Errorf("putting %s back: %w", p.Host(p.Engine()), err)
	}
	log.Infof("%s -> %s", p.Host(rec.PreviousBinary), p.Host(p.Engine()))

	log.Step("The previous version's install")
	installStart := time.Now().UTC()
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return err
	}
	args := []string{"install", "--yes", "--root", opt.Root, "--addr", st.Addr, "--hec-port", strconv.Itoa(st.HECPort), "--syslog-port", strconv.Itoa(st.SyslogPort), "--cache-dir", opt.CacheDir}
	for _, n := range st.Names {
		args = append(args, "--name", n)
	}
	if rehearsal {
		log.Infof("rehearsal: would run %s %s", p.Host(p.Engine()), strings.Join(args, " "))
	} else {
		cmd := exec.CommandContext(ctx, p.Engine(), args...) // #nosec G204 -- the engine binary the rollback just put back, with arguments from install.json
		cmd.Stdout, cmd.Stderr, cmd.Stdin = opt.Out, opt.Out, strings.NewReader("")
		log.Cmdf(p.Engine(), args)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s install: %w", orDash(rec.FromEngine), err)
		}
	}
	rec.Outcome = "rolled-back"
	if err := writeUpgradeRecord(p, sys, rec); err != nil {
		return err
	}
	appendHistory(p, sys, "rollback", rec, opt)
	if inCluster {
		// The record says what this node runs now; the round, if one is
		// open, counts this node as not done.
		if self := loc.Self(); self != nil {
			if c, err := installedClient(p); err == nil {
				if st, _, err := OpenState(ctx, p, c); err == nil {
					recordRolledBack(st, *self, rec, installStart, log)
					leaveRound(st, self.Name, rec.ToEngine, log)
					st.Close()
				}
			}
		}
	}
	AuditRoot(p, sys, "upgrade.rollback", "cli", rec.FromEngine)
	fmt.Fprintf(opt.Out, "\n  Rolled back to engine %s, ClickHouse %s, Vector %s.\n", orDash(rec.FromEngine), orDash(rec.FromClickHouse), orDash(rec.FromVector))
	if rec.Backup != "" {
		fmt.Fprintf(opt.Out, "  The events table is as the upgrade left it; the data of before is the pre-upgrade backup:\n    sudo logline restore %s\n\n", filepath.Base(strings.TrimSuffix(rec.Backup, ".tar.gz")))
	}
	return nil
}

// recordRolledBack writes a cluster node's version record after its
// rollback, unless the node's engine recorded itself since the previous
// version's install began: that install restarts the engine, which
// records what it runs at its start, and its own word is the truest.
// Written over it, the rollback's record made the node read as another
// version until the engine's next minute, and the next node's check
// counted three versions (#361). Otherwise (the engine did not start, or
// has not recorded yet) the record says the version the kept binary
// reported, which RollbackCheck put in rec.
func recordRolledBack(st state.Store, self cluster.Node, rec UpgradeRecord, since time.Time, log *Log) {
	if have, err := cluster.ReadNodeVersions(st); err == nil {
		if v, ok := have[self.Name]; ok && v.Via == "engine" && !v.Seen.Before(since) {
			log.Infof("this node's engine recorded %s itself when it started again", v.Engine)
			return
		}
	}
	v := cluster.NodeVersions{Node: self.Name, Engine: rec.FromEngine, ClickHouse: rec.FromClickHouse, Vector: rec.FromVector, Roles: self.Roles, Seen: time.Now().UTC(), Via: "upgrade"}
	if !self.Has(cluster.RoleIngest) {
		v.Vector = ""
	}
	if _, err := cluster.WriteNodeVersions(st, v); err != nil {
		log.Warnf("this node's version not recorded in the cluster's store: %v", err)
		return
	}
	log.Infof("recorded %s for this node in the cluster's store; its engine reports over it when it runs", v.Engine)
}

// OpenSourceVersion is the first release that needs no license: Logline
// is open source under the Apache License 2.0 from it on.
const OpenSourceVersion = "1.9.0"

// licenseRollbackCheck is the rollback check's word on the license: a
// release before OpenSourceVersion needs a license file, and a host that
// has none (it was installed on 1.9.0 or later, or the file was removed)
// starts in limited mode after the rollback. It is a warning, not a
// refusal: ingestion goes on, and the file can be put back. With the
// file there it says nothing (logline.cloud leases every 1.x license to
// 2036).
func licenseRollbackCheck(p Paths, to string) (health.Check, bool) {
	// A pre-release or development build of 1.9.0 needs none either:
	// the numbers decide.
	base, _, _ := strings.Cut(to, "-")
	if !release.ValidVersion(base) || !release.Less(base, OpenSourceVersion) || exists(p.License()) {
		return health.Check{}, false
	}
	return health.Check{Name: "license", Status: health.Warn,
		Message: fmt.Sprintf("%s needs a license, and this host has none (%s): after the rollback it starts in limited mode, where search, alerts and dashboards are refused; ingestion goes on", to, p.Host(p.License())),
		Fix:     "stay on " + OpenSourceVersion + " or later, which needs no license; or put the host's license file back at " + p.Host(p.License()) + " before rolling back"}, true
}

// RollbackCheck is what `upgrade --rollback` would do and what refuses
// it, as a report like the upgrade's check (`upgrade --rollback
// --check`); it changes nothing. A failed line is a refusal: no upgrade
// recorded, one rolled back already, the previous binary gone, not
// root, another version than opt.Expect, three versions on a cluster.
func RollbackCheck(ctx context.Context, opt UpgradeOptions) (health.Report, UpgradeRecord) {
	if opt.Root == "" {
		opt.Root = "/"
	}
	p := Paths{Root: opt.Root}
	rehearsal := filepath.Clean(opt.Root) != string(filepath.Separator) && opt.Root != "/"
	var r health.Report
	rec, err := ReadUpgradeRecord(p)
	if err != nil {
		r.Add("last upgrade", health.Fail, fmt.Sprintf("no upgrade to roll back: %s: %v", p.Host(p.UpgradeRecord()), err), "")
		return r, rec
	}
	// The rollback puts the kept binary back, so it goes back to the
	// version that binary reports. An upgrade.json written before #361
	// took install.json's word, which a binary replaced by hand left
	// behind.
	recorded := ""
	if rec.Outcome != "rolled-back" {
		if kept := binaryVersion(ctx, rec.PreviousBinary, rehearsal); kept != "" && kept != rec.FromEngine {
			recorded = rec.FromEngine
			if rec.FromEngineRecorded == "" {
				rec.FromEngineRecorded = rec.FromEngine
			}
			rec.FromEngine = kept
		}
	}
	switch rec.Outcome {
	case "rolled-back":
		r.Add("last upgrade", health.Fail, fmt.Sprintf("the upgrade of %s was rolled back already (%s -> %s)", rec.At.Format(time.RFC3339), rec.ToEngine, rec.FromEngine), "")
		return r, rec
	case "running", "failed":
		r.Add("last upgrade", health.Warn, fmt.Sprintf("the upgrade of %s from %s to %s %s%s; the rollback puts %s back", rec.At.Format(time.RFC3339), orDash(rec.FromEngine), rec.ToEngine,
			map[string]string{"running": "did not finish", "failed": "failed"}[rec.Outcome], map[bool]string{true: " (" + rec.Error + ")", false: ""}[rec.Error != ""], orDash(rec.FromEngine)), "")
	default:
		r.Add("last upgrade", health.OK, fmt.Sprintf("the upgrade of %s from %s to %s; the rollback goes back to %s", rec.At.Format(time.RFC3339), orDash(rec.FromEngine), rec.ToEngine, orDash(rec.FromEngine)), "")
	}
	if recorded != "" {
		r.Add("previous version", health.Warn, fmt.Sprintf("the kept binary %s reports %s while the upgrade recorded %s (install.json's version, which a binary replaced by hand does not change); the rollback puts that binary back, so it goes back to %s", p.Host(rec.PreviousBinary), rec.FromEngine, recorded, rec.FromEngine), "")
	}
	if opt.Expect != "" && rec.FromEngine != opt.Expect {
		r.Add("version", health.Fail, fmt.Sprintf("the last upgrade goes back to %s, not %s", orDash(rec.FromEngine), opt.Expect), "look again: another upgrade ran since this one was shown")
	}
	if rec.PreviousBinary == "" || !exists(rec.PreviousBinary) {
		r.Add("previous binary", health.Fail, fmt.Sprintf("the engine binary of before the upgrade is not at %s; reinstall %s from its release instead", p.Host(orDash(rec.PreviousBinary)), orDash(rec.FromEngine)), "")
	} else {
		r.Add("previous binary", health.OK, p.Host(rec.PreviousBinary)+" goes back to "+p.Host(p.Engine()), "")
	}
	if _, witness := witnessHost(p); !witness {
		if c, ok := licenseRollbackCheck(p, rec.FromEngine); ok {
			r = append(r, c)
		}
	}
	if !rehearsal && os.Geteuid() != 0 {
		r.Add("privileges", health.Fail, "not running as root: sudo logline upgrade --rollback", "")
	}
	var sums map[string]Artifact
	if rec.PreviousBinary != "" && !rehearsal {
		sums = keptSums(ctx, rec.PreviousBinary)
	}
	arch := runtime.GOARCH
	chArt, vecArt, _ := ArtifactsFor(arch, rec.FromClickHouse, rec.FromVector) // best effort: an unknown architecture pins nothing, and says so below
	for _, c := range []struct {
		name, from, to string
		art            Artifact
	}{{"clickhouse", rec.FromClickHouse, rec.ToClickHouse, chArt}, {"vector", rec.FromVector, rec.ToVector, vecArt}} {
		switch _, pinned := withKeptSum(c.art, sums); {
		case c.from == "" && c.to == "":
		case c.from == c.to || c.from == "":
			r.Add(c.name, health.OK, orDash(c.to)+" stays", "")
		case pinned:
			r.Add(c.name, health.OK, fmt.Sprintf("%s -> %s, from the download cache or downloaded again, checked against the sum %s pins", c.to, c.from, p.Host(rec.PreviousBinary)), "")
		default:
			r.Add(c.name, health.Warn, fmt.Sprintf("%s -> %s, from the download cache or downloaded again; no sum to check it against (the kept binary pins none for %s)", c.to, c.from, c.art.Name), "")
		}
	}
	switch _, witness := witnessHost(p); {
	case witness:
		// A witness holds no events and takes no backup: its Keeper's
		// Raft log is held by the other Keepers too.
		r.Add("data", health.OK, "a witness holds no events: its Keeper's log is held by the other Keepers too, so nothing is backed up or put back", "")
	case rec.Backup != "":
		r.Add("events table", health.OK, fmt.Sprintf("stays as the upgrade left it; the data of before is the pre-upgrade backup %s (sudo logline restore %s)", filepath.Base(rec.Backup), filepath.Base(strings.TrimSuffix(rec.Backup, ".tar.gz"))), "")
	default:
		r.Add("events table", health.OK, "stays as the upgrade left it; the upgrade took no pre-upgrade backup", "")
	}
	// The firewall's always-allowed entries: the version of before must
	// read them, or it starts with no rules (RELEASE-1.8.md, D4).
	if !rehearsal {
		rollbackFirewallCheck(ctx, p, rec.FromEngine, func(name, msg, fix string) { r.Add(name, health.Fail, msg, fix) })
	}
	// On a cluster on TLS: the version of before must know it too
	// (D414-27), as an upgrade's must.
	if l, ok, _ := LoadCluster(p); ok { // best effort: an unreadable cluster.json is the engine's problem, not the rollback's
		if name, msg, fix := rollbackTLSRefusal(l, rec.FromEngine, time.Now()); name != "" {
			r.Add(name, health.Fail, msg, fix)
		}
	}
	// On a cluster node: never a third version (D234-4).
	if l, ok, _ := LoadCluster(p); ok && !rehearsal { // best effort: an unreadable cluster.json is the engine's problem, not the rollback's
		if c, err := installedClient(p); err == nil {
			if st, _, err := OpenState(ctx, p, c); err == nil {
				vs := ClusterVersions(ctx, c, st)
				st.Close()
				present := map[string]bool{rec.FromEngine: true}
				for _, n := range l.Nodes {
					if v, ok := vs[n.Name]; ok && n.Name != l.This && v.Engine != "" {
						present[v.Engine] = true
					}
				}
				if len(present) > 2 {
					msg := fmt.Sprintf("the rollback would leave three versions in the cluster (%s; this node back on %s); a cluster holds two at most", cluster.EngineVersions(l.Membership, vs, nil), rec.FromEngine)
					fix := "roll the other nodes of the round back first, newest first"
					if doubt := unconfirmedRecords(l, vs, l.This, time.Now()); len(doubt) > 0 {
						msg += "; the count may be stale: " + strings.Join(doubt, "; ")
						fix = "ask again in a minute, once those nodes have reported; if it still counts three versions, " + fix
					}
					r.Add("cluster versions", health.Fail, msg, fix)
				} else {
					r.Add("cluster versions", health.OK, "two versions at most afterwards: "+cluster.EngineVersions(l.Membership, vs, nil), "")
				}
			}
		}
	}
	return r, rec
}

// ArtifactsFor is Artifacts for other versions than the pinned ones,
// without checksums: what a rollback re-fetches.
func ArtifactsFor(arch, clickhouseVersion, vectorVersion string) (clickhouse, vector Artifact, ok bool) {
	clickhouse, vector, ok = Artifacts(arch)
	if !ok {
		return
	}
	clickhouse.SHA512, vector.SHA256 = "", ""
	clickhouse.Name = "clickhouse-common-static-" + clickhouseVersion + "-" + arch + ".tgz"
	clickhouse.URL = "https://github.com/ClickHouse/ClickHouse/releases/download/v" + clickhouseVersion + "-lts/" + clickhouse.Name
	vectorArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
	vector.Name = "vector-" + vectorVersion + "-" + vectorArch + "-unknown-linux-musl.tar.gz"
	vector.URL = "https://github.com/vectordotdev/vector/releases/download/v" + vectorVersion + "/" + vector.Name
	return
}

// confirmFrom reads one answer; anything but y or yes is a no.
func confirmFrom(in io.Reader) bool {
	var ans string
	fmt.Fscanln(in, &ans) // best effort: no answer is a no
	a := strings.ToLower(strings.TrimSpace(ans))
	return a == "y" || a == "yes"
}
