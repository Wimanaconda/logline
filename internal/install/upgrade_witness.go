// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
)

// `logline upgrade` on a witness (docs/decisions/CLUSTER-UPGRADE.md,
// D234-7): a witness runs a Keeper and nothing else, so the upgrade is
// the logline binary (its commands), the pinned ClickHouse when the
// release moved it (the Keeper is in that binary), the units, and the
// Keeper restarted and back in the quorum. It goes first in a cluster
// upgrade, after a check that every other Keeper is in the quorum. No
// backup: a witness holds nothing but the Raft log, which the other
// Keepers hold too. Its version is recorded in Keeper, where a data
// node's engine reads it into the state store for `cluster status`, the
// Cluster page and doctor.

// witnessHost says whether this host is a cluster witness: cluster.json
// names it one, it has a Keeper configuration and no install.json.
func witnessHost(p Paths) (cluster.Local, bool) {
	if p.Installed() {
		return cluster.Local{}, false
	}
	loc, ok, err := LoadCluster(p)
	if err != nil || !ok {
		return cluster.Local{}, false
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleWitness) || !exists(p.KeeperConfig()) {
		return cluster.Local{}, false
	}
	return loc, true
}

// keeperRejoinWithin is how long the restarted Keeper gets to be back in
// the quorum.
const keeperRejoinWithin = 90 * time.Second

// witnessCheck is the compatibility report for a witness: the versions
// it runs against this binary's, and every other Keeper in the quorum,
// since this one restarts.
func witnessCheck(ctx context.Context, p Paths, sys *Sys, loc cluster.Local, version string, force bool) (health.Report, UpgradeRecord) {
	var r health.Report
	self := loc.Self()
	rec := UpgradeRecord{ToEngine: version, ToClickHouse: ClickHouseVersion}
	r.Add("installed", health.OK, fmt.Sprintf("witness %s of cluster %s, Keeper %d: a Keeper alone, no engine", self.Name, loc.Name, self.KeeperID), "")
	if !sys.Rehearsal && os.Geteuid() != 0 {
		r.Add("privileges", health.Fail, "not running as root", "sudo logline upgrade")
	}
	if out, err := sys.Quiet(ctx, p.Engine(), "version"); err == nil {
		rec.FromEngine = strings.TrimSpace(out)
	}
	have := map[string]string{}
	_ = readJSON(p.Versions(), &have) // best effort: a witness without versions.json compares as unknown
	rec.FromClickHouse = have["clickhouse"]
	compareVersions(&r, "engine", rec.FromEngine, version, "run the upgrade with the newer binary, or add --force to go back to this one", force)
	compareVersions(&r, "clickhouse", rec.FromClickHouse, ClickHouseVersion, "a Keeper downgrade can leave its log unreadable; --force goes ahead", force)

	if sys.Rehearsal {
		r.Add("cluster quorum", health.OK, "rehearsal: the other Keepers are not asked", "")
	} else {
		m := loc.Membership
		if km, _, err := ReadKeeperMembership(ctx, sys, p, "127.0.0.1"); err == nil && km.ID == loc.ID && km.Node(loc.This) != nil {
			m = km
		}
		var out []string
		in := 0
		for _, k := range m.Keepers() {
			kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			info, err := ProbeKeeperAt(kctx, p, m.KeeperClientAddr(k))
			cancel()
			switch {
			case k.Name == self.Name:
				if err != nil || !info.InQuorum() {
					r.Add("keeper", health.Warn, "this witness's Keeper is not in the quorum now", "it rejoins after the restart; journalctl -u "+KeeperUnit)
				} else {
					r.Add("keeper", health.OK, fmt.Sprintf("this Keeper is a %s (%s)", info.State, orDash(info.Version)), "")
				}
			case err != nil:
				out = append(out, fmt.Sprintf("keeper %d (%s): not answering: %s", k.KeeperID, k.Name, brief(err)))
			case !info.InQuorum():
				out = append(out, fmt.Sprintf("keeper %d (%s): not in the quorum (%s)", k.KeeperID, k.Name, orDash(info.State)))
			default:
				in++
			}
		}
		if len(out) > 0 {
			r.Add("cluster quorum", health.Fail, strings.Join(out, "; ")+"; this Keeper's restart would leave the quorum short", "every other Keeper must be in the quorum before this one restarts: wait, or fix that node (logline cluster status on a data node)")
		} else {
			r.Add("cluster quorum", health.OK, fmt.Sprintf("the other %d Keeper(s) in the quorum", in), "")
		}
	}
	if exists(p.PreviousEngine()) {
		if prev, err := ReadUpgradeRecord(p); err == nil && prev.Outcome == "running" {
			r.Add("last upgrade", health.Warn, fmt.Sprintf("the upgrade started at %s did not finish (%s); this run replaces its record and its rollback copy", prev.At.Format(time.RFC3339), orDash(prev.Error)), "")
		}
	}
	return r, rec
}

// upgradeWitness moves a witness to this binary's versions, after the
// check passed. The log is open.
func upgradeWitness(ctx context.Context, opt UpgradeOptions, p Paths, sys *Sys, log *Log, loc cluster.Local, rec UpgradeRecord) (err error) {
	self := loc.Self()
	rec.At = opt.now().UTC()
	rec.PreviousBinary = p.PreviousEngine()
	moves := rec.FromClickHouse != ClickHouseVersion
	if !opt.Yes {
		fmt.Fprintf(opt.Out, "\n  Upgrade the witness: engine %s -> %s, ClickHouse (the Keeper) %s -> %s.\n", orDash(rec.FromEngine), rec.ToEngine, orDash(rec.FromClickHouse), rec.ToClickHouse)
		if moves {
			fmt.Fprintf(opt.Out, "  The Keeper restarts and rejoins the quorum; the other Keepers carry it meanwhile.\n  No backup: a witness holds nothing but the Raft log, which the other Keepers hold too.\n")
		} else {
			fmt.Fprintf(opt.Out, "  The Keeper does not move: the logline binary and the units are rewritten.\n")
		}
		fmt.Fprintf(opt.Out, "  Proceed? [y/N] ")
		if !confirmFrom(opt.In) {
			log.Finish(errors.New("cancelled"))
			return errors.New("cancelled")
		}
	}
	defer func() {
		log.Finish(err)
		if err != nil {
			rec.Outcome, rec.Error = "failed", err.Error()
			if werr := writeUpgradeRecord(p, sys, rec); werr != nil {
				log.Warnf("cannot write %s: %v", p.Host(p.UpgradeRecord()), werr)
			}
			log.line("", "")
			log.line("", "upgrade failed: %v", err)
			if exists(rec.PreviousBinary) {
				log.line("", "to go back to %s: sudo logline upgrade --rollback; the log is %s", orDash(rec.FromEngine), p.Host(p.InstallLog()))
			}
		}
	}()

	log.Step("Keeping the engine binary that is replaced")
	if exists(p.Engine()) {
		if err := CopyFile(p.Engine(), rec.PreviousBinary, 0o755); err != nil {
			return fmt.Errorf("keeping %s: %w", p.Host(p.Engine()), err)
		}
		log.Infof("%s -> %s", p.Host(p.Engine()), p.Host(rec.PreviousBinary))
	} else {
		rec.PreviousBinary = ""
		log.Warnf("%s is not there; nothing to keep for a rollback", p.Host(p.Engine()))
	}
	rec.Outcome = "running"
	if err := writeUpgradeRecord(p, sys, rec); err != nil {
		return err
	}

	log.Step("Binaries")
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			if same, _ := sameFile(exe, p.Engine()); !same { // best effort: a destination that is not there is not the same file
				if err := CopyFile(exe, p.Engine(), 0o755); err != nil {
					return err
				}
				log.Infof("copied %s -> %s", exe, p.Host(p.Engine()))
			}
		}
	}
	if moves {
		facts := Gather(ctx, sys)
		arch := facts.Arch
		if sys.Rehearsal && arch != "amd64" && arch != "arm64" {
			arch = "amd64"
		}
		chArt, _, ok := Artifacts(arch)
		if !ok {
			return fmt.Errorf("no ClickHouse build for %s", arch)
		}
		cache := opt.CacheDir
		if cache == "" {
			cache = p.Cache()
		}
		if sys.Rehearsal && !exists(filepath.Join(cache, chArt.Name)) {
			log.Infof("rehearsal: not downloading %s", chArt.Name)
		} else {
			tarball, err := Fetch(ctx, log, chArt, cache)
			if err != nil {
				return err
			}
			if err := ExtractMember(tarball, chArt, p.ClickHouseBinary()); err != nil {
				return err
			}
			log.Infof("installed clickhouse %s at %s (the Keeper is in the same binary)", ClickHouseVersion, p.Host(p.ClickHouseBinary()))
		}
		if err := writeVersions(p, sys, "clickhouse", ClickHouseVersion); err != nil {
			return err
		}
	} else {
		log.Infof("clickhouse %s stays; the Keeper does not move", ClickHouseVersion)
	}

	log.Step("Keeper configuration")
	unitChanged := !sameContent(p.Unit(KeeperUnit), []byte(KeeperUnitFile(p)))
	if unitChanged {
		if err := sys.WriteFile(p.Unit(KeeperUnit), []byte(KeeperUnitFile(p)), 0o644, "", ""); err != nil {
			return err
		}
		log.Infof("rewrote %s", p.Host(p.Unit(KeeperUnit)))
	}
	if written, err := witnessSyncUnits(ctx, p, sys); err != nil {
		return err
	} else if written {
		log.Infof("%s and its timer put in place", WitnessSyncUnit)
	}
	if sys.Rehearsal {
		log.Infof("rehearsal: keeper.xml is left as it is")
	} else if m, _, err := ReadKeeperMembership(ctx, sys, p, "127.0.0.1"); err != nil {
		log.Warnf("the membership copy in Keeper: %v; keeper.xml is left as it is", err)
	} else if changed, err := ApplyWitnessMembership(p, sys, m); err != nil {
		log.Warnf("keeper.xml not brought to the membership in Keeper: %v", err)
	} else if len(changed) > 0 {
		log.Infof("rewritten from the copy in Keeper: %s", strings.Join(changed, ", "))
	} else {
		log.Infof("cluster.json and keeper.xml match the membership in Keeper")
	}

	log.Step("Keeper: restart and rejoin the quorum")
	switch {
	case sys.Rehearsal:
		log.Infof("(rehearsal: nothing is restarted)")
	case !moves && !unitChanged:
		log.Infof("nothing moved: the Keeper keeps running")
	default:
		if err := restartKeeper(ctx, sys, p, log); err != nil {
			return err
		}
	}

	log.Step("Version record")
	v := cluster.NodeVersions{Node: self.Name, Engine: rec.ToEngine, ClickHouse: ClickHouseVersion, Roles: self.Roles, Seen: opt.now().UTC(), Via: "upgrade"}
	recordWitnessVersion(ctx, sys, p, log, v)

	rec.Outcome = "ok"
	if err := writeUpgradeRecord(p, sys, rec); err != nil {
		return err
	}
	fmt.Fprintf(opt.Out, "  Upgraded the witness: engine %s -> %s, ClickHouse %s -> %s.\n", orDash(rec.FromEngine), rec.ToEngine, orDash(rec.FromClickHouse), rec.ToClickHouse)
	fmt.Fprintf(opt.Out, "  Back to %s if need be: sudo logline upgrade --rollback\n\n", orDash(rec.FromEngine))
	return nil
}

// rollbackWitness puts the witness's previous engine binary and, when
// it moved, its previous ClickHouse back, and restarts the Keeper.
func rollbackWitness(ctx context.Context, opt UpgradeOptions, p Paths, sys *Sys, log *Log, loc cluster.Local, rec UpgradeRecord) (err error) {
	self := loc.Self()
	moved := rec.FromClickHouse != "" && rec.FromClickHouse != rec.ToClickHouse
	if !opt.Yes {
		fmt.Fprintf(opt.Out, "\n  Roll back the witness's upgrade of %s: engine %s -> %s, ClickHouse %s -> %s.\n", rec.At.Format(time.RFC3339), rec.ToEngine, orDash(rec.FromEngine), rec.ToClickHouse, orDash(rec.FromClickHouse))
		if moved {
			fmt.Fprintf(opt.Out, "  The Keeper restarts and rejoins the quorum. ")
		}
		fmt.Fprintf(opt.Out, "Proceed? [y/N] ")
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

	log.Step("Previous ClickHouse")
	if !moved {
		log.Infof("clickhouse %s stays", orDash(rec.ToClickHouse))
	} else {
		facts := Gather(ctx, sys)
		arch := facts.Arch
		if sys.Rehearsal && arch != "amd64" && arch != "arm64" {
			arch = "amd64"
		}
		chArt, _, ok := ArtifactsFor(arch, rec.FromClickHouse, VectorVersion)
		if !ok {
			return fmt.Errorf("no artifacts for %s", arch)
		}
		chArt, pinned := withKeptSum(chArt, keptSums(ctx, rec.PreviousBinary))
		if sys.Rehearsal && !exists(filepath.Join(opt.CacheDir, chArt.Name)) {
			log.Infof("rehearsal: not fetching %s", chArt.Name)
		} else {
			if pinned {
				log.Infof("clickhouse %s: checked against the sum %s pins", rec.FromClickHouse, p.Host(rec.PreviousBinary))
			} else {
				log.Warnf("clickhouse %s: %s pins no sum for %s; the download is trusted as fetched", rec.FromClickHouse, p.Host(rec.PreviousBinary), chArt.Name)
			}
			tarball, err := Fetch(ctx, log, chArt, opt.CacheDir)
			if err != nil {
				return fmt.Errorf("clickhouse %s: %w (put %s in %s to roll back offline)", rec.FromClickHouse, err, chArt.Name, p.Host(opt.CacheDir))
			}
			if err := ExtractMember(tarball, chArt, p.ClickHouseBinary()); err != nil {
				return err
			}
			log.Infof("clickhouse %s back at %s", rec.FromClickHouse, p.Host(p.ClickHouseBinary()))
		}
		if err := writeVersions(p, sys, "clickhouse", rec.FromClickHouse); err != nil {
			return err
		}
	}

	log.Step("Previous engine binary")
	if err := CopyFile(rec.PreviousBinary, p.Engine(), 0o755); err != nil {
		return fmt.Errorf("putting %s back: %w", p.Host(p.Engine()), err)
	}
	log.Infof("%s -> %s", p.Host(rec.PreviousBinary), p.Host(p.Engine()))

	log.Step("Keeper: restart and rejoin the quorum")
	switch {
	case sys.Rehearsal:
		log.Infof("(rehearsal: nothing is restarted)")
	case !moved:
		log.Infof("nothing moved: the Keeper keeps running")
	default:
		if err := restartKeeper(ctx, sys, p, log); err != nil {
			return err
		}
	}

	log.Step("Version record")
	v := cluster.NodeVersions{Node: self.Name, Engine: rec.FromEngine, ClickHouse: rec.FromClickHouse, Roles: self.Roles, Seen: time.Now().UTC(), Via: "upgrade"}
	if rec.FromEngine == "" {
		log.Infof("the previous engine's version is not known; the record is left as it is")
	} else {
		recordWitnessVersion(ctx, sys, p, log, v)
	}

	rec.Outcome = "rolled-back"
	if err := writeUpgradeRecord(p, sys, rec); err != nil {
		return err
	}
	fmt.Fprintf(opt.Out, "\n  Rolled the witness back to engine %s, ClickHouse %s.\n\n", orDash(rec.FromEngine), orDash(rec.FromClickHouse))
	return nil
}

// restartKeeper restarts the witness's Keeper and waits for it to be back
// in the quorum.
func restartKeeper(ctx context.Context, sys *Sys, p Paths, log *Log) error {
	if err := sys.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := sys.Systemctl(ctx, "restart", KeeperUnit); err != nil {
		return fmt.Errorf("%w\n    journalctl -u %s -n 50 shows why", err, KeeperUnit)
	}
	start := time.Now()
	deadline := start.Add(keeperRejoinWithin)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(cluster.KeeperPort))
	if loc, ok, err := LoadCluster(p); err == nil && ok && loc.TLSClients() {
		addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(cluster.KeeperSecurePort))
	}
	for {
		kctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		info, err := ProbeKeeperAt(kctx, p, addr)
		cancel()
		if err == nil && info.InQuorum() {
			log.Infof("the Keeper is back as a %s after %s", info.State, time.Since(start).Round(time.Second))
			return nil
		}
		if !sys.UnitActive(ctx, KeeperUnit) {
			return fmt.Errorf("%s stopped\n    journalctl -u %s -n 50 and %s show why", KeeperUnit, KeeperUnit, p.Host(p.KeeperLogs()))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Keeper did not rejoin the quorum within %s (journalctl -u %s)", keeperRejoinWithin, KeeperUnit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// recordWitnessVersion writes the witness's record into its Keeper; a
// failure is said, not fatal (the status shows the witness unrecorded).
func recordWitnessVersion(ctx context.Context, sys *Sys, p Paths, log *Log, v cluster.NodeVersions) {
	if sys.Rehearsal {
		log.Infof("(rehearsal: not written to Keeper)")
		return
	}
	kctx, cancel := context.WithTimeout(ctx, keeperWriteTimeout)
	defer cancel()
	if err := WriteKeeperNodeRecord(kctx, sys, p, "127.0.0.1", v); err != nil {
		log.Warnf("not recorded in Keeper: %v; cluster status on a data node shows this witness without a version", err)
		return
	}
	log.Infof("engine %s, ClickHouse %s recorded at %s/%s; the data nodes' engines copy it into the cluster's store within a minute", v.Engine, v.ClickHouse, KeeperNodesPath, v.Node)
}

// RecordWitnessSelf is the witness's minute timer keeping its version
// record in Keeper (#330): written when there is none, when it names
// another engine, or every five minutes so it never reads as stale. A
// witness that joined on 1.4.0 so has a record before its first
// upgrade, which the Cluster page reads to know it takes requests. It
// says whether it wrote.
func RecordWitnessSelf(ctx context.Context, p Paths, sys *Sys, loc cluster.Local, version string) (bool, error) {
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleWitness) || sys.Rehearsal {
		return false, nil
	}
	out, err := keeperClient(ctx, sys, p, "127.0.0.1", "get "+KeeperNodesPath+"/"+self.Name)
	var have cluster.NodeVersions
	cert := WitnessCertState(p)
	if err == nil && json.Unmarshal([]byte(strings.TrimSpace(out)), &have) == nil && have.Engine == version && have.TLSClient == cert && time.Since(have.Seen) < 5*time.Minute {
		return false, nil
	}
	versions := map[string]string{}
	_ = readJSON(p.Versions(), &versions) // best effort: an unknown ClickHouse is recorded as none
	v := cluster.NodeVersions{Node: self.Name, Engine: version, ClickHouse: versions["clickhouse"], Roles: self.Roles, Seen: time.Now().UTC(), Via: "witness-sync", TLSClient: cert}
	kctx, cancel := context.WithTimeout(ctx, keeperWriteTimeout)
	defer cancel()
	return true, WriteKeeperNodeRecord(kctx, sys, p, "127.0.0.1", v)
}

// WriteKeeperNodeRecord puts a node's version record in the Keeper at
// host, at KeeperNodesPath/<node>.
func WriteKeeperNodeRecord(ctx context.Context, sys *Sys, p Paths, host string, v cluster.NodeVersions) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return keeperSet(ctx, sys, p, host, KeeperNodesPath+"/"+v.Node, string(data))
}

// writeVersions sets one component's version in versions.json.
func writeVersions(p Paths, sys *Sys, component, version string) error {
	have := map[string]string{}
	_ = readJSON(p.Versions(), &have) // best effort: a missing file starts empty
	have[component] = version
	data, _ := json.MarshalIndent(have, "", "  ") // cannot fail: a map of strings
	return sys.WriteFile(p.Versions(), data, 0o644, "", "")
}
