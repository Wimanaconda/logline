// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"os"
	"path/filepath"
)

// Uninstall stops and removes the services and binaries. Configuration
// (the CA, passwords) and data stay unless purge is set, so a reinstall
// picks them up again.
func Uninstall(ctx context.Context, p Paths, sys *Sys, purge bool) error {
	log := sys.Log
	if loc, ok, err := LoadCluster(p); err == nil && ok {
		// The membership is the cluster's, in the shared store: a node
		// uninstalled without `cluster remove` stays in it, and its shard
		// and the Keepers keep waiting for it (docs/CLUSTER.md).
		log.Warnf("this host is node %s of cluster %s (%s) by its %s; if it was not removed, `sudo logline cluster remove %s` on another node takes it out of the membership", loc.This, loc.Name, loc.ID, p.Host(p.ClusterState()), loc.This)
	}
	log.Step("Stopping services")
	// A unit that will not stop is said and the rest goes on: its files
	// are removed below, and systemd forgets it on the daemon-reload. A
	// witness's Keeper and its sync timer go too.
	for _, u := range []string{BackupTimer, BackupUnit, WitnessSyncTimer, WitnessSyncUnit, KeeperUnit} {
		if sys.UnitExists(ctx, u) {
			if err := sys.Systemctl(ctx, "disable", "--now", u); err != nil {
				log.Warnf("stopping %s: %v", u, err)
			}
		}
	}
	for j := len(Units) - 1; j >= 0; j-- {
		u := Units[j]
		if sys.UnitExists(ctx, u) {
			if err := sys.Systemctl(ctx, "disable", "--now", u); err != nil {
				log.Warnf("stopping %s: %v", u, err)
			}
		}
	}
	log.Step("Removing units and binaries")
	for _, u := range append(append([]string{}, Units...), BackupUnit, BackupTimer, WitnessSyncTimer, WitnessSyncUnit, KeeperUnit) {
		remove(log, p.Unit(u))
	}
	// The drop-ins `logline storage add-disk` and `logline cluster init`
	// write for ClickHouse's unit.
	removeAll(log, filepath.Dir(p.ClickHouseDisksDropIn()))
	// The one `logline backup target set` writes for the nightly backup.
	removeAll(log, filepath.Dir(p.BackupTargetDropIn()))
	if !sys.Rehearsal {
		if err := sys.Systemctl(ctx, "daemon-reload"); err != nil {
			log.Warnf("systemd may still list the removed units: %v", err)
		}
	}
	removeAll(log, p.OptBin())
	removeAll(log, p.j("opt", "logline"))
	remove(log, p.Engine())
	removeAll(log, p.Cache())
	if !purge {
		log.Infof("kept %s, %s (with the backups) and %s; `logline uninstall --purge` removes them", p.Host(p.Etc()), p.Host(p.Data()), p.Host(p.Logs()))
		return nil
	}
	log.Step("Purging configuration, data and logs")
	// The parts on disks `logline storage add-disk` added are ClickHouse's
	// data too: their clickhouse directories go, the volumes stay.
	if st, err := LoadStorage(p); err == nil {
		for _, d := range st.Disks {
			removeAll(log, p.On(d.Dir()))
		}
		for _, t := range st.Tiers {
			if t.Kind == TierPath {
				removeAll(log, p.On(t.Dir()))
			}
		}
	}
	removeAll(log, p.Etc())
	removeAll(log, p.Data())
	removeAll(log, p.Logs())
	if !sys.Rehearsal {
		for _, u := range []string{EngineUser, VectorUser, ClickHouseUser} {
			if _, err := sys.Run(ctx, "userdel", u); err != nil {
				log.Warnf("user %s was not removed: %v", u, err)
			}
		}
	}
	return nil
}

func remove(log *Log, path string) {
	if !exists(path) {
		return
	}
	log.Infof("remove %s", path)
	if err := os.Remove(path); err != nil {
		log.Warnf("not removed: %v", err)
	}
}

func removeAll(log *Log, path string) {
	if !exists(path) {
		return
	}
	log.Infof("remove %s", path)
	if err := os.RemoveAll(path); err != nil {
		log.Warnf("not removed: %v", err)
	}
}
