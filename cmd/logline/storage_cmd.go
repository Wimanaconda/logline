// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/s3"
)

// storageCmd grows the datastore without losing it: disks added to and
// retired from ClickHouse's storage policy, parts moved between them
// (docs/INSTALL.md, "Growing the disk"), and a cold tier for the events
// past the hot window ("A cold tier").
func storageCmd(args []string) (err error) {
	if len(args) == 0 {
		return usageErr("storage needs a subcommand: list, add-disk, rebalance, remove-disk, use-policy, add-tier, remove-tier, guard")
	}
	if args[0] == "guard" {
		return storageGuardCmd(args[1:])
	}
	fs := flag.NewFlagSet("storage "+args[0], flag.ContinueOnError)
	root := fs.String("root", "/", "install root (a rehearsal writes the files and runs nothing)")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	data := fs.String("data", defaultDataDir(), "the engine's data directory, where the retention policy and its hot window live")
	force := fs.Bool("force", false, "add-disk, add-tier path: allow a path on the same filesystem as ClickHouse's data")
	noRebalance := fs.Bool("no-rebalance", false, "add-disk: leave the existing parts where they are")
	maxGiB := fs.Float64("max-gib", 0, "rebalance: stop after moving this many GiB (0: until balanced)")
	spread := fs.Float64("spread", 10, "rebalance: how far apart, in percent used, the disks may stay")
	bucket := fs.String("bucket", "", "add-tier s3: the bucket")
	prefix := fs.String("prefix", "", "add-tier s3: a key prefix inside the bucket")
	endpoint := fs.String("endpoint", "", "add-tier s3: the store's URL, scheme and host; left out, AWS in --region")
	region := fs.String("region", "", "add-tier s3: the signing region (us-east-1 when left out)")
	accessKey := fs.String("access-key", "", "add-tier s3: the access key")
	secretFile := fs.String("secret-key-file", "", "add-tier s3: a file holding the secret key; otherwise LOGLINE_S3_SECRET_KEY")
	cacheGiB := fs.Float64("cache-gib", 0, "add-tier s3: the local cache in front of the bucket (0: a tenth of the data filesystem, 1 to 64 GiB)")
	noTest := fs.Bool("no-test", false, "add-tier s3: configure the bucket without writing a probe object first")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	p := install.Paths{Root: *root}
	sys := &install.Sys{Log: stepLog(), Rehearsal: *root != "/"}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	if args[0] != "list" {
		// The commands that change the host log their phases to
		// install.log like the installer does.
		sys.Log.Open(p.InstallLog(), "storage "+args[0])
		defer func() { sys.Log.Finish(err) }()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ops := &install.StorageOps{P: p, Sys: sys, Client: client, DB: *db, Key: install.MasterKey(p), Log: func(f string, a ...any) { fmt.Printf(f+"\n", a...) }}
	// The retention reconciler, for the hot window's move clause: a tier
	// added or retired changes the events table's TTL at once.
	reconciler := func() (*retention.Store, *retention.Reconciler, error) {
		store, err := openRetention(*data)
		if err != nil {
			return nil, nil, fmt.Errorf("retention policy: %w", err)
		}
		rec := retention.New(store, client, *db, slog.New(slog.NewTextHandler(io.Discard, nil)))
		rec.ColdVolume = func() string { return install.ColdVolume(p) }
		return store, rec, nil
	}
	report := func(m install.Move) {
		fmt.Printf("  moved %s (%s) from %s to %s\n", m.Part, install.Human(m.Bytes), m.From, m.To)
	}
	arg := func() string {
		if len(pos) > 0 {
			return pos[0]
		}
		return ""
	}
	switch args[0] {
	case "list":
		s, err := install.ReadStorage(ctx, client, *db)
		if err != nil {
			return err
		}
		fmt.Printf("events table policy: %s\n", s.Policy)
		st, stErr := install.LoadStorage(p)
		if stErr == nil && (len(st.Disks) > 0 || len(st.Tiers) > 0) && s.Policy != install.StoragePolicy {
			fmt.Printf("%d disks and %d tiers are added but the table is not on the %s policy, so they take no parts: `logline storage use-policy` moves it\n", len(st.Disks), len(st.Tiers), install.StoragePolicy)
		}
		fmt.Printf("%-10s %-10s %-34s %10s %10s %7s %10s\n", "DISK", "VOLUME", "PATH", "FREE", "TOTAL", "PARTS", "EVENTS")
		for _, d := range s.Disks {
			name := d.Name
			if d.Retired {
				name += " (retired)"
			}
			free, total := install.Human(d.Free), install.Human(d.Total)
			if d.Unbounded {
				free, total = "-", "no bound"
			}
			fmt.Printf("%-10s %-10s %-34s %10s %10s %7d %10s\n", name, d.Volume, d.Path, free, total, d.Parts, install.Human(d.Bytes))
		}
		if s.Moves > 0 {
			fmt.Printf("%d moves running\n", s.Moves)
		}
		var tier *install.StorageTier
		if stErr == nil {
			tier = st.ColdTier()
			for _, ts := range install.TierStatuses(st, s) {
				state := "takes events past the hot window"
				if ts.Retired {
					state = "retired; takes nothing"
				}
				known := ""
				if !ts.Known {
					known = "; ClickHouse does not know its disk (doctor says more)"
				}
				fmt.Printf("cold tier %s (%s): %s, holding %d parts, %s of events%s\n", ts.Name, ts.Location, state, ts.Parts, install.Human(ts.Bytes), known)
			}
		}
		if s.Daily == 0 {
			fmt.Println("not a full day of events yet to forecast from")
			return nil
		}
		hot := 0
		if tier != nil {
			if pol, _, err := retention.ReadDir(p.EngineData()); err == nil {
				hot = pol.EffectiveHot()
			}
		}
		if tier == nil || hot == 0 {
			fmt.Printf("growing %s a day; full in %.0f days at that rate (%s free for events, %s of it on the data filesystem shared with logs, Vector's buffer and backups)\n", install.Human(s.Daily), s.DaysLeft, install.Human(s.Free), install.Human(s.Shared))
			if tier != nil {
				fmt.Printf("the cold tier takes nothing while no hot window moves events there: logline retention set default --hot DAYS\n")
			}
			return nil
		}
		fit := install.HotWindowFitOf(s, hot)
		fmt.Printf("growing %s a day; the hot window of %d days takes about %s of the %s the host's disks have for events (%.0f%%); older events go to the cold tier %s\n",
			install.Human(s.Daily), hot, install.Human(fit.Need), install.Human(fit.Local), fit.Share(), tier.Name)
		return nil
	case "add-disk":
		if arg() == "" {
			return errors.New("usage: logline storage add-disk <mounted path> [--force] [--no-rebalance]")
		}
		d, err := ops.AddDisk(ctx, arg(), *force)
		if err != nil {
			return err
		}
		fmt.Printf("added %s at %s; new parts go to the disk with the most free space\n", d.Name, d.Dir())
		if *noRebalance || sys.Rehearsal {
			return nil
		}
		fmt.Println("moving old parts to even the disks out (Ctrl-C stops it; `logline storage rebalance` resumes)")
		moves, err := ops.Move(ctx, install.MoveOptions{Spread: *spread}, report)
		fmt.Printf("%d parts moved\n", len(moves))
		return err
	case "rebalance":
		moves, err := ops.Move(ctx, install.MoveOptions{Spread: *spread, MaxBytes: int64(*maxGiB * (1 << 30))}, report)
		fmt.Printf("%d parts moved\n", len(moves))
		return err
	case "remove-disk":
		if arg() == "" {
			return errors.New("usage: logline storage remove-disk <disk name>   (logline storage list shows them)")
		}
		if err := ops.RetireDisk(ctx, arg(), report); err != nil {
			return err
		}
		fmt.Printf("%s holds nothing and takes nothing new. ClickHouse keeps it in its configuration (it never lets a disk leave a table's policy); the volume may be unmounted.\n", arg())
		return nil
	case "use-policy":
		// The last step of add-disk and add-tier, for when it failed there.
		if err := ops.UsePolicy(ctx); err != nil {
			return err
		}
		fmt.Printf("the events table is on the %s policy\n", install.StoragePolicy)
		return nil
	case "add-tier":
		spec := install.TierSpec{Kind: arg(), Force: *force, NoProbe: *noTest, CacheBytes: int64(*cacheGiB * (1 << 30))}
		switch spec.Kind {
		case install.TierPath:
			if len(pos) < 2 {
				return errors.New("usage: logline storage add-tier path <mounted path> [--force]")
			}
			spec.Path = pos[1]
		case install.TierS3:
			if *bucket == "" {
				return errors.New("usage: logline storage add-tier s3 --bucket B [--prefix P] [--endpoint URL] [--region R] --access-key K, the secret key in LOGLINE_S3_SECRET_KEY or --secret-key-file")
			}
			secret, err := secretValue("LOGLINE_S3_SECRET_KEY", *secretFile)
			if err != nil {
				return err
			}
			if secret == "" {
				return fmt.Errorf("the secret key: set LOGLINE_S3_SECRET_KEY in the environment or give --secret-key-file; it is not taken on the command line")
			}
			spec.S3 = &s3.Config{Endpoint: *endpoint, Region: *region, Bucket: *bucket, Prefix: *prefix, AccessKey: *accessKey, SecretKey: secret}
		default:
			return usageErr("usage: logline storage add-tier s3 --bucket B ... | add-tier path <mounted path>")
		}
		t, err := ops.AddTier(ctx, spec)
		if err != nil {
			return err
		}
		fmt.Printf("added the cold tier %s: %s\n", t.Name, t.Location())
		if sys.Rehearsal {
			return nil
		}
		store, rec, err := reconciler()
		if err != nil {
			return err
		}
		pol, err := store.Policy()
		if err != nil {
			return err
		}
		if !pol.Moves() && pol.HotDays == 0 && len(pol.Hot) == 0 {
			s, _ := install.ReadStorage(ctx, client, *db) // best effort: no status means the seven-day default
			days := install.SuggestHotDays(s, pol.DefaultDays)
			if _, err := store.SetHot(retention.Default, days); err != nil {
				return err
			}
			commitConfig(*data, "retention.update", retention.Default)
			fmt.Printf("hot window: %d days on the host's own disks before events move to the tier (from the disks' size and the daily rate; logline retention set default --hot DAYS changes it)\n", days)
		}
		return applyRetention(ctx, rec)
	case "remove-tier":
		if arg() == "" {
			return errors.New("usage: logline storage remove-tier <tier name>   (logline storage list shows them)")
		}
		t, err := ops.RetireTier(ctx, arg())
		if err != nil {
			return err
		}
		if sys.Rehearsal {
			return nil
		}
		// The move clause comes off the table before the parts come back,
		// or the next TTL pass would send them out again.
		_, rec, err := reconciler()
		if err != nil {
			return err
		}
		if err := applyRetention(ctx, rec); err != nil {
			return err
		}
		fmt.Printf("moving the parts on %s back to the host's own disks (Ctrl-C stops it; remove-tier again resumes)\n", t.Name)
		moves, err := ops.MoveOffTier(ctx, t.Name, report)
		fmt.Printf("%d parts moved\n", len(moves))
		if err != nil {
			return err
		}
		left, err := ops.DiskLeft(ctx, t.Name)
		if err != nil {
			return err
		}
		if !left.Empty() {
			return fmt.Errorf("tier %s is retired but not yet empty: %d active parts, %d outdated parts (ClickHouse removes those a few minutes after a move), %d moves on their way to it; run remove-tier again in a few minutes", t.Name, left.Active, left.Outdated, left.Moving)
		}
		fmt.Printf("%s holds nothing and takes nothing new. ClickHouse keeps it in its configuration (it never lets a volume leave a table's policy); the next tier gets the next name.\n", t.Name)
		if t.Kind == install.TierPath {
			fmt.Printf("the volume at %s may be unmounted; leave an empty %s in its place, as for a retired disk\n", t.Path, t.Dir())
		}
		return nil
	}
	return usageErr("unknown storage subcommand %q", args[0])
}
