// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// Growing the datastore without losing it (#28). A volume mounted on the
// host joins ClickHouse as another disk of one JBOD volume; new parts land
// on the disk with the most free space and old parts are moved over with
// ALTER TABLE ... MOVE PART. ClickHouse never lets a disk leave a table's
// storage policy once it is in, so a disk is removed by retiring it:
// nothing new is written there (its keep_free_space_bytes is larger than
// any disk), its parts are moved off, and its entry stays in the
// configuration with an empty directory.
//
// Three ClickHouse rules shape this, all checked against 26.8:
//   - A table can move from the default policy only to one that has a
//     volume named "default" holding the default disk, so the policy has
//     exactly that one volume.
//   - A policy can never lose a volume or a disk on a reload.
//   - Disks and policies can be added on a reload, but ClickHouse's unit
//     sees the new path only after a restart (ProtectSystem=strict and
//     ReadWritePaths), so adding a disk restarts ClickHouse once.

// StoragePolicy is the policy the events table moves to on the first
// added disk.
const StoragePolicy = "logline"

// retiredKeepFree makes a disk look full to ClickHouse: 1 EiB.
const retiredKeepFree = int64(1) << 60

// StorageDisk is one disk Logline added.
type StorageDisk struct {
	Name    string `json:"name"`
	Path    string `json:"path"` // the mount point given; ClickHouse uses Path/clickhouse/
	Retired bool   `json:"retired,omitempty"`
	// Forced records that the disk was added with --force on the same
	// filesystem as ClickHouse's data, so doctor does not expect a mount.
	Forced bool      `json:"forced,omitempty"`
	Added  time.Time `json:"added"`
}

// Dir is the directory ClickHouse keeps the disk's parts in.
func (d StorageDisk) Dir() string { return filepath.Join(d.Path, "clickhouse") }

// Storage is /etc/logline/storage.json: the disks added, in order, and
// the cold tiers (tier.go), the active one last.
type Storage struct {
	Disks []StorageDisk `json:"disks"`
	Tiers []StorageTier `json:"tiers,omitempty"`
}

// StorageState is where the added disks are recorded.
func (p Paths) StorageState() string { return filepath.Join(p.Etc(), "storage.json") }

// ClickHouseStorageConfig is the config.d file ClickHouse merges into its
// config.xml; re-running the installer rewrites config.xml, not this.
func (p Paths) ClickHouseStorageConfig() string {
	return filepath.Join(p.ClickHouseEtc(), "config.d", "storage.xml")
}

// ClickHouseDisksDropIn widens ClickHouse's unit to the added disks.
func (p Paths) ClickHouseDisksDropIn() string {
	return filepath.Join(p.Units(), ClickHouseUnit+".d", "disks.conf")
}

// On places a path the operator gave (a host path) under the install
// root: itself on a real install, inside the rehearsal root otherwise. A
// rehearsal on Windows gets the path with a drive letter the root already
// has, so the volume is dropped.
func (p Paths) On(path string) string {
	return p.j(strings.TrimPrefix(path, filepath.VolumeName(path)))
}

// LoadStorage reads the state; a missing file is no added disks.
func LoadStorage(p Paths) (Storage, error) {
	var st Storage
	b, err := os.ReadFile(p.StorageState())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

// StorageXML renders the ClickHouse storage configuration for the added
// disks and tiers: each disk, retired ones with a keep_free_space_bytes
// no disk has, each tier's disks, and the logline policy with one volume
// named default holding the default disk and every added one, then a
// volume per tier (tier.go). A tier's secret key is expected in the
// clear: ClickHouse signs with it.
func StorageXML(p Paths, st Storage) string {
	var b strings.Builder
	b.WriteString("<!-- Written by `logline storage`. Do not edit: disks and tiers are added and retired with it. -->\n")
	b.WriteString("<clickhouse>\n    <storage_configuration>\n        <disks>\n")
	for _, d := range st.Disks {
		fmt.Fprintf(&b, "            <%s>\n                <type>local</type>\n                <path>%s/</path>\n", d.Name, p.Host(p.On(d.Dir())))
		if d.Retired {
			fmt.Fprintf(&b, "                <keep_free_space_bytes>%d</keep_free_space_bytes>\n", retiredKeepFree)
		}
		fmt.Fprintf(&b, "            </%s>\n", d.Name)
	}
	for _, t := range st.Tiers {
		b.WriteString(tierDisksXML(p, t))
	}
	b.WriteString("        </disks>\n        <policies>\n")
	fmt.Fprintf(&b, "            <%s>\n                <volumes>\n                    <default>\n                        <disk>default</disk>\n", StoragePolicy)
	for _, d := range st.Disks {
		fmt.Fprintf(&b, "                        <disk>%s</disk>\n", d.Name)
	}
	b.WriteString("                        <load_balancing>least_used</load_balancing>\n                    </default>\n")
	for _, t := range st.Tiers {
		b.WriteString(tierVolumeXML(t))
	}
	b.WriteString("                </volumes>\n")
	fmt.Fprintf(&b, "            </%s>\n        </policies>\n    </storage_configuration>\n</clickhouse>\n", StoragePolicy)
	return b.String()
}

// DisksDropIn renders the unit drop-in that lets ClickHouse write to the
// added disks. Each path is prefixed with "-": systemd then skips one
// that is missing instead of failing the unit's namespace setup, so
// ClickHouse still starts when a retired disk is unmounted, and when a
// volume fails to mount at boot the failure is ClickHouse's own, in its
// log, rather than systemd's. The disks check in doctor reports the
// missing directory either way.
func DisksDropIn(p Paths, st Storage) string {
	var b strings.Builder
	b.WriteString("# Written by `logline storage`: the disks ClickHouse may write to besides its data directory.\n[Service]\n")
	for _, d := range st.Disks {
		fmt.Fprintf(&b, "ReadWritePaths=-%s\n", p.Host(p.On(d.Dir())))
	}
	for _, t := range st.Tiers {
		if t.Kind == TierPath {
			fmt.Fprintf(&b, "ReadWritePaths=-%s\n", p.Host(p.On(t.Dir())))
		}
	}
	return b.String()
}

// StorageOps runs the storage commands on an installed host, as root.
type StorageOps struct {
	P      Paths
	Sys    *Sys
	Client *ch.Client // the engine's ClickHouse account
	DB     string
	// Key is the master key, for a tier's secret key; nil keeps it in
	// the clear (a development checkout).
	Key secrets.Key
	Log func(format string, args ...any)
	// Restart restarts ClickHouse and waits for it; nil uses systemctl. A
	// rehearsal stops after writing the files unless one is given (tests).
	Restart func(ctx context.Context) error
	// egressChanged says the last write changed ClickHouse's outbound
	// files, whose CA file ClickHouse reads at start only.
	egressChanged bool
}

func (o *StorageOps) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

// phase marks a phase in install.log when the ops have one open.
func (o *StorageOps) phase(name string) {
	if o.Sys != nil && o.Sys.Log != nil {
		o.Sys.Log.Phase(name)
	}
}

func (o *StorageOps) write(st Storage) error {
	if err := o.Sys.Dir(filepath.Dir(o.P.ClickHouseStorageConfig()), 0o750, "", ClickHouseUser); err != nil {
		return err
	}
	opened, err := o.clear(st)
	if err != nil {
		return err
	}
	if err := o.Sys.WriteFile(o.P.ClickHouseStorageConfig(), []byte(StorageXML(o.P, opened)), 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	if err := o.Sys.Dir(filepath.Dir(o.P.ClickHouseDisksDropIn()), 0o755, "", ""); err != nil {
		return err
	}
	if err := o.Sys.WriteFile(o.P.ClickHouseDisksDropIn(), []byte(DisksDropIn(o.P, st)), 0o644, "", ""); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ") // cannot fail: Storage is plain data
	if err := o.Sys.WriteFile(o.P.StorageState(), append(b, '\n'), 0o644, "", ""); err != nil {
		return err
	}
	// A tier in a bucket is ClickHouse's own outbound call: the proxy and
	// the CA file follow the outbound setting (clickhouse_egress.go). The
	// restart that follows takes them up.
	changed, err := writeClickHouseEgressFor(o.P, o.Sys)
	if err != nil {
		o.logf("warning: ClickHouse's outbound configuration was not written: %v (sudo logline egress clickhouse apply writes it)", err)
	}
	o.egressChanged = changed
	return nil
}

// savedFile is one of the files write rewrites, as it was before, so a
// failed add puts it back.
type savedFile struct {
	path    string
	data    []byte
	mode    os.FileMode
	group   string
	existed bool
}

// save reads the three files write rewrites.
func (o *StorageOps) save() ([]savedFile, error) {
	return saveFiles([]savedFile{
		{path: o.P.ClickHouseStorageConfig(), mode: 0o640, group: ClickHouseUser},
		{path: o.P.ClickHouseDisksDropIn(), mode: 0o644},
		{path: o.P.StorageState(), mode: 0o644},
		{path: o.P.ClickHouseEgressConfig(), mode: 0o640, group: ClickHouseUser},
		{path: o.P.ClickHouseEgressCA(), mode: 0o640, group: ClickHouseUser},
		{path: o.P.ClickHouseEgressStamp(), mode: 0o644},
	})
}

// restore puts the saved files back, removing those that did not exist.
func (o *StorageOps) restore(files []savedFile) error {
	return restoreFiles(o.Sys, files)
}

// saveFiles reads files a change rewrites (their paths, modes and
// groups given), so a failed change puts them back.
func saveFiles(files []savedFile) ([]savedFile, error) {
	for i := range files {
		b, err := os.ReadFile(files[i].path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[i].data, files[i].existed = b, true
	}
	return files, nil
}

// restoreFiles puts saved files back, removing those that did not exist.
func restoreFiles(sys *Sys, files []savedFile) error {
	for _, f := range files {
		if !f.existed {
			if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := sys.WriteFile(f.path, f.data, f.mode, "", f.group); err != nil {
			return err
		}
	}
	return nil
}

func (o *StorageOps) restart(ctx context.Context) error {
	if o.Restart != nil {
		return o.Restart(ctx)
	}
	if err := o.Sys.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := o.Sys.Systemctl(ctx, "restart", ClickHouseUnit); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		if _, err := o.Client.Ping(ctx); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("ClickHouse did not come back within two minutes; see journalctl -u " + ClickHouseUnit)
		}
		time.Sleep(time.Second)
	}
}

// overlap says why a path cannot become a disk: it is, contains or lies
// inside ClickHouse's data directory or a disk already added, under any
// of its names. Paths are compared with symlinks resolved and, where
// both exist, by device and inode, which also catches a bind mount.
func (o *StorageOps) overlap(abs string, st Storage) error {
	on := o.P.On(abs)
	r := resolved(on)
	// check compares with a path under the install root.
	check := func(on2, same, other string) error {
		r2 := resolved(on2)
		switch {
		case r == r2 || sameDir(on, on2):
			return fmt.Errorf("%s is %s", abs, same)
		case within(r, r2):
			return fmt.Errorf("%s is inside %s", abs, other)
		case within(r2, r):
			return fmt.Errorf("%s contains %s", abs, other)
		}
		return nil
	}
	data := o.P.ClickHouseData()
	if err := check(data, "ClickHouse's data directory", fmt.Sprintf("ClickHouse's data directory (%s)", o.P.Host(data))); err != nil {
		return err
	}
	for _, d := range st.Disks {
		if err := check(o.P.On(d.Path), "already disk "+d.Name, fmt.Sprintf("disk %s (%s)", d.Name, d.Path)); err != nil {
			return err
		}
	}
	for _, t := range st.Tiers {
		if t.Kind == TierPath {
			if err := check(o.P.On(t.Path), "already tier "+t.Name, fmt.Sprintf("tier %s (%s)", t.Name, t.Path)); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolved returns a path with its symlinks resolved, as far as it
// exists.
func resolved(path string) string {
	ex := nearestExisting(path)
	r, err := filepath.EvalSymlinks(ex)
	if err != nil {
		return filepath.Clean(path)
	}
	rel, err := filepath.Rel(ex, path)
	if err != nil || rel == "." {
		return r
	}
	return filepath.Join(r, rel)
}

// within reports whether path is dir or inside it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

// sameDir reports whether two existing paths are the same directory, by
// device and inode.
func sameDir(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// AddDisk adds a mounted volume as a ClickHouse disk. The path must be an
// empty-enough directory on a filesystem of its own (force allows the same
// filesystem as ClickHouse's data, which gains nothing but tests the
// steps). The first disk moves the events table to the logline policy.
func (o *StorageOps) AddDisk(ctx context.Context, path string, force bool) (StorageDisk, error) {
	o.phase("Checking " + path)
	st, err := LoadStorage(o.P)
	if err != nil {
		return StorageDisk{}, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return StorageDisk{}, err
	}
	fi, err := os.Stat(o.P.On(abs))
	if err != nil {
		return StorageDisk{}, fmt.Errorf("%s: %w (mount the volume first)", abs, err)
	}
	if !fi.IsDir() {
		return StorageDisk{}, fmt.Errorf("%s is not a directory", abs)
	}
	if err := o.overlap(abs, st); err != nil {
		return StorageDisk{}, err
	}
	data := o.P.ClickHouseData()
	d := StorageDisk{Name: fmt.Sprintf("data%d", len(st.Disks)+2), Path: abs, Added: time.Now().UTC().Truncate(time.Second)}
	if !o.Sys.Rehearsal {
		dev, err1 := DeviceOf(o.P.On(abs))
		dataDev, err2 := DeviceOf(nearestExisting(data))
		if err1 == nil && err2 == nil && dev == dataDev {
			if !force {
				return StorageDisk{}, fmt.Errorf("%s is on the same filesystem as ClickHouse's data (%s), so it adds no space; mount the new volume there first (--force to add it anyway)", abs, data)
			}
			d.Forced = true
		}
	}
	o.phase("Writing the storage configuration")
	if err := o.Sys.Dir(o.P.On(d.Dir()), 0o750, ClickHouseUser, ClickHouseUser); err != nil {
		return StorageDisk{}, err
	}
	saved, err := o.save()
	if err != nil {
		return StorageDisk{}, err
	}
	st.Disks = append(st.Disks, d)
	if err := o.write(st); err != nil {
		return StorageDisk{}, err
	}
	o.logf("restarting ClickHouse so it may write to %s", d.Dir())
	if o.Sys.Rehearsal && o.Restart == nil {
		return d, nil
	}
	o.phase("Restarting ClickHouse with the disk")
	// The files are committed; if ClickHouse does not come back with the
	// disk, the previous configuration goes back and ClickHouse restarts
	// on it. The directory stays: it is empty and on the operator's volume.
	if err := o.activate(ctx, d); err != nil {
		o.logf("%v; putting the previous configuration back", err)
		if rerr := o.restore(saved); rerr != nil {
			return StorageDisk{}, fmt.Errorf("%v; and the previous configuration could not be put back: %v (restore %s, %s and %s by hand, then restart %s)", err, rerr,
				o.P.Host(o.P.ClickHouseStorageConfig()), o.P.Host(o.P.ClickHouseDisksDropIn()), o.P.Host(o.P.StorageState()), ClickHouseUnit)
		}
		if rerr := o.restart(ctx); rerr != nil {
			return StorageDisk{}, fmt.Errorf("%v; the previous configuration is back, but ClickHouse did not come back on it: %v", err, rerr)
		}
		return StorageDisk{}, fmt.Errorf("%s was not added: %v; the previous configuration is back and ClickHouse runs on it (%s was left)", abs, err, d.Dir())
	}
	o.phase("Moving the events table to the " + StoragePolicy + " policy")
	if err := o.UsePolicy(ctx); err != nil {
		return d, fmt.Errorf("the disk is added and ClickHouse runs with it, but %w; `logline storage use-policy` retries, and doctor reports it until then", err)
	}
	return d, nil
}

// activate restarts ClickHouse and checks that it came back knowing the
// disk.
func (o *StorageOps) activate(ctx context.Context, d StorageDisk) error {
	if err := o.restart(ctx); err != nil {
		return fmt.Errorf("ClickHouse did not restart with disk %s: %w", d.Name, err)
	}
	res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT 1 FROM system.disks WHERE name = '%s'", d.Name))
	if err != nil {
		return fmt.Errorf("ClickHouse restarted, but asking it for disk %s failed: %w", d.Name, err)
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("ClickHouse restarted without disk %s (journalctl -u %s says why it rejected the configuration)", d.Name, ClickHouseUnit)
	}
	return nil
}

// UsePolicy moves the events table to the logline policy, once; it is
// already there after the first added disk.
func (o *StorageOps) UsePolicy(ctx context.Context) error {
	policy, err := o.policy(ctx)
	if err != nil {
		return err
	}
	if policy == StoragePolicy {
		return nil
	}
	o.logf("moving the events table to the %s policy", StoragePolicy)
	if err := o.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MODIFY SETTING storage_policy = '%s'", o.DB, StoragePolicy)); err != nil {
		return fmt.Errorf("the events table did not move to the %s policy: %w", StoragePolicy, err)
	}
	return nil
}

func (o *StorageOps) policy(ctx context.Context) (string, error) {
	res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT storage_policy FROM system.tables WHERE database = '%s' AND name = 'events'", o.DB))
	if err != nil {
		return "", err
	}
	if len(res.Rows) == 0 {
		return "", errors.New("no events table")
	}
	return fmt.Sprint(cell(res.Rows[0], 0)), nil
}

// RetireDisk stops new parts going to a disk and moves its parts off,
// and returns nil only once nothing is left on it: no active part, no
// outdated part awaiting removal, no move on its way there. ClickHouse
// keeps the disk in the policy; its volume may then be unmounted.
func (o *StorageOps) RetireDisk(ctx context.Context, name string, report func(Move)) error {
	o.phase("Retiring disk " + name)
	st, err := LoadStorage(o.P)
	if err != nil {
		return err
	}
	found := false
	for i := range st.Disks {
		if st.Disks[i].Name == name {
			found = true
			st.Disks[i].Retired = true
		}
	}
	if !found {
		return fmt.Errorf("no added disk %s (logline storage list shows them)", name)
	}
	active := 0
	for _, d := range st.Disks {
		if !d.Retired {
			active++
		}
	}
	if err := o.write(st); err != nil {
		return err
	}
	if o.Sys.Rehearsal {
		return nil
	}
	// A keep_free_space change needs no restart.
	if err := o.Client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
		return err
	}
	o.logf("disk %s takes no new parts; moving its parts to the other disks", name)
	if _, err := o.Move(ctx, MoveOptions{Drain: name}, report); err != nil {
		return err
	}
	o.phase("Checking what is left on " + name)
	left, err := o.DiskLeft(ctx, name)
	if err != nil {
		return err
	}
	if !left.Empty() {
		return fmt.Errorf("disk %s is retired but not yet empty: %d active parts, %d outdated parts (ClickHouse removes those a few minutes after a move or merge), %d moves on their way to it; do not unmount it yet, run remove-disk again in a few minutes", name, left.Active, left.Outdated, left.Moving)
	}
	return nil
}

// MoveOptions say what Move does: drain one disk, or rebalance.
type MoveOptions struct {
	// Drain moves every part off this disk.
	Drain string
	// Spread is how far apart, in percent of used space, the disks may be
	// before Rebalance moves parts (default 10).
	Spread float64
	// MaxBytes stops after moving this much; 0 is no limit.
	MaxBytes int64
}

// Move is one part moved.
type Move struct {
	Part  string
	From  string
	To    string
	Bytes int64
}

type diskUse struct {
	name        string
	free, total int64
	retired     bool
}

// disks are the host's own disks: the default volume's, not a tier's.
func (o *StorageOps) disks(ctx context.Context) ([]diskUse, error) {
	res, err := o.Client.Query(ctx, fmt.Sprintf(`SELECT d.name, d.unreserved_space, d.total_space, d.keep_free_space
FROM system.disks AS d
WHERE has((SELECT groupArrayArray(disks) FROM system.storage_policies WHERE policy_name = '%s' AND volume_name = 'default'), d.name)`, StoragePolicy))
	if err != nil {
		return nil, err
	}
	var out []diskUse
	for _, r := range res.Rows {
		out = append(out, diskUse{name: fmt.Sprint(cell(r, 0)), free: toInt(cell(r, 1)), total: toInt(cell(r, 2)), retired: toInt(cell(r, 3)) >= retiredKeepFree})
	}
	return out, nil
}

// usedPct is how full a disk is, by the space ClickHouse may still use.
func (d diskUse) usedPct() float64 {
	if d.total == 0 {
		return 100
	}
	return 100 - float64(d.free)*100/float64(d.total)
}

// Move moves parts of the events table, oldest first: off the disk being
// drained, or from the fullest disk to the emptiest until they are within
// Spread of each other. A part that merged away while queued is skipped;
// a part ClickHouse refused to move for any other reason is left where
// it is, and the run then ends with an error counting them.
func (o *StorageOps) Move(ctx context.Context, opt MoveOptions, report func(Move)) ([]Move, error) {
	if opt.Drain != "" {
		o.phase("Moving parts off " + opt.Drain)
	} else {
		o.phase("Moving parts to even the disks out")
	}
	if opt.Spread <= 0 {
		opt.Spread = 10
	}
	var done []Move
	var moved int64
	var failed moveFailures
	skipped := map[string]bool{}
	for {
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		if opt.MaxBytes > 0 && moved >= opt.MaxBytes {
			return done, failed.err()
		}
		disks, err := o.disks(ctx)
		if err != nil {
			return done, err
		}
		var targets []diskUse
		var from diskUse
		for _, d := range disks {
			if opt.Drain != "" && d.name == opt.Drain {
				from = d
				continue
			}
			if !d.retired {
				targets = append(targets, d)
			}
		}
		if len(targets) == 0 {
			return done, errors.New("no disk left to move parts to")
		}
		sort.Slice(targets, func(i, j int) bool { return targets[i].usedPct() < targets[j].usedPct() })
		to := targets[0]
		if opt.Drain == "" {
			from = targets[len(targets)-1]
			if from.name == to.name || from.usedPct()-to.usedPct() <= opt.Spread {
				return done, failed.err()
			}
		} else if from.name == "" {
			return done, fmt.Errorf("disk %s is not in the %s policy", opt.Drain, StoragePolicy)
		}
		res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT name, bytes_on_disk FROM system.parts WHERE active AND database = '%s' AND table = 'events' AND disk_name = '%s' ORDER BY min_time, name LIMIT 50", o.DB, from.name))
		if err != nil {
			return done, err
		}
		var part string
		var bytes int64
		for _, r := range res.Rows {
			if !skipped[fmt.Sprint(cell(r, 0))] {
				part, bytes = fmt.Sprint(cell(r, 0)), toInt(cell(r, 1))
				break
			}
		}
		if part == "" {
			return done, failed.err()
		}
		err = o.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MOVE PART '%s' TO DISK '%s'", o.DB, part, to.name))
		if err != nil {
			skipped[part] = true
			if mergedAway(err) {
				o.logf("part %s merged away while queued; skipped", part)
				continue
			}
			// The target filled, the part is locked, or worse: the part
			// stays where it is and the run ends in failure.
			failed.add(part, err)
			o.logf("part %s not moved: %v", part, err)
			continue
		}
		m := Move{Part: part, From: from.name, To: to.name, Bytes: bytes}
		done = append(done, m)
		moved += bytes
		if report != nil {
			report(m)
		}
	}
}

// moveFailures counts the parts a run could not move, keeping the first
// error as the likely cause of all of them.
type moveFailures struct {
	n     int
	first error
}

func (f *moveFailures) add(part string, err error) {
	f.n++
	if f.first == nil {
		f.first = fmt.Errorf("%s: %w", part, err)
	}
}

func (f *moveFailures) err() error {
	if f.n == 0 {
		return nil
	}
	return fmt.Errorf("%d parts could not be moved and stay where they were (the first: %v); fix the cause and run again", f.n, f.first)
}

// mergedAway reports whether a MOVE PART failed because the part no
// longer exists: it merged into another, or was dropped by retention,
// between being listed and being moved. Only ClickHouse's own
// "no such part" answers count; anything else is a failure.
func mergedAway(err error) bool {
	var e *ch.Error
	if !errors.As(err, &e) {
		return false
	}
	if e.Name == "NO_SUCH_DATA_PART" {
		return true
	}
	msg := strings.ToLower(e.Message)
	return strings.Contains(msg, "no such part") || strings.Contains(msg, "part not found") || strings.Contains(msg, "no part ")
}

// DiskLeft is what still occupies a disk after a drain: parts still
// active there (one being moved off counts until the move completes),
// outdated parts ClickHouse removes a few minutes after a move or
// merge, and moves on their way to the disk.
type DiskLeft struct {
	Active, Outdated, Moving int64
}

// Empty reports whether nothing is left on the disk.
func (l DiskLeft) Empty() bool { return l.Active == 0 && l.Outdated == 0 && l.Moving == 0 }

// DiskLeft reads what still occupies a disk.
func (o *StorageOps) DiskLeft(ctx context.Context, name string) (DiskLeft, error) {
	var l DiskLeft
	res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT countIf(active), countIf(NOT active) FROM system.parts WHERE database = '%s' AND table = 'events' AND disk_name = '%s'", o.DB, name))
	if err != nil {
		return l, err
	}
	if len(res.Rows) == 1 {
		l.Active, l.Outdated = toInt(cell(res.Rows[0], 0)), toInt(cell(res.Rows[0], 1))
	}
	res, err = o.Client.Query(ctx, fmt.Sprintf("SELECT count() FROM system.moves WHERE database = '%s' AND table = 'events' AND target_disk_name = '%s'", o.DB, name))
	if err != nil {
		return l, err
	}
	if len(res.Rows) == 1 {
		l.Moving = toInt(cell(res.Rows[0], 0))
	}
	return l, nil
}

// ---- the status and the forecast -------------------------------------------------

// DiskStatus is one disk the events table can use.
type DiskStatus struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Volume is the policy volume the disk is in: default for the
	// host's own disks, a tier's name for its disk.
	Volume  string `json:"volume"`
	Free    int64  `json:"free"`
	Total   int64  `json:"total"`
	Parts   int64  `json:"parts"`
	Bytes   int64  `json:"bytes"`
	Retired bool   `json:"retired,omitempty"`
	// Unbounded says the disk has no size ClickHouse knows: a bucket.
	Unbounded bool `json:"unbounded,omitempty"`
}

// StorageStatus is what `logline storage list`, doctor and the Health
// page show.
type StorageStatus struct {
	Policy string       `json:"policy"`
	Disks  []DiskStatus `json:"disks"`
	Moves  int64        `json:"moves_running"`
	// Daily is the bytes a day of events takes on disk, from the last
	// complete days' partitions; 0 when there is no complete day yet.
	Daily int64 `json:"daily_bytes"`
	// Free is what the events table may still use on the host's own
	// disks (the default volume, not a tier); DaysLeft is Free over
	// Daily. Shared is the part of Free on the default disk: the data
	// directory's filesystem, which logs, Vector's buffer and backups
	// draw on too, so the forecast is an upper bound by that much.
	Free     int64   `json:"free"`
	Shared   int64   `json:"shared_free"`
	DaysLeft float64 `json:"days_left"`
}

// ReadStorage reads the disks and the forecast from ClickHouse.
func ReadStorage(ctx context.Context, client *ch.Client, db string) (*StorageStatus, error) {
	q := func(sql string) ([][]any, error) {
		res, err := client.Query(ctx, sql)
		if err != nil {
			return nil, err
		}
		return res.Rows, nil
	}
	s := &StorageStatus{}
	rows, err := q(fmt.Sprintf("SELECT storage_policy FROM system.tables WHERE database = '%s' AND name = 'events'", db))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("no events table")
	}
	s.Policy = fmt.Sprint(cell(rows[0], 0))
	rows, err = q(fmt.Sprintf(`SELECT d.name, d.path, d.unreserved_space, d.total_space, d.keep_free_space, v.volume_name, countIf(p.active), sumIf(p.bytes_on_disk, p.active)
FROM system.disks AS d
INNER JOIN (SELECT volume_name, arrayJoin(disks) AS disk FROM system.storage_policies WHERE policy_name = '%s') AS v ON v.disk = d.name
LEFT JOIN (SELECT disk_name, active, bytes_on_disk FROM system.parts WHERE database = '%s' AND table = 'events') AS p ON p.disk_name = d.name
GROUP BY d.name, d.path, d.unreserved_space, d.total_space, d.keep_free_space, v.volume_name
ORDER BY v.volume_name != 'default', d.name`, s.Policy, db))
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		d := DiskStatus{Name: fmt.Sprint(cell(r, 0)), Path: fmt.Sprint(cell(r, 1)), Free: toInt(cell(r, 2)), Total: toInt(cell(r, 3)), Retired: toInt(cell(r, 4)) >= retiredKeepFree, Volume: fmt.Sprint(cell(r, 5)), Parts: toInt(cell(r, 6)), Bytes: toInt(cell(r, 7))}
		if unbounded(cell(r, 3)) {
			d.Unbounded, d.Free, d.Total = true, 0, 0
		}
		s.Disks = append(s.Disks, d)
		if !d.Retired && d.Volume == "default" {
			s.Free += d.Free
		}
		if d.Name == "default" {
			s.Shared = d.Free
		}
	}
	if rows, err := q(fmt.Sprintf("SELECT count() FROM system.moves WHERE database = '%s' AND table = 'events'", db)); err == nil && len(rows) == 1 {
		s.Moves = toInt(cell(rows[0], 0))
	}
	// The events table is partitioned by day: the newest partition is
	// today's and still growing, so the rate is the average of the up to
	// three before it.
	rows, err = q(fmt.Sprintf("SELECT partition, sum(bytes_on_disk) FROM system.parts WHERE active AND database = '%s' AND table = 'events' AND partition < toString(today()) GROUP BY partition ORDER BY partition DESC LIMIT 3", db))
	if err == nil && len(rows) > 0 {
		var sum int64
		for _, r := range rows {
			sum += toInt(cell(r, 1))
		}
		s.Daily = sum / int64(len(rows))
	}
	if s.Daily > 0 {
		s.DaysLeft = float64(s.Free) / float64(s.Daily)
	}
	return s, nil
}

// storageDisks checks the directory of each added disk on the host: it
// must exist, be a directory, be writable by ClickHouse's user and, unless
// the disk was added with --force, be a mounted volume. ClickHouse needs
// every disk's directory to start, retired ones included, and inside its
// sandbox (ProtectSystem=strict) it cannot create one that is missing; a
// disk that is not retired and is missing also has unreachable parts.
func (c *checker) storageDisks() {
	st, err := LoadStorage(c.p)
	if err != nil {
		c.r.Add("storage", health.Warn, "cannot read "+c.p.Host(c.p.StorageState())+": "+err.Error(), "")
		return
	}
	uid, _, lookupErr := ids(ClickHouseUser, "")
	for _, d := range st.Disks {
		dir := c.p.On(d.Dir())
		host := c.p.Host(dir)
		fi, err := os.Stat(dir)
		switch {
		case errors.Is(err, os.ErrNotExist) && d.Retired:
			c.r.Add("storage", health.Warn, fmt.Sprintf("retired disk %s: %s is missing; ClickHouse needs the directory to start and cannot create it inside its sandbox", d.Name, host),
				fmt.Sprintf("mkdir -p %s && chown %s:%s %s (an empty directory on the root filesystem will do)", host, ClickHouseUser, ClickHouseUser, host))
		case errors.Is(err, os.ErrNotExist):
			c.r.Add("storage", health.Fail, fmt.Sprintf("disk %s: %s is missing, so its parts are unreachable and ClickHouse cannot start without it", d.Name, host),
				fmt.Sprintf("mount %s (check /etc/fstab), then systemctl restart %s", c.p.Host(d.Path), ClickHouseUnit))
		case err != nil:
			c.r.Add("storage", health.Warn, fmt.Sprintf("disk %s: cannot read %s: %v", d.Name, host, err), "")
		case !fi.IsDir():
			c.r.Add("storage", health.Fail, fmt.Sprintf("disk %s: %s is not a directory", d.Name, host), "")
		case c.sys.Rehearsal:
		default:
			if owner, ok := ownerOf(fi); ok && lookupErr == nil && (owner != uid || fi.Mode().Perm()&0o200 == 0) {
				c.r.Add("storage", health.Fail, fmt.Sprintf("disk %s: %s is not writable by %s (owner uid %d, mode %04o)", d.Name, host, ClickHouseUser, owner, fi.Mode().Perm()),
					fmt.Sprintf("chown %s:%s %s && chmod 750 %s, then systemctl restart %s", ClickHouseUser, ClickHouseUser, host, host, ClickHouseUnit))
				continue
			}
			if d.Retired || d.Forced {
				continue
			}
			// A mount point is on another device than its parent.
			dev, err1 := DeviceOf(c.p.On(d.Path))
			parent, err2 := DeviceOf(filepath.Dir(c.p.On(d.Path)))
			if err1 == nil && err2 == nil && dev == parent {
				c.r.Add("storage", health.Fail, fmt.Sprintf("disk %s: %s is not a mounted volume; if its volume failed to mount, ClickHouse is writing new parts to the root filesystem and the parts on the volume are unreachable", d.Name, c.p.Host(d.Path)),
					fmt.Sprintf("systemctl stop %s, move %s aside, mount %s (check /etc/fstab), systemctl start %s; INSTALL.md \"Growing the disk\" says how to bring back parts written meanwhile", ClickHouseUnit, host, c.p.Host(d.Path), ClickHouseUnit))
			}
		}
	}
}

// unbounded reports a size ClickHouse gives as the largest UInt64: a
// disk without a bound, such as a bucket.
func unbounded(v any) bool {
	f, ok := v.(float64)
	return ok && f >= float64(int64(1)<<62)
}

// TierStatuses pairs the state's tiers with the disks ClickHouse
// reports, for `logline storage list` and doctor.
func TierStatuses(st Storage, s *StorageStatus) []TierStatus {
	if s == nil {
		return tierStatus(st, nil)
	}
	return tierStatus(st, s.Disks)
}

// storage is the doctor and Health page check: the disks' directories
// on the host, then each disk's use, a disk out of balance, a retired
// disk still holding parts, the cold tier (tier.go), and when the host's
// disks fill at the rate of the last days, or how much of them the hot
// window takes when a tier holds the rest.
func (c *checker) storage(ctx context.Context) {
	c.storageDisks()
	st, stErr := LoadStorage(c.p)
	if c.client == nil {
		if stErr == nil {
			c.tier(ctx, st, nil)
		}
		return
	}
	s, err := ReadStorage(ctx, c.client, c.db)
	if err != nil {
		c.r.Add("storage", health.Warn, "cannot read the disks: "+err.Error(), "")
		return
	}
	// add-disk and add-tier switch the table's policy last; if that
	// failed, the disks are configured but take no parts.
	if stErr == nil && (len(st.Disks) > 0 || len(st.Tiers) > 0) && s.Policy != StoragePolicy {
		c.r.Add("storage", health.Warn, fmt.Sprintf("%d disks and %d tiers are added but the events table is on the %s policy, so they take no parts", len(st.Disks), len(st.Tiers), s.Policy), "logline storage use-policy moves it to the "+StoragePolicy+" policy")
	}
	var parts []string
	lo, hi := 101.0, -1.0
	for _, d := range s.Disks {
		if d.Volume != "default" {
			continue // the tier check reports a tier's disk
		}
		pct := 0.0
		if d.Total > 0 {
			pct = 100 - float64(d.Free)*100/float64(d.Total)
		}
		state := fmt.Sprintf("%.0f%% used", pct)
		if d.Retired {
			state = "retired"
			if d.Parts > 0 {
				c.r.Add("storage", health.Warn, fmt.Sprintf("retired disk %s still holds %d parts", d.Name, d.Parts), "logline storage remove-disk "+d.Name+" moves them off")
			}
		} else {
			lo, hi = min(lo, pct), max(hi, pct)
		}
		parts = append(parts, fmt.Sprintf("%s %s (%s of events)", d.Name, state, Human(d.Bytes)))
	}
	msg := strings.Join(parts, ", ")
	if s.Moves > 0 {
		msg += fmt.Sprintf("; %d moves running", s.Moves)
	}
	switch {
	case len(parts) > 1 && hi-lo > 20:
		c.r.Add("storage", health.Warn, msg, "logline storage rebalance moves old parts to the emptier disk")
	default:
		c.r.Add("storage", health.OK, msg, "")
	}
	if stErr == nil {
		c.tier(ctx, st, s)
	}
	if s.Daily == 0 {
		c.r.Add("forecast", health.Skip, "not a full day of events yet to forecast from", "")
		return
	}
	var tier *StorageTier
	hot := 0
	if stErr == nil {
		tier = st.ColdTier()
	}
	if tier != nil {
		if pol, _, err := retention.ReadDir(c.p.EngineData()); err == nil {
			hot = pol.EffectiveHot()
		}
	}
	if tier == nil || hot == 0 {
		f := fmt.Sprintf("full in %.0f days at %s a day (%s free for events, %s of it on the data filesystem shared with logs, Vector's buffer and backups)", s.DaysLeft, Human(s.Daily), Human(s.Free), Human(s.Shared))
		fix := "add a disk now (logline storage add-disk) or shorten retention"
		if tier != nil {
			f += "; the cold tier " + tier.Name + " takes nothing while no hot window moves events there"
			fix = "set a hot window (logline retention set default --hot DAYS) so older events move to the tier, or add a disk"
		}
		switch {
		case s.DaysLeft < 7:
			c.r.Add("forecast", health.Fail, f, fix)
		case s.DaysLeft < 30:
			if tier == nil {
				fix = "plan a disk: logline storage add-disk"
			}
			c.r.Add("forecast", health.Warn, f, fix)
		default:
			c.r.Add("forecast", health.OK, f, "")
		}
		return
	}
	fit := hotWindowFit(s, hot)
	f := fmt.Sprintf("the hot window of %d days takes about %s at %s a day, of the %s the host's disks have for events (%s of that on the data filesystem shared with logs, Vector's buffer and backups); older events go to the cold tier %s (%s)",
		hot, Human(fit.Need), Human(s.Daily), Human(fit.Local), Human(s.Shared), tier.Name, tier.Location())
	switch {
	case fit.Need > fit.Local:
		c.r.Add("forecast", health.Fail, f, "shorten the hot window (logline retention set default --hot DAYS) or add a disk (logline storage add-disk)")
	case fit.Share() > 80:
		c.r.Add("forecast", health.Warn, f, "a shorter hot window (logline retention set default --hot DAYS) or another disk leaves room for a busy day")
	default:
		c.r.Add("forecast", health.OK, f, "")
	}
	for _, ts := range TierStatuses(st, s) {
		if ts.Name != tier.Name || ts.Unbounded || ts.Total == 0 {
			continue
		}
		left := float64(ts.Free) / float64(s.Daily)
		tf := fmt.Sprintf("the cold tier %s fills in %.0f days at %s a day (%s free)", ts.Name, left, Human(s.Daily), Human(ts.Free))
		switch {
		case left < 7:
			c.r.Add("forecast", health.Fail, tf, "shorten retention (logline retention set) or give the tier a larger volume")
		case left < 30:
			c.r.Add("forecast", health.Warn, tf, "plan for it: shorter retention or a larger volume")
		default:
			c.r.Add("forecast", health.OK, tf, "")
		}
	}
}
