// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/s3"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// A cold tier (#124): parts older than the hot window leave the host's
// own disks for an S3-compatible bucket or a mounted path, and the
// retention policy's hot window says when (docs/INSTALL.md, "A cold
// tier"). The tier is one more volume of the logline storage policy,
// holding one disk of the same name: a local disk on the path, or
// ClickHouse's filesystem cache in front of an s3 disk. The retention
// reconciler puts `TTL ... TO VOLUME` on the events table for the active
// tier. ClickHouse never lets a policy lose a volume or a disk, so a
// removed tier is retired: its volume takes no part (a part would have
// to be under one byte), its parts are moved back, and its entry stays;
// the next tier gets the next name.
//
// Checked against ClickHouse 26.8: a policy gains a volume on a config
// reload; a part moves to the volume once every row in it is past the
// move expression; perform_ttl_move_on_insert on the destination volume
// keeps a late old event on the hot volume until the next move; a move
// TTL naming a volume the policy lacks is refused, so the volume is in
// place before the retention reconciler names it.

// Tier kinds.
const (
	TierS3   = "s3"
	TierPath = "path"
)

// StorageTier is one cold tier in storage.json.
type StorageTier struct {
	// Name is the volume and the disk ClickHouse writes the parts to:
	// cold, then cold2, cold3 after a retired one.
	Name string `json:"name"`
	Kind string `json:"kind"` // s3 or path
	// Path is the mount given for a path tier; ClickHouse uses
	// Path/clickhouse/. Forced records --force on ClickHouse's own
	// filesystem, so doctor does not expect a mount.
	Path   string `json:"path,omitempty"`
	Forced bool   `json:"forced,omitempty"`
	// S3 is an s3 tier's bucket, its secret key sealed with the master
	// key on disk.
	S3 *TierBucket `json:"s3,omitempty"`
	// CacheBytes is the local cache in front of an s3 tier's bucket:
	// the parts read most recently, under ClickHouse's data directory.
	CacheBytes int64     `json:"cache_bytes,omitempty"`
	Retired    bool      `json:"retired,omitempty"`
	Added      time.Time `json:"added"`
}

// TierBucket is the bucket of an s3 tier, as s3.Config but sealed on disk.
type TierBucket struct {
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

func (t TierBucket) config() s3.Config {
	return s3.Config{Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, Prefix: t.Prefix, AccessKey: t.AccessKey, SecretKey: t.SecretKey}
}

// Dir is the directory ClickHouse keeps a path tier's parts in.
func (t StorageTier) Dir() string { return filepath.Join(t.Path, "clickhouse") }

// objectDisk is the s3 disk behind the cache disk that carries the
// tier's name.
func (t StorageTier) objectDisk() string { return t.Name + "_s3" }

// Location says where the tier's parts go: the bucket and prefix, or
// the directory.
func (t StorageTier) Location() string {
	if t.Kind == TierS3 && t.S3 != nil {
		return t.S3.config().Location()
	}
	return t.Dir()
}

// endpointURL is the URL ClickHouse's s3 disk writes under: the store's
// endpoint (AWS's regional one when none was given), the bucket and the
// prefix, path style, ending in a slash as ClickHouse wants.
func (t StorageTier) endpointURL() string {
	if t.S3 == nil {
		return ""
	}
	u := t.Endpoint() + "/" + t.S3.Bucket + "/"
	if prefix := strings.Trim(t.S3.Prefix, "/"); prefix != "" {
		u += prefix + "/"
	}
	return u
}

// Endpoint is an s3 tier's store, without the bucket: the endpoint
// given, or AWS's regional one when none was.
func (t StorageTier) Endpoint() string {
	if t.S3 == nil {
		return ""
	}
	base := strings.TrimSuffix(t.S3.Endpoint, "/")
	if base == "" {
		region := t.S3.Region
		if region == "" {
			region = "us-east-1"
		}
		base = "https://s3." + region + ".amazonaws.com"
	}
	return base
}

// TierCacheDir is where ClickHouse keeps an s3 tier's cache, under its
// data directory, which its sandbox already lets it write.
func (p Paths) TierCacheDir(name string) string {
	return filepath.Join(p.ClickHouseData(), "cache", name)
}

// ColdTier is the tier that takes parts now: the one not retired, nil
// when there is none.
func (st Storage) ColdTier() *StorageTier {
	for i := range st.Tiers {
		if !st.Tiers[i].Retired {
			return &st.Tiers[i]
		}
	}
	return nil
}

// ColdVolume is the active tier's volume, "" without one: what the
// retention reconciler's move clause names.
func (st Storage) ColdVolume() string {
	if t := st.ColdTier(); t != nil {
		return t.Name
	}
	return ""
}

// ColdVolume reads the active tier's volume from the host's storage
// state, "" when there is none or the state cannot be read: the engine
// and the command line hand it to the retention reconciler.
func ColdVolume(p Paths) string {
	st, err := LoadStorage(p)
	if err != nil {
		return ""
	}
	return st.ColdVolume()
}

// tierByName finds a tier in the state.
func (st Storage) tierByName(name string) *StorageTier {
	for i := range st.Tiers {
		if st.Tiers[i].Name == name {
			return &st.Tiers[i]
		}
	}
	return nil
}

// nextTierName is cold for the first tier and cold2, cold3 after it:
// a retired tier's volume and disk keep their names in ClickHouse.
func (st Storage) nextTierName() string {
	if len(st.Tiers) == 0 {
		return "cold"
	}
	return fmt.Sprintf("cold%d", len(st.Tiers)+1)
}

// xmlText escapes a value for an element's text.
func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // cannot fail: a strings.Builder's Write never errors
	return b.String()
}

// tierDisksXML renders a tier's disks: a local disk for a path tier; an
// s3 disk and the cache disk in front of it for an s3 tier. Both skip
// ClickHouse's access check at start (each disk has one; the cache's
// held the start until the bucket answered), so a bucket that does not
// answer keeps the host's parts searchable instead of keeping ClickHouse
// down; doctor probes the bucket itself. The secret key is in the clear
// here: ClickHouse signs with it, and the file is readable by its
// account alone.
func tierDisksXML(p Paths, t StorageTier) string {
	var b strings.Builder
	switch t.Kind {
	case TierS3:
		fmt.Fprintf(&b, "            <%s>\n                <type>s3</type>\n                <endpoint>%s</endpoint>\n", t.objectDisk(), xmlText(t.endpointURL()))
		if t.S3 != nil {
			fmt.Fprintf(&b, "                <access_key_id>%s</access_key_id>\n                <secret_access_key>%s</secret_access_key>\n", xmlText(t.S3.AccessKey), xmlText(t.S3.SecretKey))
			if t.S3.Region != "" {
				fmt.Fprintf(&b, "                <region>%s</region>\n", xmlText(t.S3.Region))
			}
		}
		fmt.Fprintf(&b, "                <skip_access_check>true</skip_access_check>\n            </%s>\n", t.objectDisk())
		fmt.Fprintf(&b, "            <%s>\n                <type>cache</type>\n                <disk>%s</disk>\n                <skip_access_check>true</skip_access_check>\n                <path>%s/</path>\n                <max_size>%d</max_size>\n            </%s>\n",
			t.Name, t.objectDisk(), xmlText(p.Host(p.On(p.TierCacheDir(t.Name)))), t.CacheBytes, t.Name)
	default:
		fmt.Fprintf(&b, "            <%s>\n                <type>local</type>\n                <path>%s/</path>\n            </%s>\n", t.Name, xmlText(p.Host(p.On(t.Dir()))), t.Name)
	}
	return b.String()
}

// tierVolumeXML renders a tier's volume: its disk, no move on insert (a
// late old event lands on the hot volume and moves with the next TTL
// pass, instead of a slow insert into the bucket), and for a retired
// tier a part size no part is under, so nothing lands there again.
func tierVolumeXML(t StorageTier) string {
	var b strings.Builder
	fmt.Fprintf(&b, "                    <%s>\n                        <disk>%s</disk>\n                        <perform_ttl_move_on_insert>0</perform_ttl_move_on_insert>\n", t.Name, t.Name)
	if t.Retired {
		b.WriteString("                        <max_data_part_size_bytes>1</max_data_part_size_bytes>\n")
	}
	fmt.Fprintf(&b, "                    </%s>\n", t.Name)
	return b.String()
}

// clear returns the state with every tier's secret opened with the
// master key, for the ClickHouse configuration.
func (o *StorageOps) clear(st Storage) (Storage, error) {
	out := st
	out.Tiers = make([]StorageTier, len(st.Tiers))
	for i, t := range st.Tiers {
		if t.S3 != nil {
			s3c := *t.S3
			opened, err := o.Key.Open(secrets.PurposeStorageTier, s3c.SecretKey)
			if err != nil {
				return out, fmt.Errorf("tier %s: its secret key: %w", t.Name, err)
			}
			s3c.SecretKey = opened
			t.S3 = &s3c
		}
		out.Tiers[i] = t
	}
	return out, nil
}

// TierSpec is what add-tier was asked for.
type TierSpec struct {
	Kind string
	// Path is the mount for a path tier; Force allows one on ClickHouse's
	// own filesystem.
	Path  string
	Force bool
	// S3 is the bucket for an s3 tier, the secret key in the clear.
	S3 *s3.Config
	// CacheBytes is the cache in front of the bucket; 0 picks a size from
	// the data filesystem.
	CacheBytes int64
	// NoProbe skips writing a probe object to the bucket first.
	NoProbe bool
}

// cacheDefault sizes an s3 tier's cache: a tenth of the data filesystem,
// between 1 and 64 GiB; 8 GiB when the filesystem cannot be read.
func (o *StorageOps) cacheDefault() int64 {
	_, total, err := DiskFree(nearestExisting(o.P.ClickHouseData()))
	if err != nil || total <= 0 {
		return 8 * gib
	}
	return clamp(total/10, gib, 64*gib)
}

// AddTier adds a cold tier: the volume after the host's own disks in
// the logline policy. A path tier needs ClickHouse restarted once, as a
// disk does (its sandbox sees the path only then); an s3 tier takes
// effect on a reload, its cache under ClickHouse's data directory. The
// first tier or disk moves the events table to the logline policy. The
// retention policy's hot window then moves parts, once the caller puts
// it on the table (logline storage add-tier does).
func (o *StorageOps) AddTier(ctx context.Context, spec TierSpec) (StorageTier, error) {
	st, err := LoadStorage(o.P)
	if err != nil {
		return StorageTier{}, err
	}
	if cur := st.ColdTier(); cur != nil {
		return StorageTier{}, fmt.Errorf("a cold tier is already in place: %s (%s); `logline storage remove-tier %s` first", cur.Name, cur.Location(), cur.Name)
	}
	t := StorageTier{Name: st.nextTierName(), Kind: spec.Kind, Added: time.Now().UTC().Truncate(time.Second)}
	switch spec.Kind {
	case TierPath:
		o.phase("Checking " + spec.Path)
		abs, forced, err := o.checkVolume(spec.Path, st, spec.Force)
		if err != nil {
			return StorageTier{}, err
		}
		t.Path, t.Forced = abs, forced
		if err := o.Sys.Dir(o.P.On(t.Dir()), 0o750, ClickHouseUser, ClickHouseUser); err != nil {
			return StorageTier{}, err
		}
	case TierS3:
		if spec.S3 == nil {
			return StorageTier{}, errors.New("an s3 tier needs a bucket")
		}
		if err := spec.S3.Validate(); err != nil {
			return StorageTier{}, err
		}
		cfg := *spec.S3
		cfg.Prefix = strings.Trim(cfg.Prefix, "/")
		t.S3 = &TierBucket{Endpoint: cfg.Endpoint, Region: cfg.Region, Bucket: cfg.Bucket, Prefix: cfg.Prefix, AccessKey: cfg.AccessKey, SecretKey: cfg.SecretKey}
		t.CacheBytes = spec.CacheBytes
		if t.CacheBytes <= 0 {
			t.CacheBytes = o.cacheDefault()
		}
		if !spec.NoProbe && !o.Sys.Rehearsal {
			o.phase("Writing a probe object to " + cfg.Location())
			target := &BackupTarget{Type: TargetS3, Endpoint: cfg.Endpoint, Region: cfg.Region, Bucket: cfg.Bucket, Prefix: cfg.Prefix, AccessKey: cfg.AccessKey, SecretKey: cfg.SecretKey}
			if err := target.Probe(ctx); err != nil {
				return StorageTier{}, fmt.Errorf("%s did not take a probe object: %w", cfg.Location(), err)
			}
		}
		if err := o.Sys.Dir(o.P.On(o.P.TierCacheDir(t.Name)), 0o750, ClickHouseUser, ClickHouseUser); err != nil {
			return StorageTier{}, err
		}
	default:
		return StorageTier{}, fmt.Errorf("tier kind %q: s3 or path", spec.Kind)
	}
	o.phase("Writing the storage configuration")
	saved, err := o.save()
	if err != nil {
		return StorageTier{}, err
	}
	stored := t
	if stored.S3 != nil {
		s3c := *stored.S3
		if s3c.SecretKey, err = o.Key.Seal(secrets.PurposeStorageTier, s3c.SecretKey); err != nil {
			return StorageTier{}, err
		}
		stored.S3 = &s3c
	}
	st.Tiers = append(st.Tiers, stored)
	if err := o.write(st); err != nil {
		return StorageTier{}, err
	}
	if o.Sys.Rehearsal && o.Restart == nil {
		return stored, nil
	}
	// The files are committed; if ClickHouse does not take the tier, the
	// previous configuration goes back.
	var activated error
	if t.Kind == TierPath {
		o.phase("Restarting ClickHouse with the tier")
		o.logf("restarting ClickHouse so it may write to %s", t.Dir())
		activated = o.activate(ctx, StorageDisk{Name: t.Name})
	} else {
		// ClickHouse reads its client's CA file at start only: when the
		// outbound files changed (the first bucket on a cluster node, or
		// with a trusted CA bundle), it restarts before the tier is checked.
		if o.egressChanged {
			o.phase("Restarting ClickHouse for its outbound configuration")
			o.logf("restarting ClickHouse so its client trusts %s for the bucket", o.P.Host(o.P.ClickHouseEgressCA()))
			activated = o.restart(ctx)
		}
		if activated == nil {
			o.phase("Reloading ClickHouse's configuration with the tier")
			activated = o.reloadWith(ctx, t.Name)
		}
	}
	if activated != nil {
		o.logf("%v; putting the previous configuration back", activated)
		if rerr := o.restore(saved); rerr != nil {
			return StorageTier{}, fmt.Errorf("%v; and the previous configuration could not be put back: %v (restore %s, %s and %s by hand, then restart %s)", activated, rerr,
				o.P.Host(o.P.ClickHouseStorageConfig()), o.P.Host(o.P.ClickHouseDisksDropIn()), o.P.Host(o.P.StorageState()), ClickHouseUnit)
		}
		back := o.restart
		if t.Kind == TierS3 && !o.egressChanged {
			back = func(ctx context.Context) error { return o.Client.Exec(ctx, "SYSTEM RELOAD CONFIG") }
		}
		if rerr := back(ctx); rerr != nil {
			return StorageTier{}, fmt.Errorf("%v; the previous configuration is back, but ClickHouse did not take it: %v", activated, rerr)
		}
		return StorageTier{}, fmt.Errorf("the tier was not added: %v; the previous configuration is back and ClickHouse runs on it", activated)
	}
	o.phase("Moving the events table to the " + StoragePolicy + " policy")
	if err := o.UsePolicy(ctx); err != nil {
		return stored, fmt.Errorf("the tier is configured and ClickHouse knows it, but %w; `logline storage use-policy` retries, and doctor reports it until then", err)
	}
	return stored, nil
}

// checkVolume checks a path given for a disk or a path tier: a
// directory, not ClickHouse's data directory or a disk or tier already
// added under any name, and on a filesystem of its own unless forced.
func (o *StorageOps) checkVolume(path string, st Storage, force bool) (abs string, forced bool, err error) {
	abs, err = filepath.Abs(path)
	if err != nil {
		return "", false, err
	}
	fi, err := os.Stat(o.P.On(abs))
	if err != nil {
		return "", false, fmt.Errorf("%s: %w (mount the volume first)", abs, err)
	}
	if !fi.IsDir() {
		return "", false, fmt.Errorf("%s is not a directory", abs)
	}
	if err := o.overlap(abs, st); err != nil {
		return "", false, err
	}
	if o.Sys.Rehearsal {
		return abs, false, nil
	}
	data := o.P.ClickHouseData()
	dev, err1 := DeviceOf(o.P.On(abs))
	dataDev, err2 := DeviceOf(nearestExisting(data))
	if err1 == nil && err2 == nil && dev == dataDev {
		if !force {
			return "", false, fmt.Errorf("%s is on the same filesystem as ClickHouse's data (%s), so it adds no space; mount the new volume there first (--force to add it anyway)", abs, data)
		}
		forced = true
	}
	return abs, forced, nil
}

// reloadWith reloads ClickHouse's configuration and checks that it took
// the tier: the disk and the volume are known.
func (o *StorageOps) reloadWith(ctx context.Context, name string) error {
	if err := o.Client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
		return fmt.Errorf("ClickHouse did not reload its configuration: %w", err)
	}
	res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT 1 FROM system.disks WHERE name = '%s'", name))
	if err != nil {
		return fmt.Errorf("ClickHouse reloaded, but asking it for disk %s failed: %w", name, err)
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("ClickHouse reloaded without disk %s (journalctl -u %s says why it rejected the configuration)", name, ClickHouseUnit)
	}
	res, err = o.Client.Query(ctx, fmt.Sprintf("SELECT 1 FROM system.storage_policies WHERE policy_name = '%s' AND volume_name = '%s'", StoragePolicy, name))
	if err != nil {
		return fmt.Errorf("ClickHouse reloaded, but asking it for volume %s failed: %w", name, err)
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("ClickHouse reloaded without volume %s in the %s policy (journalctl -u %s says why)", name, StoragePolicy, ClickHouseUnit)
	}
	return nil
}

// RetireTier marks a tier as taking nothing new, on a reload: its
// volume refuses every part. The caller then takes the move clause off
// the events table (retention apply) and moves the parts back with
// MoveOffTier; the entry stays, since ClickHouse never lets a policy
// lose a volume.
func (o *StorageOps) RetireTier(ctx context.Context, name string) (StorageTier, error) {
	o.phase("Retiring tier " + name)
	st, err := LoadStorage(o.P)
	if err != nil {
		return StorageTier{}, err
	}
	t := st.tierByName(name)
	if t == nil {
		return StorageTier{}, fmt.Errorf("no cold tier %s (logline storage list shows them)", name)
	}
	t.Retired = true
	if err := o.write(st); err != nil {
		return *t, err
	}
	if o.Sys.Rehearsal {
		return *t, nil
	}
	if err := o.Client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
		return *t, err
	}
	o.logf("tier %s takes no new parts", name)
	return *t, nil
}

// MoveOffTier moves the events table's parts off a tier's disk, oldest
// first, to the host's own disks (the default volume). A part that
// merged away while queued is skipped; one ClickHouse refused to move
// stays, and the run ends counting them.
func (o *StorageOps) MoveOffTier(ctx context.Context, name string, report func(Move)) ([]Move, error) {
	o.phase("Moving parts off tier " + name)
	var done []Move
	var failed moveFailures
	skipped := map[string]bool{}
	for {
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		res, err := o.Client.Query(ctx, fmt.Sprintf("SELECT name, bytes_on_disk FROM system.parts WHERE active AND database = '%s' AND table = 'events' AND disk_name = '%s' ORDER BY min_time, name LIMIT 50", o.DB, name))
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
		err = o.Client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`events` MOVE PART '%s' TO VOLUME 'default'", o.DB, part))
		if err != nil {
			skipped[part] = true
			if mergedAway(err) {
				o.logf("part %s merged away while queued; skipped", part)
				continue
			}
			failed.add(part, err)
			o.logf("part %s not moved: %v", part, err)
			continue
		}
		m := Move{Part: part, From: name, To: "default", Bytes: bytes}
		done = append(done, m)
		if report != nil {
			report(m)
		}
	}
}

// TierStatus is the active or last tier as `logline storage list`,
// doctor and the Health page show it.
type TierStatus struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Location string `json:"location"`
	Retired  bool   `json:"retired,omitempty"`
	// Known says ClickHouse has the tier's disk.
	Known bool  `json:"known"`
	Parts int64 `json:"parts"`
	Bytes int64 `json:"bytes"`
	// Free and Total are a path tier's space; a bucket has no bound and
	// reads 0 with Unbounded set.
	Free      int64 `json:"free"`
	Total     int64 `json:"total"`
	Unbounded bool  `json:"unbounded,omitempty"`
}

// tierStatus pairs the state's tiers with ClickHouse's disks.
func tierStatus(st Storage, disks []DiskStatus) []TierStatus {
	var out []TierStatus
	for _, t := range st.Tiers {
		ts := TierStatus{Name: t.Name, Kind: t.Kind, Location: t.Location(), Retired: t.Retired}
		for _, d := range disks {
			if d.Name == t.Name {
				ts.Known, ts.Parts, ts.Bytes, ts.Free, ts.Total, ts.Unbounded = true, d.Parts, d.Bytes, d.Free, d.Total, d.Unbounded
			}
		}
		out = append(out, ts)
	}
	return out
}

// HotWindowFit says whether the host's own disks hold the hot window:
// the window's days at the daily rate against what the host's disks
// have for events (free plus what the events there take now).
type HotWindowFit struct {
	HotDays int
	Need    int64 // bytes the window takes at the daily rate
	Local   int64 // bytes the host's disks have for events
}

// Share is Need over Local as a percentage; 0 when Local is unknown.
func (f HotWindowFit) Share() float64 {
	if f.Local <= 0 {
		return 0
	}
	return float64(f.Need) * 100 / float64(f.Local)
}

// HotWindowFitOf is the fit for `logline storage list`.
func HotWindowFitOf(s *StorageStatus, hotDays int) HotWindowFit { return hotWindowFit(s, hotDays) }

// hotWindowFit computes the fit from the status and the hot window.
func hotWindowFit(s *StorageStatus, hotDays int) HotWindowFit {
	f := HotWindowFit{HotDays: hotDays, Local: s.Free}
	for _, d := range s.Disks {
		if d.Volume == "default" && !d.Retired {
			f.Local += d.Bytes
		}
	}
	f.Need = int64(hotDays) * s.Daily
	return f
}

// SuggestHotDays picks a hot window for a host that has none yet: the
// days that fill six tenths of what the host's disks have for events at
// the current daily rate, at least one and at most the default
// retention when there is one; seven days when no complete day of
// events has been indexed yet to measure by.
func SuggestHotDays(s *StorageStatus, defaultDays int) int {
	if s == nil || s.Daily <= 0 {
		return boundHot(7, defaultDays)
	}
	local := hotWindowFit(s, 0).Local
	days := int(local * 6 / 10 / s.Daily)
	if days < 1 {
		days = 1
	}
	return boundHot(days, defaultDays)
}

func boundHot(days, defaultDays int) int {
	if defaultDays > 0 && days > defaultDays {
		return defaultDays
	}
	return days
}

// tier is the doctor and Health page check of the cold tier: the tier's
// place answers (the bucket takes a probe object; the directory is
// there, ClickHouse's to write and a mount), ClickHouse knows its disk,
// and a retired tier holds nothing. The forecast check reads the hot
// window against the host's disks.
func (c *checker) tier(ctx context.Context, st Storage, s *StorageStatus) {
	if len(st.Tiers) == 0 {
		c.r.Add("cold tier", health.Skip, "none; the host's disks hold every event (logline storage add-tier adds a bucket or a mount for the older ones)", "")
		return
	}
	var statuses []TierStatus
	if s != nil {
		statuses = tierStatus(st, s.Disks)
	}
	for i, t := range st.Tiers {
		var ts TierStatus
		if i < len(statuses) {
			ts = statuses[i]
		}
		held := fmt.Sprintf("%d parts, %s of events", ts.Parts, Human(ts.Bytes))
		if t.Retired {
			if ts.Parts > 0 {
				c.r.Add("cold tier", health.Warn, fmt.Sprintf("retired tier %s (%s) still holds %s", t.Name, t.Location(), held), "logline storage remove-tier "+t.Name+" moves them back")
			}
			continue
		}
		if s != nil && !ts.Known {
			c.r.Add("cold tier", health.Fail, fmt.Sprintf("ClickHouse does not know disk %s of tier %s (%s): the parts there are unreachable and moves fail", t.Name, t.Name, t.Location()), "journalctl -u "+ClickHouseUnit+" says why it rejected the storage configuration; logline storage list")
			continue
		}
		switch t.Kind {
		case TierS3:
			if c.sys != nil && c.sys.Rehearsal {
				c.r.Add("cold tier", health.OK, fmt.Sprintf("%s: %s, holding %s", t.Name, t.Location(), held), "")
				continue
			}
			secret, err := MasterKey(c.p).Open(secrets.PurposeStorageTier, t.S3.SecretKey)
			if err != nil {
				c.r.Add("cold tier", health.Warn, fmt.Sprintf("%s: cannot open the bucket's secret key: %v", t.Name, err), "")
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			target := &BackupTarget{Type: TargetS3, Endpoint: t.S3.Endpoint, Region: t.S3.Region, Bucket: t.S3.Bucket, Prefix: t.S3.Prefix, AccessKey: t.S3.AccessKey, SecretKey: secret}
			err = target.Probe(pctx)
			cancel()
			if err != nil {
				c.r.Add("cold tier", health.Fail, fmt.Sprintf("%s: %s did not take a probe object: %v; the parts there cannot be read and moves to it fail", t.Name, t.Location(), err), "check the bucket, the credentials and the network; a search over the hot window still answers")
				continue
			}
			c.r.Add("cold tier", health.OK, fmt.Sprintf("%s: %s answers, holding %s; cache %s", t.Name, t.Location(), held, Human(t.CacheBytes)), "")
		default:
			dir := c.p.On(t.Dir())
			host := c.p.Host(dir)
			fi, err := os.Stat(dir)
			switch {
			case errors.Is(err, os.ErrNotExist):
				c.r.Add("cold tier", health.Fail, fmt.Sprintf("%s: %s is missing, so its parts are unreachable and ClickHouse cannot start without it", t.Name, host), fmt.Sprintf("mount %s (check /etc/fstab), then systemctl restart %s", c.p.Host(t.Path), ClickHouseUnit))
				continue
			case err != nil:
				c.r.Add("cold tier", health.Warn, fmt.Sprintf("%s: cannot read %s: %v", t.Name, host, err), "")
				continue
			case !fi.IsDir():
				c.r.Add("cold tier", health.Fail, fmt.Sprintf("%s: %s is not a directory", t.Name, host), "")
				continue
			}
			if c.sys == nil || !c.sys.Rehearsal {
				if !t.Forced {
					dev, err1 := DeviceOf(c.p.On(t.Path))
					parent, err2 := DeviceOf(filepath.Dir(c.p.On(t.Path)))
					if err1 == nil && err2 == nil && dev == parent {
						c.r.Add("cold tier", health.Fail, fmt.Sprintf("%s: %s is not a mounted volume; if its volume failed to mount, the parts on it are unreachable and new moves go to the root filesystem", t.Name, c.p.Host(t.Path)),
							fmt.Sprintf("systemctl stop %s, move %s aside, mount %s (check /etc/fstab), systemctl start %s", ClickHouseUnit, host, c.p.Host(t.Path), ClickHouseUnit))
						continue
					}
				}
			}
			msg := fmt.Sprintf("%s: %s, holding %s", t.Name, t.Location(), held)
			if ts.Total > 0 {
				msg += fmt.Sprintf(", %s free", Human(ts.Free))
			}
			c.r.Add("cold tier", health.OK, msg, "")
		}
	}
}
