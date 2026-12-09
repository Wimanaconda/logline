// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/s3"
)

func TestStorageXML(t *testing.T) {
	p := Paths{Root: "/"}
	st := Storage{Disks: []StorageDisk{{Name: "data2", Path: "/mnt/data2"}, {Name: "data3", Path: "/mnt/data3", Retired: true}}}
	x := StorageXML(p, st)
	for _, want := range []string{
		"<data2>\n                <type>local</type>\n                <path>/mnt/data2/clickhouse/</path>\n            </data2>",
		"<path>/mnt/data3/clickhouse/</path>\n                <keep_free_space_bytes>1152921504606846976</keep_free_space_bytes>",
		// One volume named default, the default disk first: ClickHouse
		// moves a table from the default policy only to such a policy.
		"<logline>\n                <volumes>\n                    <default>\n                        <disk>default</disk>\n                        <disk>data2</disk>\n                        <disk>data3</disk>",
		"<load_balancing>least_used</load_balancing>",
	} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %q in\n%s", want, x)
		}
	}
	if strings.Count(x, "<volumes>") != 1 || strings.Contains(x, "<main>") {
		t.Errorf("one volume only:\n%s", x)
	}
	// The "-" lets systemd start ClickHouse when a path is missing (a
	// retired disk unmounted), instead of failing the namespace setup.
	d := DisksDropIn(p, st)
	if !strings.Contains(d, "[Service]\nReadWritePaths=-/mnt/data2/clickhouse\nReadWritePaths=-/mnt/data3/clickhouse\n") {
		t.Errorf("drop-in:\n%s", d)
	}
}

// A tier is a volume after the default one, its disk a local one on the
// path or ClickHouse's cache in front of an s3 disk; no move on insert,
// a retired one takes no part, and the s3 disk skips the access check
// at start. The drop-in widens the sandbox to a path tier only.
func TestStorageXMLTiers(t *testing.T) {
	p := Paths{Root: "/"}
	st := Storage{
		Disks: []StorageDisk{{Name: "data2", Path: "/mnt/data2"}},
		Tiers: []StorageTier{
			{Name: "cold", Kind: TierPath, Path: "/mnt/cold", Retired: true},
			{Name: "cold2", Kind: TierS3, S3: &TierBucket{Endpoint: "http://10.0.0.5:9000", Region: "eu-west-1", Bucket: "logs", Prefix: "host-a/cold", AccessKey: "AK", SecretKey: "s&<k>"}, CacheBytes: 8 << 30},
		},
	}
	x := StorageXML(p, st)
	for _, want := range []string{
		"<cold>\n                <type>local</type>\n                <path>/mnt/cold/clickhouse/</path>\n            </cold>",
		"<cold2_s3>\n                <type>s3</type>\n                <endpoint>http://10.0.0.5:9000/logs/host-a/cold/</endpoint>\n                <access_key_id>AK</access_key_id>\n                <secret_access_key>s&amp;&lt;k&gt;</secret_access_key>\n                <region>eu-west-1</region>\n                <skip_access_check>true</skip_access_check>\n            </cold2_s3>",
		"<cold2>\n                <type>cache</type>\n                <disk>cold2_s3</disk>\n                <skip_access_check>true</skip_access_check>\n                <path>/var/lib/logline/clickhouse/cache/cold2/</path>\n                <max_size>8589934592</max_size>\n            </cold2>",
		"<disk>data2</disk>\n                        <load_balancing>least_used</load_balancing>\n                    </default>\n                    <cold>\n                        <disk>cold</disk>\n                        <perform_ttl_move_on_insert>0</perform_ttl_move_on_insert>\n                        <max_data_part_size_bytes>1</max_data_part_size_bytes>\n                    </cold>\n                    <cold2>\n                        <disk>cold2</disk>\n                        <perform_ttl_move_on_insert>0</perform_ttl_move_on_insert>\n                    </cold2>\n                </volumes>",
	} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %q in\n%s", want, x)
		}
	}
	if d := DisksDropIn(p, st); !strings.Contains(d, "ReadWritePaths=-/mnt/data2/clickhouse\nReadWritePaths=-/mnt/cold/clickhouse\n") || strings.Contains(d, "cold2") {
		t.Errorf("drop-in:\n%s", d)
	}
	if st.ColdVolume() != "cold2" || st.nextTierName() != "cold3" || (Storage{}).nextTierName() != "cold" || (Storage{}).ColdVolume() != "" {
		t.Errorf("volume %q, next %q", st.ColdVolume(), st.nextTierName())
	}
	aws := StorageTier{Kind: TierS3, S3: &TierBucket{Bucket: "b"}}
	if got := aws.endpointURL(); got != "https://s3.us-east-1.amazonaws.com/b/" {
		t.Errorf("aws endpoint = %q", got)
	}
}

// The hot window's fit and the suggested window: six tenths of what the
// host's disks have for events, bounded by the default retention, and
// seven days before a day has been measured.
func TestHotWindow(t *testing.T) {
	s := &StorageStatus{Daily: 10 * gib, Free: 100 * gib, Disks: []DiskStatus{
		{Name: "default", Volume: "default", Free: 100 * gib, Bytes: 50 * gib},
		{Name: "cold", Volume: "cold", Bytes: 400 * gib, Unbounded: true},
	}}
	fit := hotWindowFit(s, 7)
	if fit.Local != 150*gib || fit.Need != 70*gib || fit.Share() < 46 || fit.Share() > 47 {
		t.Errorf("fit: %+v share %.1f", fit, fit.Share())
	}
	if got := SuggestHotDays(s, 0); got != 9 {
		t.Errorf("suggested %d days, want 9", got)
	}
	if got := SuggestHotDays(s, 5); got != 5 {
		t.Errorf("suggested %d days with a 5-day retention, want 5", got)
	}
	if got := SuggestHotDays(&StorageStatus{}, 0); got != 7 {
		t.Errorf("suggested %d days without a measured day, want 7", got)
	}
	if got := SuggestHotDays(&StorageStatus{Daily: 10 * gib, Free: gib}, 0); got != 1 {
		t.Errorf("suggested %d days on a tiny disk, want 1", got)
	}
	ts := TierStatuses(Storage{Tiers: []StorageTier{{Name: "cold", Kind: TierS3, S3: &TierBucket{Bucket: "b", Prefix: "p"}}}}, s)
	if len(ts) != 1 || !ts[0].Known || !ts[0].Unbounded || ts[0].Bytes != 400*gib || ts[0].Location != "s3://b/p" {
		t.Errorf("tier status: %+v", ts)
	}
	if !unbounded(float64(18446744073709551615)) || unbounded(float64(1<<40)) || unbounded("x") {
		t.Error("unbounded misreads a size")
	}
}

// A rehearsal of add-tier writes the three files with the tier and runs
// nothing; a second tier is refused while one is active, and a retired
// one lets the next in under the next name.
func TestAddTierRehearsal(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	if err := os.MkdirAll(p.On("/mnt/cold"), 0o755); err != nil {
		t.Fatal(err)
	}
	ops := &StorageOps{P: p, Sys: sys, DB: "logline"}
	tier, err := ops.AddTier(context.Background(), TierSpec{Kind: TierPath, Path: "/mnt/cold"})
	if err != nil || tier.Name != "cold" || tier.Kind != TierPath {
		t.Fatalf("add: %+v %v", tier, err)
	}
	st, err := LoadStorage(p)
	if err != nil || len(st.Tiers) != 1 || st.ColdVolume() != "cold" {
		t.Fatalf("state: %+v %v", st, err)
	}
	x, _ := os.ReadFile(p.ClickHouseStorageConfig())
	if !strings.Contains(string(x), "<cold>\n                        <disk>cold</disk>") {
		t.Errorf("storage.xml:\n%s", x)
	}
	if _, err := ops.AddTier(context.Background(), TierSpec{Kind: TierS3, S3: &s3.Config{Bucket: "bkt", AccessKey: "a", SecretKey: "s"}}); err == nil || !strings.Contains(err.Error(), "already in place") {
		t.Errorf("a second tier: %v", err)
	}
	if _, err := ops.RetireTier(context.Background(), "cold"); err != nil {
		t.Fatal(err)
	}
	tier, err = ops.AddTier(context.Background(), TierSpec{Kind: TierS3, S3: &s3.Config{Endpoint: "http://10.0.0.5:9000", Bucket: "bkt", AccessKey: "a", SecretKey: "s"}, NoProbe: true})
	if err != nil || tier.Name != "cold2" || tier.S3 == nil || tier.CacheBytes <= 0 {
		t.Fatalf("second add: %+v %v", tier, err)
	}
	st, _ = LoadStorage(p)
	if st.ColdVolume() != "cold2" || !st.Tiers[0].Retired {
		t.Errorf("state after: %+v", st)
	}
	x, _ = os.ReadFile(p.ClickHouseStorageConfig())
	if !strings.Contains(string(x), "<max_data_part_size_bytes>1</max_data_part_size_bytes>") || !strings.Contains(string(x), "<cold2_s3>") {
		t.Errorf("storage.xml after:\n%s", x)
	}
	if _, err := ops.RetireTier(context.Background(), "nothing"); err == nil {
		t.Error("retiring a tier that does not exist passed")
	}
}

// The disks check: a missing directory fails for a live disk and warns
// for a retired one, each with the command that fixes it; a present one
// says nothing.
func TestStorageDisksCheck(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	st := Storage{Disks: []StorageDisk{{Name: "data2", Path: "/mnt/data2"}, {Name: "data3", Path: "/mnt/data3", Retired: true}, {Name: "data4", Path: "/mnt/data4"}}}
	if err := os.MkdirAll(p.On("/mnt/data4/clickhouse"), 0o755); err != nil {
		t.Fatal(err)
	}
	ops := &StorageOps{P: p, Sys: &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}}
	if err := ops.write(st); err != nil {
		t.Fatal(err)
	}
	c := &checker{p: p, sys: ops.Sys}
	c.storageDisks()
	if len(c.r) != 2 {
		t.Fatalf("checks: %+v", c.r)
	}
	if c.r[0].Status != "fail" || !strings.Contains(c.r[0].Message, "disk data2: ") || !strings.Contains(c.r[0].Fix, "mount /mnt/data2 ") {
		t.Errorf("live disk missing: %+v", c.r[0])
	}
	if c.r[1].Status != "warn" || !strings.Contains(c.r[1].Message, "retired disk data3: ") || !strings.Contains(c.r[1].Fix, "mkdir -p "+p.Host(p.On("/mnt/data3/clickhouse"))) {
		t.Errorf("retired disk missing: %+v", c.r[1])
	}
}

// In a rehearsal, add-disk writes the disk's directory, the config, the
// drop-in and the state, names disks in order, and refuses a path twice.
func TestAddDiskRehearsal(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	ops := &StorageOps{P: p, Sys: &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}}
	for _, m := range []string{"mnt/a", "mnt/b"} {
		if err := os.MkdirAll(filepath.Join(root, m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d, err := ops.AddDisk(context.Background(), "/mnt/a", false)
	if err != nil || d.Name != "data2" {
		t.Fatalf("first: %+v %v", d, err)
	}
	if d, err := ops.AddDisk(context.Background(), "/mnt/b", false); err != nil || d.Name != "data3" {
		t.Fatalf("second: %+v %v", d, err)
	}
	if _, err := ops.AddDisk(context.Background(), "/mnt/a", false); err == nil || !strings.Contains(err.Error(), "already disk data2") {
		t.Errorf("twice: %v", err)
	}
	if _, err := ops.AddDisk(context.Background(), "/mnt/missing", false); err == nil {
		t.Error("a missing path accepted")
	}
	// The same directory under another name, or one inside or around
	// the data directory or an added disk, is refused even with --force.
	for _, m := range []string{"mnt/a/sub", "var/lib/logline/clickhouse/store"} {
		if err := os.MkdirAll(filepath.Join(root, m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{
		"/mnt/a/sub":                        "is inside disk data2",
		"/mnt":                              "contains disk data2",
		"/var/lib/logline/clickhouse":       "is ClickHouse's data directory",
		"/var/lib/logline/clickhouse/store": "is inside ClickHouse's data directory",
		"/var/lib/logline":                  "contains ClickHouse's data directory",
	} {
		if _, err := ops.AddDisk(context.Background(), path, true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(root, "mnt/a"), filepath.Join(root, "mnt/alias")); err != nil {
			t.Fatal(err)
		}
		if _, err := ops.AddDisk(context.Background(), "/mnt/alias", true); err == nil || !strings.Contains(err.Error(), "is already disk data2") {
			t.Errorf("a symlink to an added disk: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "mnt/a/clickhouse")); err != nil {
		t.Errorf("the disk's directory: %v", err)
	}
	x, _ := os.ReadFile(p.ClickHouseStorageConfig())
	if !strings.Contains(string(x), filepath.ToSlash(filepath.Join(root, "mnt/b/clickhouse"))+"/") {
		t.Errorf("config:\n%s", x)
	}
	if _, err := os.Stat(p.ClickHouseDisksDropIn()); err != nil {
		t.Errorf("drop-in: %v", err)
	}
	st, err := LoadStorage(p)
	if err != nil || len(st.Disks) != 2 {
		t.Errorf("state: %+v %v", st, err)
	}
	if err := ops.RetireDisk(context.Background(), "data2", nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := LoadStorage(p); !st.Disks[0].Retired || st.Disks[1].Retired {
		t.Errorf("retired: %+v", st)
	}
	if err := ops.RetireDisk(context.Background(), "nope", nil); err == nil {
		t.Error("an unknown disk retired")
	}
}

// fakeDisks is a ClickHouse stand-in for Move: two disks whose use the
// moves change, the parts on each, and the MOVE PART statements seen.
type fakeDisks struct {
	mu    sync.Mutex
	used  map[string]int64 // bytes used of 1000
	parts map[string]string
	size  map[string]int64
	moved []string
	gone  map[string]bool   // parts merged away: MOVE PART says no such part
	bad   map[string]bool   // parts ClickHouse refuses to move for another reason
	old   map[string]string // outdated parts (active = 0) and the disk each sits on
	ret   map[string]bool   // retired disks
}

func (f *fakeDisks) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	q := string(b)
	onDisk := func(disk string) bool { return strings.Contains(q, "disk_name = '"+disk+"'") }
	switch {
	case strings.Contains(q, "countIf(active)"):
		active, outdated := 0, 0
		for _, d := range f.parts {
			if onDisk(d) {
				active++
			}
		}
		for _, d := range f.old {
			if onDisk(d) {
				outdated++
			}
		}
		fmt.Fprintf(w, "[\"a\",\"o\"]\n[\"UInt64\",\"UInt64\"]\n[\"%d\",\"%d\"]\n", active, outdated)
	case strings.Contains(q, "FROM system.moves"):
		io.WriteString(w, "[\"n\"]\n[\"UInt64\"]\n[\"0\"]\n")
	case strings.Contains(q, "FROM system.disks"):
		io.WriteString(w, "[\"name\",\"free\",\"total\",\"keep\"]\n[\"String\",\"UInt64\",\"UInt64\",\"UInt64\"]\n")
		for _, d := range []string{"data2", "default"} {
			keep := int64(0)
			if f.ret[d] {
				keep = retiredKeepFree
			}
			fmt.Fprintf(w, "[%q,\"%d\",\"1000\",\"%d\"]\n", d, 1000-f.used[d], keep)
		}
	case strings.Contains(q, "FROM system.parts"):
		io.WriteString(w, "[\"name\",\"bytes\"]\n[\"String\",\"UInt64\"]\n")
		for _, name := range []string{"p1", "p2", "p3", "p4", "p5", "p6"} {
			if strings.Contains(q, "disk_name = '"+f.parts[name]+"'") {
				fmt.Fprintf(w, "[%q,\"%d\"]\n", name, f.size[name])
			}
		}
	case strings.Contains(q, "MOVE PART"):
		var part, to string
		fmt.Sscanf(q[strings.Index(q, "MOVE PART"):], "MOVE PART '%2s' TO DISK '%s", &part, &to)
		to = strings.TrimSuffix(to, "'")
		if f.gone[part] {
			w.WriteHeader(500)
			io.WriteString(w, "Code: 232. DB::Exception: No part "+part+" in committed state. (NO_SUCH_DATA_PART)")
			return
		}
		if f.bad[part] {
			w.WriteHeader(500)
			io.WriteString(w, "Code: 243. DB::Exception: Not enough space for moving part "+part+". (NOT_ENOUGH_SPACE)")
			return
		}
		from := f.parts[part]
		f.used[from] -= f.size[part]
		f.used[to] += f.size[part]
		f.parts[part] = to
		f.moved = append(f.moved, part+"->"+to)
		io.WriteString(w, "")
	default:
		t := fmt.Sprintf("unexpected query: %s", q)
		w.WriteHeader(500)
		io.WriteString(w, t)
	}
}

func TestMove(t *testing.T) {
	f := &fakeDisks{used: map[string]int64{"default": 800, "data2": 0},
		parts: map[string]string{"p1": "default", "p2": "default", "p3": "default", "p4": "default", "p5": "default", "p6": "default"},
		size:  map[string]int64{"p1": 100, "p2": 100, "p3": 100, "p4": 100, "p5": 100, "p6": 100},
		gone:  map[string]bool{"p2": true}, bad: map[string]bool{"p4": true}, old: map[string]string{}, ret: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	ops := &StorageOps{Client: client, DB: "logline"}
	// Rebalance: oldest first, skipping the part that merged away, until
	// the disks are within 10% of each other. The part ClickHouse refused
	// for another reason is left and makes the run fail, after the rest
	// moved.
	moves, err := ops.Move(context.Background(), MoveOptions{}, nil)
	if err == nil || !strings.Contains(err.Error(), "1 parts could not be moved") || !strings.Contains(err.Error(), "p4: ") {
		t.Fatalf("a refused move: %v", err)
	}
	if got := strings.Join(f.moved, " "); got != "p1->data2 p3->data2 p5->data2 p6->data2" || len(moves) != 4 {
		t.Errorf("rebalance: %s", got)
	}
	// Drain data2: everything back, the retired disk takes nothing.
	f.moved = nil
	f.ret["data2"] = true
	if _, err := ops.Move(context.Background(), MoveOptions{Drain: "data2"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.moved, " "); got != "p1->default p3->default p5->default p6->default" || f.used["data2"] != 0 {
		t.Errorf("drain: %s, data2 holds %d", got, f.used["data2"])
	}
	// What is left on the drained disk: an outdated part ClickHouse has
	// not removed yet keeps it from being reported empty.
	f.old["p1"] = "data2"
	if left, err := ops.DiskLeft(context.Background(), "data2"); err != nil || left.Empty() || left != (DiskLeft{Outdated: 1}) {
		t.Errorf("left with an outdated part: %+v %v", left, err)
	}
	delete(f.old, "p1")
	if left, err := ops.DiskLeft(context.Background(), "data2"); err != nil || !left.Empty() {
		t.Errorf("left: %+v %v", left, err)
	}
	// Draining the only disk that could take parts is refused.
	if _, err := ops.Move(context.Background(), MoveOptions{Drain: "default"}, nil); err == nil || !strings.Contains(err.Error(), "no disk left") {
		t.Errorf("drain the last disk: %v", err)
	}
}

// An answer of an unexpected shape (a narrower row) is no panic: the
// Health page runs this in the engine.
func TestReadStorageOddAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"x\"]\n[\"String\"]\n[\"1\"]\n")
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ReadStorage(context.Background(), client, "logline")
	if err != nil || s == nil {
		t.Fatalf("%+v %v", s, err)
	}
}

// When ClickHouse does not come back with the new disk, add-disk puts
// the previous storage.xml, drop-in and storage.json back (removing them
// when there were none), restarts ClickHouse on them and leaves the
// directory. When the table does not move to the policy afterwards, the
// disk stays and the error names the retry.
func TestAddDiskRollback(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	for _, m := range []string{"mnt/a", "mnt/b"} {
		if err := os.MkdirAll(filepath.Join(root, m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var known []string // the disks the fake ClickHouse came back with
	alterFails := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := string(b)
		switch {
		case strings.Contains(q, "FROM system.disks"):
			io.WriteString(w, "[\"x\"]\n[\"UInt8\"]\n")
			for _, d := range known {
				if strings.Contains(q, "'"+d+"'") {
					io.WriteString(w, "[1]\n")
				}
			}
		case strings.Contains(q, "FROM system.tables"):
			io.WriteString(w, "[\"policy\"]\n[\"String\"]\n[\"default\"]\n")
		case strings.Contains(q, "MODIFY SETTING storage_policy"):
			if alterFails {
				w.WriteHeader(500)
				io.WriteString(w, "Code: 36. DB::Exception: no. (BAD_ARGUMENTS)")
			}
		default:
			w.WriteHeader(500)
			io.WriteString(w, "unexpected query: "+q)
		}
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	restarts, failNext := 0, true
	ops := &StorageOps{P: p, Sys: &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}, Client: client, DB: "logline",
		Restart: func(context.Context) error {
			restarts++
			if failNext {
				failNext = false
				return errors.New("unit failed")
			}
			return nil
		}}
	ctx := context.Background()
	files := []string{p.ClickHouseStorageConfig(), p.ClickHouseDisksDropIn(), p.StorageState()}
	// The restart fails: nothing was there before, so nothing is left.
	if _, err := ops.AddDisk(ctx, "/mnt/a", false); err == nil || !strings.Contains(err.Error(), "unit failed") || !strings.Contains(err.Error(), "previous configuration is back") {
		t.Fatalf("a failed restart: %v", err)
	}
	if restarts != 2 {
		t.Errorf("restarts: %d, want the failed one and the one on the previous configuration", restarts)
	}
	for _, f := range files {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", f, err)
		}
	}
	if _, err := os.Stat(p.On("/mnt/a/clickhouse")); err != nil {
		t.Errorf("the directory should stay: %v", err)
	}
	// ClickHouse comes back without the disk: the same.
	if _, err := ops.AddDisk(ctx, "/mnt/a", false); err == nil || !strings.Contains(err.Error(), "restarted without disk data2") || !strings.Contains(err.Error(), "previous configuration is back") {
		t.Fatalf("a restart without the disk: %v", err)
	}
	if st, _ := LoadStorage(p); len(st.Disks) != 0 {
		t.Errorf("state after a rolled-back add: %+v", st)
	}
	// The disk is there but the table will not move: the add stands.
	known, alterFails = []string{"data2"}, true
	if d, err := ops.AddDisk(ctx, "/mnt/a", false); err == nil || !strings.Contains(err.Error(), "use-policy") || d.Name != "data2" {
		t.Fatalf("a failed policy switch: %+v %v", d, err)
	}
	if st, _ := LoadStorage(p); len(st.Disks) != 1 {
		t.Errorf("state after a failed policy switch: %+v", st)
	}
	// A second disk that fails puts the first disk's files back as they were.
	before := map[string][]byte{}
	for _, f := range files {
		before[f], _ = os.ReadFile(f)
	}
	failNext = true
	if _, err := ops.AddDisk(ctx, "/mnt/b", false); err == nil {
		t.Fatal("a failed second add succeeded")
	}
	for _, f := range files {
		if after, _ := os.ReadFile(f); !bytes.Equal(before[f], after) {
			t.Errorf("%s not put back:\n%s", f, after)
		}
	}
}
