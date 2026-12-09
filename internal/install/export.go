// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/retention"
)

// ---- exporting expiring events ----------------------------------------------------------
// An exported index's days are written as Parquet to the backup target
// before they leave the events table (docs/RETENTION.md, "Exporting
// expiring events"; D133-3 to 5). The nightly backup run does it, as
// root, on the node that backs up the shard: it holds the target's
// credentials and the passphrase. The target's listing is the record of
// what was exported.

// ExportPrefix is where exports sit on the target.
const ExportPrefix = "exports/"

// ExportedDay is one day written to the target.
type ExportedDay struct {
	Index string `json:"index"`
	Day   string `json:"day"`
	Rows  int64  `json:"rows"`
	Bytes int64  `json:"bytes"`
	Key   string `json:"key"`
}

// ExportStatus is the last export run, kept beside the backup status
// for doctor.
type ExportStatus struct {
	Time     time.Time     `json:"time"`
	Location string        `json:"location,omitempty"`
	Exported []ExportedDay `json:"exported,omitempty"`
	// Missed are days ("web 2026-10-01") that began to leave the table
	// before they were exported: the export holds only what was left, or
	// nothing.
	Missed []string `json:"missed,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// ExportStatusFile is where the last run is recorded.
func (p Paths) ExportStatusFile() string { return filepath.Join(p.Data(), "export-status.json") }

// ReadExportStatus reads the last export run.
func ReadExportStatus(p Paths) (ExportStatus, error) {
	var st ExportStatus
	err := readJSON(p.ExportStatusFile(), &st)
	return st, err
}

// exportKey is a day's object: exports/<index>/<day>.parquet, with the
// shard on a cluster of shards, where each shard exports its own events.
func exportKey(index, day string, shard int) string {
	if shard > 0 {
		return fmt.Sprintf("%s%s/%s.shard-%d.parquet", ExportPrefix, index, day, shard)
	}
	return fmt.Sprintf("%s%s/%s.parquet", ExportPrefix, index, day)
}

var exportKeyRe = regexp.MustCompile(`^exports/([a-z0-9_][a-z0-9_-]{0,62})/(\d{4}-\d\d-\d\d)(?:\.shard-(\d+))?\.parquet$`)

// ExportOptions set up one run.
type ExportOptions struct {
	Client *ch.Client // nil: the installed engine's
	Target *BackupTarget
	// Shard is this node's shard on a cluster of shards, 0 otherwise.
	Shard int
	// Policy is the retention policy; nil reads it from the engine's
	// state.
	Policy *retention.Policy
	Now    time.Time
	// DB is the events table's database; "" is logline.
	DB string
}

// ExportExpiring writes every day of an exported index that is past its
// retention, still in the table, and not on the target yet. A day is due
// once all of it is past the index's retention, and stays in the table
// ExportMarginDays more (the TTL waits), so a night or two the run did
// not happen are caught up; a day already leaving the table when it is
// first seen is exported with what is left and reported as missed.
func ExportExpiring(ctx context.Context, log *Log, p Paths, opt ExportOptions) (ExportStatus, error) {
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	if opt.DB == "" {
		opt.DB = "logline"
	}
	st := ExportStatus{Time: opt.Now.UTC()}
	if opt.Target == nil {
		return st, errors.New("no backup target: exports go to the backup target (logline backup target set)")
	}
	st.Location = opt.Target.Location()
	client := opt.Client
	var err error
	if client == nil {
		if client, err = installedClient(p); err != nil {
			return st, err
		}
	}
	pol := opt.Policy
	if pol == nil {
		store, _, err := OpenState(ctx, p, client)
		if err != nil {
			return st, err
		}
		got, _, err := retention.Read(store)
		store.Close()
		if err != nil {
			return st, err
		}
		pol = &got
	}
	if len(pol.Export) == 0 {
		return st, nil
	}
	s, err := opt.Target.open()
	if err != nil {
		return st, err
	}
	defer s.Close()
	var sealer *backup.Sealer
	if len(opt.Target.Passphrase) > 0 {
		if sealer, err = backup.NewSealer(opt.Target.Passphrase); err != nil {
			return st, fmt.Errorf("the backup passphrase: %w", err)
		}
	}
	today := opt.Now.UTC().Truncate(24 * time.Hour)
	for _, index := range pol.Normalized().Export {
		days := pol.Days(index)
		if days <= 0 {
			continue // kept forever: nothing leaves
		}
		// Oldest first: the day closest to leaving the table goes first.
		for k := retention.ExportMarginDays; k >= 1; k-- {
			day := today.AddDate(0, 0, -days-k)
			name := day.Format("2006-01-02")
			key := exportKey(index, name, opt.Shard)
			if _, err := s.Head(ctx, key); err == nil {
				continue
			} else if !errors.Is(err, errStoreNotFound) {
				return st, fmt.Errorf("%s: %w", key, err)
			}
			rows, err := dayRows(ctx, client, opt.DB, index, day)
			if err != nil {
				return st, err
			}
			if rows == 0 {
				continue
			}
			if k == retention.ExportMarginDays {
				// This day's first events are past retention plus the
				// margin: some may have left already.
				st.Missed = append(st.Missed, index+" "+name)
				log.Warnf("%s %s is already leaving the events table; exporting the %d events left", index, name, rows)
			}
			n, err := exportDay(ctx, p, s, sealer, client, opt.DB, index, day, key)
			if err != nil {
				return st, fmt.Errorf("exporting %s %s: %w", index, name, err)
			}
			st.Exported = append(st.Exported, ExportedDay{Index: index, Day: name, Rows: rows, Bytes: n, Key: key})
			log.Infof("exported %s %s: %d events, %s, to %s", index, name, rows, Human(n), key)
		}
	}
	return st, nil
}

func dayFilter(index string, day time.Time) string {
	return fmt.Sprintf("`index` = '%s' AND `_time` >= toDateTime64('%s', 3, 'UTC') AND `_time` < toDateTime64('%s', 3, 'UTC')",
		strings.ReplaceAll(index, "'", ""), day.Format("2006-01-02 15:04:05"), day.AddDate(0, 0, 1).Format("2006-01-02 15:04:05"))
}

func dayRows(ctx context.Context, client *ch.Client, db, index string, day time.Time) (int64, error) {
	res, err := client.Query(ctx, "SELECT count() FROM `"+db+"`.`events` WHERE "+dayFilter(index, day))
	if err != nil {
		return 0, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) == 0 {
		return 0, nil
	}
	return toInt64(res.Rows[0][0]), nil
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case uint64:
		return int64(x)
	case string:
		var n int64
		fmt.Sscan(x, &n) // best effort: a count that does not read is 0
		return n
	}
	return 0
}

// exportDay writes one day as Parquet to a file beside the backups,
// checks it is whole, and puts it (sealed when backups are) under key.
func exportDay(ctx context.Context, p Paths, s store, sealer *backup.Sealer, client *ch.Client, db, index string, day time.Time, key string) (int64, error) {
	f, err := os.CreateTemp(p.Backups(), ".export-*.parquet")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	sql := "SELECT * FROM `" + db + "`.`events` WHERE " + dayFilter(index, day) + " ORDER BY `_time` FORMAT Parquet"
	bw := bufio.NewWriterSize(f, 1<<20)
	n, err := client.QueryTo(ctx, sql, bw)
	if err != nil {
		return 0, err
	}
	if err := bw.Flush(); err != nil {
		return 0, err
	}
	// A Parquet file starts and ends with PAR1; a stream cut short does
	// not end so.
	if n < 8 {
		return 0, fmt.Errorf("ClickHouse sent %d bytes", n)
	}
	tail := make([]byte, 4)
	if _, err := f.ReadAt(tail, n-4); err != nil || !bytes.Equal(tail, []byte("PAR1")) {
		return 0, fmt.Errorf("the Parquet file ClickHouse sent is not whole (%d bytes)", n)
	}
	return putFile(ctx, s, sealer, key, f)
}

// putFile puts a file under key, sealed when sealer is set, and checks
// the target holds it whole; it returns the bytes stored.
func putFile(ctx context.Context, s store, sealer *backup.Sealer, key string, f *os.File) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	body := func() (io.Reader, error) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		return bufio.NewReaderSize(f, 1<<20), nil
	}
	if sealer != nil {
		prefix, err := backup.NoncePrefix()
		if err != nil {
			return 0, err
		}
		plain := body
		body = func() (io.Reader, error) {
			r, err := plain()
			if err != nil {
				return nil, err
			}
			return sealer.Reader(r, prefix), nil
		}
		size = backup.SealedSize(size)
	}
	r, err := body()
	if err != nil {
		return 0, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return 0, err
	}
	if r, err = body(); err != nil {
		return 0, err
	}
	if err := s.Put(ctx, key, r, size, hex.EncodeToString(h.Sum(nil))); err != nil {
		return 0, err
	}
	got, err := s.Head(ctx, key)
	if err != nil {
		return 0, fmt.Errorf("%s did not read back: %w", key, err)
	}
	if got != size {
		return 0, fmt.Errorf("%s: the target holds %d bytes, %d were sent", key, got, size)
	}
	return size, nil
}

// RunExport runs the export with this host's policy, shard and target
// and records the outcome for doctor; a policy that exports nothing does
// nothing and reports false. A failure is a warning: the backup it follows stands.
func RunExport(ctx context.Context, log *Log, p Paths, sys *Sys, client *ch.Client, target *BackupTarget) (ExportStatus, bool) {
	var err error
	if client == nil {
		if client, err = installedClient(p); err != nil {
			log.Warnf("the export of expiring events: %v", err)
			return ExportStatus{Error: err.Error()}, true
		}
	}
	store, _, err := OpenState(ctx, p, client)
	if err != nil {
		log.Warnf("the export of expiring events: %v", err)
		return ExportStatus{Error: err.Error()}, true
	}
	pol, _, err := retention.Read(store)
	store.Close()
	if err != nil {
		log.Warnf("the export of expiring events: %v", err)
		return ExportStatus{Error: err.Error()}, true
	}
	if len(pol.Export) == 0 {
		return ExportStatus{}, false
	}
	shard := 0
	if loc, ok, lerr := LoadCluster(p); lerr == nil && ok && loc.Sharded() {
		if self := loc.Self(); self != nil {
			shard = self.Shard
		}
	}
	log.Phase("Export of expiring events")
	st, err := ExportExpiring(ctx, log, p, ExportOptions{Client: client, Target: target, Shard: shard, Policy: &pol})
	if err != nil {
		st.Error = err.Error()
		log.Warnf("the export of expiring events: %v; the next night tries again while the days are in the table", err)
	} else if len(st.Exported) == 0 {
		log.Infof("no day of %s is due for export", strings.Join(pol.Normalized().Export, ", "))
	}
	if werr := writeExportStatus(p, sys, st); werr != nil {
		log.Warnf("the export status: %v", werr)
	}
	return st, true
}

// writeExportStatus records a run as the backup status is recorded:
// readable by the engine's group, for doctor and the Health page.
func writeExportStatus(p Paths, sys *Sys, st ExportStatus) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	quiet := &Sys{Log: &Log{}, Rehearsal: sys.Rehearsal}
	return quiet.WriteFile(p.ExportStatusFile(), append(data, '\n'), 0o640, "", EngineUser)
}

// ExportInfo is one exported day on the target.
type ExportInfo struct {
	Index string
	Day   string
	Shard int
	Key   string
	Size  int64
}

// ListExports lists the exported days on the target, of one index or
// all ("").
func ListExports(ctx context.Context, t *BackupTarget, index string) ([]ExportInfo, error) {
	s, err := t.open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	prefix := ExportPrefix
	if index != "" {
		prefix += index + "/"
	}
	objs, err := s.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var out []ExportInfo
	for _, o := range objs {
		m := exportKeyRe.FindStringSubmatch(o.Key)
		if m == nil {
			continue
		}
		e := ExportInfo{Index: m[1], Day: m[2], Key: o.Key, Size: o.Size}
		fmt.Sscan(m[3], &e.Shard) // best effort: no shard reads as 0
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Index != out[j].Index {
			return out[i].Index < out[j].Index
		}
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].Shard < out[j].Shard
	})
	return out, nil
}

// FetchExport writes an exported day (each shard's, on a cluster of
// shards) as Parquet files named after outPath: the file itself, or with
// ".shard-N" before ".parquet" when there are several. A sealed export
// is opened with the backup passphrase. It returns the files written.
func FetchExport(ctx context.Context, t *BackupTarget, index, day, outPath string) ([]string, error) {
	all, err := ListExports(ctx, t, index)
	if err != nil {
		return nil, err
	}
	var want []ExportInfo
	for _, e := range all {
		if e.Day == day {
			want = append(want, e)
		}
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("no export of %s on %s at %s", index, day, t.Location())
	}
	s, err := t.open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var written []string
	for _, e := range want {
		out := outPath
		if len(want) > 1 || e.Shard > 0 {
			out = strings.TrimSuffix(outPath, ".parquet") + fmt.Sprintf(".shard-%d.parquet", e.Shard)
		}
		if err := fetchTo(ctx, s, t, e.Key, out); err != nil {
			return written, err
		}
		written = append(written, out)
	}
	return written, nil
}

func fetchTo(ctx context.Context, s store, t *BackupTarget, key, out string) error {
	rc, err := getObjectAny(ctx, s, t, key)
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- the export's file, which the operator names
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, rc); err != nil {
		f.Close()
		os.Remove(out)
		return fmt.Errorf("%s: %w", key, err)
	}
	return f.Close()
}
