// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/s3"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/sftp"
)

// Copies off the host. A backup target, kept in /etc/logline/backup-
// target.json with its secrets sealed under the master key, names where
// the copies go: an S3-compatible bucket (`s3`), a directory on this
// host that is a mounted share or a second disk (`path`), or a directory
// on another host reached over SFTP (`sftp`). After every backup that
// worked, the archive and the files of the ClickHouse part are copied
// there under the backup's name, each object checked back by size and
// checksum; retention removes the copies of the backups it prunes.
// `logline backup list --remote` lists the target, and `logline restore
// --from-remote <name>` fetches both parts onto the host, verifies every
// checksum against the manifest, and restores exactly as a local
// backup: ClickHouse never sees the target or its credentials.

// Target kinds. TargetNone is not a target: it records that the operator
// chose to keep backups on this host alone, so doctor stops asking.
const (
	TargetS3   = "s3"
	TargetPath = "path"
	TargetSFTP = "sftp"
	TargetNone = "none"
)

// BackupTarget is backup-target.json.
type BackupTarget struct {
	Type string `json:"type"` // s3, path or sftp

	// s3: the bucket and how to sign for it.
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	// SecretKey is sealed with the master key on disk; ReadBackupTarget
	// and the store get it in the clear.
	SecretKey string `json:"secret_key,omitempty"`

	// path and sftp: the directory the copies go under (absolute on this
	// host; on the other host, absolute or relative to the account's
	// SFTP root). MountPoint records that the directory was a mount
	// point when the target was set, so a copy notices the share gone.
	Path       string `json:"path,omitempty"`
	MountPoint bool   `json:"mount_point,omitempty"`

	// sftp: the other host and the account. PrivateKey (PEM) or Password
	// signs in, sealed on disk; HostKey is the host's public key, pinned
	// when the target was set.
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"user,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Password   string `json:"password,omitempty"`
	HostKey    string `json:"host_key,omitempty"`

	// ClickHouse says the ClickHouse part is copied too (the default);
	// false copies the archive alone.
	ClickHouse bool      `json:"clickhouse"`
	UpdatedAt  time.Time `json:"updated_at"`

	// Passphrase is the backup passphrase (docs/BACKUP.md, "Encryption"):
	// copies to the target are sealed with it and sealed objects read
	// from the target open with it. It is never in the target's file;
	// ReadBackupTarget takes it from the host's passphrase file, and a
	// restore onto a fresh host from --passphrase-file.
	Passphrase []byte `json:"-"`

	// AllowUnsealed lets a fetch take an object the target holds in the
	// clear although the target has a passphrase (`logline restore
	// --allow-unsealed`, root on the host alone): a backup made before
	// the passphrase was set. Without it such an object is refused,
	// since anyone who can write the target could have put it there.
	AllowUnsealed bool `json:"-"`
}

// BackupTargetFile is the target's path under /etc/logline.
func (p Paths) BackupTargetFile() string { return filepath.Join(p.Etc(), "backup-target.json") }

// Location is the target as people write it: s3://bucket/prefix, the
// directory, or sftp://user@host/path.
func (t *BackupTarget) Location() string {
	switch t.Type {
	case TargetPath:
		return t.Path
	case TargetSFTP:
		u := "sftp://" + t.User + "@" + t.Host
		if t.Port != 0 && t.Port != 22 {
			u = "sftp://" + t.User + "@" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
		}
		if t.Path == "" || t.Path == "." {
			return u
		}
		if strings.HasPrefix(t.Path, "/") {
			return u + t.Path
		}
		return u + "/~/" + t.Path
	default:
		return t.s3Config().Location()
	}
}

func (t *BackupTarget) s3Config() s3.Config {
	return s3.Config{Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, Prefix: t.Prefix, AccessKey: t.AccessKey, SecretKey: t.SecretKey}
}

func (t *BackupTarget) sftpConfig() sftp.Config {
	return sftp.Config{Host: t.Host, Port: t.Port, User: t.User, PrivateKey: t.PrivateKey, Password: t.Password, HostKey: t.HostKey}
}

// Validate checks the target without talking to it.
func (t *BackupTarget) Validate() error {
	switch t.Type {
	case TargetS3:
		return t.s3Config().Validate()
	case TargetPath:
		if !filepath.IsAbs(t.Path) {
			return fmt.Errorf("path %q: an absolute directory is needed", t.Path)
		}
		st, err := os.Stat(t.Path)
		if err != nil {
			return fmt.Errorf("path %s: %w (a mounted share or a second disk; make the directory first)", t.Path, err)
		}
		if !st.IsDir() {
			return fmt.Errorf("path %s is not a directory", t.Path)
		}
		return nil
	case TargetSFTP:
		if t.Path == "" {
			return errors.New("a directory on the other host is needed (--path)")
		}
		if strings.Contains(t.Path, "\\") {
			return fmt.Errorf("path %q: slashes, not backslashes", t.Path)
		}
		return t.sftpConfig().Validate()
	}
	return fmt.Errorf("target type %q: s3, path or sftp", t.Type)
}

// Check looks at the target's relation to this install when it is set:
// a path under the data or configuration directories is refused (a
// backup there is no backup), as is one under Logline's programs, logs or
// runtime directory, where ClickHouse's or the engine's user writes or
// root starts programs from (#417, D417-18); a path on the same disk as the data is
// allowed with a warning, since it does not survive the disk. It also
// records whether the path is a mount point.
func (t *BackupTarget) Check(p Paths) ([]string, error) {
	if t.Type != TargetPath {
		return nil, nil
	}
	if err := CheckBackupTargetPath(t.Path); err != nil {
		return nil, err
	}
	for _, under := range []string{p.Data(), p.Etc()} {
		if rel, err := filepath.Rel(under, t.Path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%s is inside %s, which is what the backups protect; a mounted share or a second disk is the point of a target", t.Path, p.Host(under))
		}
	}
	for _, under := range []string{filepath.Dir(p.OptBin()), p.Logs(), p.Run(), p.Cache()} {
		if rel, err := filepath.Rel(under, t.Path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%s is inside %s, which Logline itself uses; a mounted share or a second disk is the point of a target", t.Path, p.Host(under))
		}
	}
	var warnings []string
	if td, err := DeviceOf(t.Path); err == nil {
		if dd, err := DeviceOf(p.Data()); err == nil && td == dd {
			warnings = append(warnings, fmt.Sprintf("%s is on the same disk as %s: the copies there do not survive the disk (a second disk, a mounted share, sftp or s3 do)", t.Path, p.Host(p.Data())))
		}
		if pd, err := DeviceOf(filepath.Dir(t.Path)); err == nil {
			t.MountPoint = pd != td
		}
	}
	return warnings, nil
}

// checkPath makes sure a path target is still what it was set on: the
// directory is there, and a mount point still has something mounted.
func (t *BackupTarget) checkPath() error {
	st, err := os.Stat(t.Path)
	if err != nil {
		if t.MountPoint && errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the target directory %s is not there: it was a mount point when the target was set, so the share or disk is probably not mounted (mount it, or check its fstab line and `systemctl status %s`)", t.Path, MountUnitName(t.Path))
		}
		return fmt.Errorf("the target directory: %w (is the share mounted?)", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("the target %s is not a directory", t.Path)
	}
	if t.MountPoint {
		td, err := DeviceOf(t.Path)
		if err != nil {
			return nil
		}
		if pd, err := DeviceOf(filepath.Dir(t.Path)); err == nil && pd == td {
			return fmt.Errorf("nothing is mounted at %s: the copies would land on the disk under it", t.Path)
		}
	}
	return nil
}

// secretFields are the fields sealed on disk.
func (t *BackupTarget) secretFields() []*string {
	return []*string{&t.SecretKey, &t.PrivateKey, &t.Password}
}

// ReadBackupTarget reads the target, opening its secrets with the master
// key; nil without an error when none is set, or when none was chosen
// (BackupTargetDeclined tells the two apart).
func ReadBackupTarget(p Paths, key secrets.Key) (*BackupTarget, error) {
	var t BackupTarget
	err := readJSON(p.BackupTargetFile(), &t)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", p.Host(p.BackupTargetFile()), err)
	}
	if t.Type == TargetNone {
		return nil, nil
	}
	if t.Type == "" {
		t.Type = TargetS3
	}
	for _, f := range t.secretFields() {
		if *f, err = key.Open(secrets.PurposeBackupTarget, *f); err != nil {
			return nil, fmt.Errorf("%s: a secret: %w", p.Host(p.BackupTargetFile()), err)
		}
	}
	if t.Passphrase, err = ReadBackupPassphrase(p); err != nil {
		return nil, err
	}
	return &t, nil
}

// WriteBackupTarget validates and stores the target, root 0600, with
// its secrets sealed.
func WriteBackupTarget(p Paths, sys *Sys, t BackupTarget, key secrets.Key) error {
	if err := t.Validate(); err != nil {
		return err
	}
	t.Prefix = strings.Trim(t.Prefix, "/")
	if t.Type == TargetPath {
		t.Path = filepath.Clean(t.Path)
	}
	t.UpdatedAt = time.Now().UTC()
	for _, f := range t.secretFields() {
		sealed, err := key.Seal(secrets.PurposeBackupTarget, *f)
		if err != nil {
			return err
		}
		*f = sealed
	}
	data, err := json.MarshalIndent(t, "", "  ") // #nosec G117 -- the access key id is not a secret; the secret key is sealed with the master key
	if err != nil {
		return err
	}
	return sys.WriteFile(p.BackupTargetFile(), append(data, '\n'), 0o600, "", "")
}

// DeclineBackupTarget records that backups stay on this host on purpose:
// doctor then reports the choice instead of warning. Setting a target
// replaces the record; clearing removes it, and the warning returns.
func DeclineBackupTarget(p Paths, sys *Sys) error {
	t := BackupTarget{Type: TargetNone, UpdatedAt: time.Now().UTC()}
	data, err := json.MarshalIndent(t, "", "  ") // #nosec G117 -- the access key id is not a secret; the secret key is sealed with the master key
	if err != nil {
		return err
	}
	return sys.WriteFile(p.BackupTargetFile(), append(data, '\n'), 0o600, "", "")
}

// BackupTargetSummary reads the target without opening its secrets, for
// doctor and the install summary: the kind ("" when no file, TargetNone
// when declined) and the location.
func BackupTargetSummary(p Paths) (kind, location string, err error) {
	var t BackupTarget
	err = readJSON(p.BackupTargetFile(), &t)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	if t.Type == "" {
		t.Type = TargetS3
	}
	if t.Type == TargetNone {
		return TargetNone, "", nil
	}
	return t.Type, t.Location(), nil
}

// RemoveBackupTarget forgets the target; none set is fine.
func RemoveBackupTarget(p Paths) error {
	err := os.Remove(p.BackupTargetFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// MasterKey loads the host's master key for the root commands; a host
// without one (a development checkout) gets nil, and values then stay in
// the clear.
func MasterKey(p Paths) secrets.Key {
	k, err := secrets.Load(p.MasterKey()) // best effort: no key file means no key, and the caller's values stay in the clear
	if err != nil {
		return nil
	}
	return k
}

// open connects the target's store; the caller closes it.
func (t *BackupTarget) open() (store, error) {
	switch t.Type {
	case TargetPath:
		if err := t.checkPath(); err != nil {
			return nil, err
		}
		return pathStore{dir: t.Path}, nil
	case TargetSFTP:
		if err := t.Validate(); err != nil {
			return nil, err
		}
		return &sftpStore{cfg: t.sftpConfig(), dir: t.Path}, nil
	default:
		c, err := s3.New(t.s3Config())
		if err != nil {
			return nil, err
		}
		return s3Store{c: c}, nil
	}
}

// ScanHostKey connects to an sftp target's host and returns the host key
// it presents, for `backup target set` to show and, once confirmed, pin.
func (t *BackupTarget) ScanHostKey(ctx context.Context) (fingerprint, hostKey, keyType string, err error) {
	key, err := sftp.ScanHostKey(ctx, t.sftpConfig())
	if err != nil {
		return "", "", "", err
	}
	return sftp.Fingerprint(key), sftp.FormatHostKey(key), key.Type(), nil
}

// Probe writes, reads back and removes one small object, so `logline
// backup target test` knows the credentials and the place work before
// the night's backup relies on them.
func (t *BackupTarget) Probe(ctx context.Context) error {
	s, err := t.open()
	if err != nil {
		return err
	}
	defer s.Close()
	data := []byte("logline backup target probe " + time.Now().UTC().Format(time.RFC3339) + "\n")
	sum := sha256.Sum256(data)
	// A key of its own, so two checks at once (the engine's and a
	// shell's) do not remove each other's probe.
	var rnd [4]byte
	_, _ = rand.Read(rnd[:]) // cannot fail: crypto/rand never returns an error on the supported systems
	key := ".logline-probe-" + hex.EncodeToString(rnd[:])
	if err := s.Put(ctx, key, strings.NewReader(string(data)), int64(len(data)), hex.EncodeToString(sum[:])); err != nil {
		return err
	}
	if n, err := s.Head(ctx, key); err != nil || n != int64(len(data)) {
		return fmt.Errorf("the probe object did not read back: %v", err)
	}
	rc, err := s.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("the probe object did not read back: %v", err)
	}
	back, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || string(back) != string(data) {
		return fmt.Errorf("the probe object read back differently: %v", err)
	}
	return s.Delete(ctx, key)
}

// transferWorkers is how many objects move at once: a ClickHouse part is
// thousands of small files, and one request at a time would make the
// target's latency the night's cost.
const transferWorkers = 4

// parallel runs fn for 0..n-1 on up to workers goroutines and returns
// the first error; once one fails, the rest are not started.
func parallel(ctx context.Context, n, workers int, fn func(i int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
	)
	jobs := make(chan int)
	for w := 0; w < workers && w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := fn(i); err != nil {
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
					cancel()
				}
			}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			i = n
		}
	}
	close(jobs)
	wg.Wait()
	return first
}

// archiveKey and partKey are where a backup's two parts live under the
// target's root: <name>.tar.gz and <name>/clickhouse/<path>.
func archiveKey(name string) string { return name + ".tar.gz" }
func partKey(name, rel string) string {
	return name + "/clickhouse/" + filepath.ToSlash(rel)
}

// BackupCopy says what the copy to the target did.
type BackupCopy struct {
	Location string `json:"location"`          // the target
	Objects  int    `json:"objects"`           // copied, archive included
	Bytes    int64  `json:"bytes"`             // copied
	Error    string `json:"error,omitempty"`   // the copy failed; the local backup stands
	Skipped  bool   `json:"skipped,omitempty"` // --local-only
	// Encrypted says the objects were sealed with the backup passphrase.
	Encrypted bool `json:"encrypted,omitempty"`
}

// copyBackup copies the new backup to the target: the archive, then
// every file of the ClickHouse part with the manifest's checksum, so a
// body that does not match what was sent is refused on the way, and a
// Head confirms each object's size once it is there. With a backup
// passphrase every object is sealed on the way (the host's own copy
// stays as it is, since ClickHouse reads its backups disk in the clear):
// one key for the backup, a nonce prefix for each object, and the
// object read twice, once for the sealed bytes' checksum and once to
// send them.
func copyBackup(ctx context.Context, log *Log, p Paths, t *BackupTarget, m *backup.Manifest, archive string) (BackupCopy, error) {
	cp := BackupCopy{Location: t.Location()}
	s, err := t.open()
	if err != nil {
		return cp, err
	}
	defer s.Close()
	var sealer *backup.Sealer
	if len(t.Passphrase) > 0 {
		if sealer, err = backup.NewSealer(t.Passphrase); err != nil {
			return cp, fmt.Errorf("the backup passphrase: %w", err)
		}
		cp.Encrypted = true
	}
	var mu sync.Mutex
	put := func(key string, open func() (*os.File, error), sha string) error {
		f, err := open()
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		size := st.Size()
		body := func() io.Reader { return bufio.NewReaderSize(f, 1<<20) }
		if sealer != nil {
			prefix, err := backup.NoncePrefix()
			if err != nil {
				return err
			}
			body = func() io.Reader { return sealer.Reader(bufio.NewReaderSize(f, 1<<20), prefix) }
			size, sha = backup.SealedSize(st.Size()), ""
		}
		if sha == "" {
			h := sha256.New()
			if _, err := io.Copy(h, body()); err != nil {
				return err
			}
			sha = hex.EncodeToString(h.Sum(nil))
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
		}
		if err := s.Put(ctx, key, body(), size, sha); err != nil {
			return err
		}
		n, err := s.Head(ctx, key)
		if err != nil {
			return fmt.Errorf("%s did not read back: %w", key, err)
		}
		if n != size {
			return fmt.Errorf("%s: the target holds %d bytes, %d were sent", key, n, size)
		}
		mu.Lock()
		cp.Objects++
		cp.Bytes += size
		mu.Unlock()
		return nil
	}
	if sealer != nil {
		log.Infof("copying the archive to %s, encrypted with the backup passphrase", cp.Location)
	} else {
		log.Infof("copying the archive to %s", cp.Location)
	}
	if err := put(archiveKey(m.Name), func() (*os.File, error) { return os.Open(archive) }, ""); err != nil { // #nosec G304 -- the archive in root's backups directory (0700), which only root writes
		return cp, err
	}
	if m.ClickHouse != nil && t.ClickHouse {
		// The part is on ClickHouse's backups disk, which ClickHouse's
		// user can write: read inside it (os.Root), regular files alone,
		// so a link planted there cannot have root send another file.
		disk, err := os.OpenRoot(p.ClickHouseBackups())
		if err != nil {
			return cp, err
		}
		defer disk.Close()
		part, err := disk.OpenRoot(m.ClickHouse.Backup)
		if err != nil {
			return cp, err
		}
		defer part.Close()
		var files []backup.File
		for _, f := range m.ClickHouse.Files {
			if !f.Dir {
				files = append(files, f)
			}
		}
		log.Infof("copying the ClickHouse part (%d files)", len(files))
		err = parallel(ctx, len(files), transferWorkers, func(i int) error {
			f := files[i]
			return put(partKey(m.Name, f.Path), func() (*os.File, error) { return openRegularIn(part, filepath.FromSlash(f.Path)) }, f.SHA256)
		})
		if err != nil {
			return cp, err
		}
	}
	log.Infof("copied %d objects, %s, to %s", cp.Objects, Human(cp.Bytes), cp.Location)
	return cp, nil
}

// copyChain copies to the target whichever backups an increment rests on
// are not there (a night the copy failed, say), so the chain at the
// target is whole and the increment restores from it; the host still has
// them, since it keeps the current chain. The objects copied are added
// to cp, and the names copied are returned. A link the host no longer
// has is a warning: the restore's own check names it.
func copyChain(ctx context.Context, log *Log, p Paths, t *BackupTarget, chain []string, cp *BackupCopy) ([]string, error) {
	s, err := t.open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var copied []string
	for _, link := range chain {
		if _, err := s.Head(ctx, archiveKey(link)); err == nil {
			continue
		} else if !errors.Is(err, errStoreNotFound) {
			return copied, fmt.Errorf("%s, which this backup rests on: %w", link, err)
		}
		archive := filepath.Join(p.Backups(), link+".tar.gz")
		lm, err := verifyArchive(archive)
		if err != nil {
			log.Warnf("%s, which this backup rests on, is not at %s and cannot be copied from this host: %v", link, t.Location(), err)
			continue
		}
		log.Infof("%s, which this backup rests on, is not at %s; copying it", link, t.Location())
		lcp, err := copyBackup(ctx, log, p, t, lm, archive)
		cp.Objects += lcp.Objects
		cp.Bytes += lcp.Bytes
		if err != nil {
			return copied, fmt.Errorf("%s, which this backup rests on: %w", link, err)
		}
		copied = append(copied, link)
	}
	return copied, nil
}

// pruneRemote removes the copies of the named backups from the target:
// the archive and everything under the name. Failures are logged, not
// returned: retention at the target is housekeeping, and the backup on
// the host is done.
func pruneRemote(ctx context.Context, log *Log, t *BackupTarget, names []string) {
	if len(names) == 0 {
		return
	}
	s, err := t.open()
	if err != nil {
		log.Warnf("retention at %s: %v", t.Location(), err)
		return
	}
	defer s.Close()
	for _, n := range names {
		removeRemote(ctx, log, s, t, n)
	}
}

// pruneRemoteKeep is retention at the target by its own count: the
// newest keep nightly backups there stay, with every backup they rest
// on (read from the .backup file of each part, as ClickHouse wrote it),
// and the rest go. The host runs it once the night's copy worked; what
// the host keeps is then its own affair (the current chain).
func pruneRemoteKeep(ctx context.Context, log *Log, t *BackupTarget, keep int) {
	s, err := t.open()
	if err != nil {
		log.Warnf("retention at %s: %v", t.Location(), err)
		return
	}
	defer s.Close()
	objs, err := s.List(ctx, "")
	if err != nil {
		log.Warnf("retention at %s: %v", t.Location(), err)
		return
	}
	var names []string
	for _, o := range objs {
		if n, ok := strings.CutSuffix(o.Key, ".tar.gz"); ok && !strings.Contains(n, "/") && strings.HasPrefix(n, BackupPrefix+"-") && backupNameRE.MatchString(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) <= keep {
		return
	}
	needed := map[string]string{} // base -> the kept backup resting on it
	for _, kept := range names[len(names)-keep:] {
		for link := remoteBase(ctx, s, t, kept); link != "" && needed[link] == ""; link = remoteBase(ctx, s, t, link) {
			needed[link] = kept
		}
	}
	for _, n := range names[:len(names)-keep] {
		if by, ok := needed[n]; ok {
			log.Infof("retention at %s: kept %s, which %s rests on", t.Location(), n, by)
			continue
		}
		removeRemote(ctx, log, s, t, n)
	}
}

// remoteBase reads the base of a backup's ClickHouse part at the target
// from its .backup file; "" for a complete copy, an archive-only copy, or
// one that cannot be read (best effort: the chain is then not protected
// beyond it, which the restore's own check reports).
func remoteBase(ctx context.Context, s store, t *BackupTarget, name string) string {
	rc, err := getObjectAny(ctx, s, t, partKey(name, ".backup"))
	if err != nil {
		return ""
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	if err != nil {
		return ""
	}
	if m := baseBackupRE.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// removeRemote removes one backup's copy at the target: the archive and
// everything under the name; a backup that was never copied is skipped.
func removeRemote(ctx context.Context, log *Log, s store, t *BackupTarget, n string) {
	var keys []string
	if _, err := s.Head(ctx, archiveKey(n)); err == nil {
		keys = append(keys, archiveKey(n))
	} else if !errors.Is(err, errStoreNotFound) {
		log.Warnf("retention at %s: %s: %v", t.Location(), n, err)
		return
	}
	objs, err := s.List(ctx, n+"/")
	if err != nil {
		log.Warnf("retention at %s: listing %s: %v", t.Location(), n, err)
		return
	}
	for _, o := range objs {
		keys = append(keys, o.Key)
	}
	if len(keys) == 0 {
		return // never copied there (set after it was taken, or --local-only)
	}
	err = parallel(ctx, len(keys), transferWorkers, func(i int) error { return s.Delete(ctx, keys[i]) })
	if err != nil {
		log.Warnf("retention at %s: %v", t.Location(), err)
		return
	}
	log.Infof("retention: removed the copy of %s (%d objects)", n, len(keys))
}

// RemoteBackupInfo is one backup as the target holds it.
type RemoteBackupInfo struct {
	Name       string    `json:"name"`
	Size       int64     `json:"size"` // the archive
	Time       time.Time `json:"time"`
	ClickHouse bool      `json:"clickhouse"` // objects under <name>/clickhouse/ are there
	PartBytes  int64     `json:"part_bytes,omitempty"`
	PartFiles  int       `json:"part_files,omitempty"`
}

// ListRemoteBackups lists the target's backups, newest first.
func ListRemoteBackups(ctx context.Context, t *BackupTarget) ([]RemoteBackupInfo, error) {
	s, err := t.open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	objs, err := s.List(ctx, "")
	if err != nil {
		return nil, err
	}
	byName := map[string]*RemoteBackupInfo{}
	for _, o := range objs {
		rel := o.Key
		if n, ok := strings.CutSuffix(rel, ".tar.gz"); ok && !strings.Contains(n, "/") && backupNameRE.MatchString(n) {
			info := byName[n]
			if info == nil {
				info = &RemoteBackupInfo{Name: n}
				byName[n] = info
			}
			info.Size = o.Size
			stamp := n[strings.LastIndexByte(n, '-')+1:]
			info.Time, _ = time.Parse(backupStamp, stamp) // best effort: a stamp that is not a date lists with a zero time
			continue
		}
		if n, rest, ok := strings.Cut(rel, "/clickhouse/"); ok && rest != "" && backupNameRE.MatchString(n) {
			info := byName[n]
			if info == nil {
				info = &RemoteBackupInfo{Name: n}
				byName[n] = info
			}
			info.ClickHouse = true
			info.PartFiles++
			info.PartBytes += o.Size
		}
	}
	var out []RemoteBackupInfo
	for _, info := range byName {
		out = append(out, *info)
	}
	sort.Slice(out, func(a, b int) bool {
		if !out[a].Time.Equal(out[b].Time) {
			return out[a].Time.After(out[b].Time)
		}
		return out[a].Name > out[b].Name
	})
	return out, nil
}

// FetchRemoteBackup brings a backup from the target onto the host: the
// archive into the backups directory (root 0600) unless it is already
// there, verified as every archive is; then, when the manifest has a
// ClickHouse part and the disk does not, every file of the part into
// the ClickHouse backups disk, each checked against the manifest's
// checksum as it is written, the tree owned by ClickHouse's user; then
// the same for every backup an increment rests on. What comes back is
// what `logline restore` then verifies and restores.
func FetchRemoteBackup(ctx context.Context, p Paths, sys *Sys, t *BackupTarget, name string) (string, error) {
	if !backupNameRE.MatchString(name) {
		return "", fmt.Errorf("%q is not a backup name; `logline backup list --remote` shows them", name)
	}
	s, err := t.open()
	if err != nil {
		return "", err
	}
	defer s.Close()
	if err := sys.Dir(p.Backups(), 0o700, "", ""); err != nil {
		return "", err
	}
	archive, m, err := fetchBackup(ctx, p, sys, s, t, name)
	if err != nil {
		return "", err
	}
	if m.ClickHouse != nil && len(m.ClickHouse.Chain) > 0 {
		sys.Log.Infof("%s is an increment on %s; fetching what is missing of the %d backups it rests on", name, m.ClickHouse.Base, len(m.ClickHouse.Chain))
		for _, link := range m.ClickHouse.Chain {
			if !backupNameRE.MatchString(link) {
				return "", fmt.Errorf("the manifest names an unexpected base %q", link)
			}
			if _, _, err := fetchBackup(ctx, p, sys, s, t, link); err != nil {
				return "", fmt.Errorf("%s, which %s rests on: %w", link, name, err)
			}
		}
	}
	if err := WriteBackupIndex(p, sys); err != nil {
		sys.Log.Warnf("the backup index for the Health page: %v", err)
	}
	return archive, nil
}

// fetchBackup fetches one backup's archive and part, whichever the host
// lacks, and returns the archive's path and manifest.
func fetchBackup(ctx context.Context, p Paths, sys *Sys, s store, t *BackupTarget, name string) (string, *backup.Manifest, error) {
	log := sys.Log
	archive := filepath.Join(p.Backups(), name+".tar.gz")
	if exists(archive) {
		log.Infof("%s is already on this host; using it", p.Host(archive))
	} else {
		log.Infof("fetching %s from %s", name+".tar.gz", t.Location())
		if err := fetchObject(ctx, s, t, archiveKey(name), archive, "", 0o600); err != nil {
			return "", nil, err
		}
		if err := sys.Chown(archive, "", ""); err != nil {
			return "", nil, err
		}
	}
	m, err := verifyArchive(archive)
	if err != nil {
		return "", nil, fmt.Errorf("%s does not verify: %w", p.Host(archive), err)
	}
	if m.ClickHouse == nil {
		return archive, m, nil
	}
	dir := filepath.Join(p.ClickHouseBackups(), m.ClickHouse.Backup)
	if exists(dir) {
		log.Infof("the ClickHouse part %s is already on this host; using it", p.Host(dir))
		return archive, m, nil
	}
	// ClickHouse's user owns the backups disk, so everything below is
	// done inside it (os.Root): a link planted there is never followed
	// out of it, and nothing is written anywhere else.
	r, err := os.OpenRoot(p.ClickHouseBackups())
	if err != nil {
		return "", nil, err
	}
	defer r.Close()
	tmp := m.ClickHouse.Backup + ".fetching"
	if err := r.RemoveAll(tmp); err != nil {
		return "", nil, err
	}
	if err := r.Mkdir(tmp, 0o700); err != nil {
		return "", nil, err
	}
	var files []backup.File
	for _, f := range m.ClickHouse.Files {
		dst := filepath.Join(tmp, filepath.FromSlash(f.Path))
		if f.Dir {
			if err := r.MkdirAll(dst, 0o700); err != nil {
				return "", nil, err
			}
			continue
		}
		if err := r.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return "", nil, err
		}
		files = append(files, f)
	}
	fail := func(err error) (string, *backup.Manifest, error) {
		_ = r.RemoveAll(tmp) // best effort: the next fetch removes a leftover first
		return "", nil, err
	}
	log.Infof("fetching the ClickHouse part of %s (%d files) into %s", name, len(files), p.Host(dir))
	err = parallel(ctx, len(files), transferWorkers, func(i int) error {
		f := files[i]
		rel := filepath.Join(tmp, filepath.FromSlash(f.Path))
		return fetchInto(ctx, s, t, partKey(name, f.Path), f.SHA256,
			func() (*os.File, error) { return r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) },
			func() { _ = r.Remove(rel) }) // best effort: the whole tree goes on a failure
	})
	if err != nil {
		return fail(err)
	}
	var n int64
	for _, f := range files {
		n += f.Size
	}
	if !sys.Rehearsal {
		uid, gid, err := ids(ClickHouseUser, ClickHouseUser)
		if err != nil {
			return fail(err)
		}
		if err := lchownIn(r, tmp, uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := r.Rename(tmp, m.ClickHouse.Backup); err != nil {
		return fail(err)
	}
	log.Infof("fetched the ClickHouse part: %d files, %s, every checksum matches", len(files), Human(n))
	return archive, m, nil
}

// UnsealedError is a fetch's refusal of an object the target holds in
// the clear when the target has a passphrase (D-SEC-7): the host's own
// copies to it are sealed, so a plain one was made before the passphrase
// was set, or by someone else who can write the target.
type UnsealedError struct{ Key string }

func (e *UnsealedError) Error() string {
	return fmt.Sprintf("the backup %s is not encrypted but the target has a passphrase: someone else may have written it; restore it with `--allow-unsealed` from the host if you made it before the passphrase was set", e.Key)
}

// getObject reads one object of a backup from the target as plaintext:
// a sealed one opens with the target's passphrase on the way. A plain
// one reads as it is when the target has no passphrase; when it has one,
// a plain object is refused (UnsealedError) unless t.AllowUnsealed.
func getObject(ctx context.Context, s store, t *BackupTarget, key string) (io.ReadCloser, error) {
	return readObject(ctx, s, t, key, len(t.Passphrase) == 0 || t.AllowUnsealed)
}

// getObjectAny is getObject for what is read but never restored (the
// base an increment names, for retention; a Parquet export the operator
// fetches): a plain object reads as it is whatever the passphrase.
func getObjectAny(ctx context.Context, s store, t *BackupTarget, key string) (io.ReadCloser, error) {
	return readObject(ctx, s, t, key, true)
}

func readObject(ctx context.Context, s store, t *BackupTarget, key string, plainOK bool) (io.ReadCloser, error) {
	rc, err := s.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(rc, backup.SealChunk+64)
	if !backup.IsSealed(br) {
		if !plainOK {
			rc.Close()
			return nil, &UnsealedError{Key: key}
		}
		return readCloser{br, rc}, nil
	}
	plain, err := t.opener().Reader(br)
	if err != nil {
		rc.Close()
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return readCloser{plain, rc}, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// openers are the Openers by passphrase, so a fetch's parallel workers
// share one and a backup's key is derived once however many objects it
// has.
var openers sync.Map

// opener opens sealed objects with the target's passphrase.
func (t *BackupTarget) opener() *backup.Opener {
	o, _ := openers.LoadOrStore(string(t.Passphrase), backup.NewOpener(t.Passphrase))
	return o.(*backup.Opener)
}

// fetchObject downloads one object to a new file, checking its SHA-256
// when one is expected (of the plaintext, for a sealed object); a file
// that is already there is not touched.
func fetchObject(ctx context.Context, s store, t *BackupTarget, key, path, wantSHA string, mode os.FileMode) error {
	return fetchInto(ctx, s, t, key, wantSHA,
		func() (*os.File, error) { return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) }, // #nosec G304 -- a new file (O_EXCL) in root's backups directory (0700); a part is fetched inside the backups disk through os.Root instead
		func() { os.Remove(path) })
}

// openRegularIn opens a regular file inside r for reading; a link at
// the end of the name is refused, not followed.
func openRegularIn(r *os.Root, name string) (*os.File, error) {
	if st, err := r.Lstat(name); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	return f, nil
}

// removeOnBackupsDisk removes a backup's ClickHouse part from the
// backups disk, which ClickHouse's user can write, inside it (os.Root):
// a link planted where the part was is removed itself, and nothing
// outside the disk is.
func removeOnBackupsDisk(p Paths, name string) error {
	r, err := os.OpenRoot(p.ClickHouseBackups())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer r.Close()
	return r.RemoveAll(name)
}

// lchownIn chowns dir, inside r, and everything in it, links themselves
// and nothing outside r.
func lchownIn(r *os.Root, dir string, uid, gid int) error {
	sub, err := r.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer sub.Close()
	return fs.WalkDir(sub.FS(), ".", func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return sub.Lchown(path, uid, gid)
	})
}

// fetchInto downloads one object into the new file create makes,
// checking its SHA-256 when one is expected (of the plaintext, for a
// sealed object); remove takes the file away when the download fails.
func fetchInto(ctx context.Context, s store, t *BackupTarget, key, wantSHA string, create func() (*os.File, error), remove func()) error {
	rc, err := getObject(ctx, s, t, key)
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := create()
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), rc)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && wantSHA != "" && hex.EncodeToString(h.Sum(nil)) != wantSHA {
		err = fmt.Errorf("%s: the object's checksum does not match the manifest", key)
	}
	if err != nil {
		remove()
	}
	return err
}

// HostKeyFingerprint is the SHA256 fingerprint of a pinned host key, or
// "" when the key does not parse.
func HostKeyFingerprint(hostKey string) string {
	key, err := sftp.ParseHostKey(hostKey)
	if err != nil {
		return ""
	}
	return sftp.Fingerprint(key)
}
