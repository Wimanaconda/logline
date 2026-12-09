// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// The nightly backup runs in logline-backup.service, whose sandbox lets
// it write under /var/lib/logline alone (ProtectSystem=strict). A path
// target (a mounted share or a second disk) is outside it by rule, so
// the unit gets a drop-in naming the target's directory while one is
// set; without it the nightly copy to the target failed with a
// read-only file system. `backup target set|test|none|clear` and every
// install and upgrade write it from the target file.
//
// The drop-in is also the sandbox's description for a check: the same
// properties, the unit's and the drop-in's, are given to a transient
// unit (RunInBackupSandbox) in which `backup target test` writes, reads
// back and removes a probe, so a target that works from a shell but not
// at night is found by the test, by doctor and by the Health page
// before the night is (docs/BACKUP.md, "The nightly backup's sandbox").

// BackupTargetDropIn is the drop-in that opens a path target to the
// nightly backup's sandbox.
func (p Paths) BackupTargetDropIn() string {
	return filepath.Join(p.Units(), BackupUnit+".d", "target.conf")
}

// homeDirs are what ProtectHome=true hides; a target under one needs
// ProtectHome=read-only for its ReadWritePaths entry to reach it.
var homeDirs = []string{"/home", "/root", "/run/user"}

// privateDirs are where the unit sees a private, empty directory of its
// own (PrivateTmp, PrivateDevices) or a kernel interface: a copy there
// is no copy at all.
var privateDirs = []string{"/tmp", "/var/tmp", "/dev", "/proc", "/sys"}

// under says whether dir is base or below it.
func under(dir, base string) bool {
	return dir == base || strings.HasPrefix(dir, base+"/")
}

// readWritePathsEntry writes a directory as one ReadWritePaths= entry,
// with "-" in front: a share that is not mounted when the unit starts
// does not stop the backup on the host; the copy then says what is
// wrong. systemd splits the value on white space and takes quotes, then
// (in a unit file, not on systemd-run's command line) expands %
// specifiers in each entry, so a directory with a space or a single
// quote goes in double quotes and, for a unit file, a % is doubled.
// What a quoted entry still cannot hold is refused: a double quote or a
// backslash (systemd reads either as part of the quoting), a control
// character (a newline would end the setting), and text that is not
// UTF-8. The same rules as 1.5.2's, so an upgrade writes the same entry.
func readWritePathsEntry(dir string, unitFile bool) (string, error) {
	if !path.IsAbs(dir) {
		return "", fmt.Errorf("%q is not an absolute directory", dir)
	}
	if !utf8.ValidString(dir) {
		return "", fmt.Errorf("%q is not UTF-8, which a systemd unit needs", dir)
	}
	for _, r := range dir {
		switch {
		case r == '"' || r == '\\':
			return "", fmt.Errorf("%q has a %c, which a systemd unit cannot name in a path", dir, r)
		case r < 0x20 || r == 0x7f:
			return "", fmt.Errorf("%q has a control character, which a systemd unit cannot name in a path", dir)
		}
	}
	entry := "-" + path.Clean(dir)
	if unitFile {
		entry = strings.ReplaceAll(entry, "%", "%%")
	}
	if strings.ContainsAny(entry, " '") {
		entry = `"` + entry + `"`
	}
	return entry, nil
}

// unitPath is a host path as a unit names it; on Windows, where only
// the tests run, without its drive.
func unitPath(dir string) string {
	return filepath.ToSlash(strings.TrimPrefix(dir, filepath.VolumeName(dir)))
}

// CheckBackupTargetPath says whether a path target can be opened to the
// nightly backup's sandbox; `backup target set` refuses one that cannot,
// and doctor and the Health page warn about one set before.
func CheckBackupTargetPath(dir string) error {
	u := unitPath(dir)
	if _, err := readWritePathsEntry(u, true); err != nil {
		return fmt.Errorf("the nightly backup's unit could not name this directory: %w; mount the share, or make the directory, at a path without a double quote, a backslash or a control character", err)
	}
	clean := path.Clean(u)
	for _, d := range privateDirs {
		if under(clean, d) {
			return fmt.Errorf("the nightly backup has a private %s of its own (and %s is no place for backups): its copies would not land where you look", d, d)
		}
	}
	return nil
}

// sandboxDropIn is what a path target adds to the nightly backup's
// unit: the directory made writable, ordering after the network mounts
// and the target's own mount, and home directories read-only rather
// than hidden when the target is under one.
type sandboxDropIn struct {
	dir         string // the target's directory, clean, slash-separated
	after       []string
	homeVisible bool
}

// dropInFor is the drop-in for a target: nil when it is not a path,
// and an error when the path cannot be opened to the sandbox.
func dropInFor(t *BackupTarget) (*sandboxDropIn, error) {
	if t == nil || t.Type != TargetPath {
		return nil, nil
	}
	if err := CheckBackupTargetPath(t.Path); err != nil {
		return nil, fmt.Errorf("the path target: %w", err)
	}
	dir := path.Clean(unitPath(t.Path))
	d := &sandboxDropIn{dir: dir, after: []string{"remote-fs.target"}}
	if t.MountPoint {
		d.after = append(d.after, MountUnitName(dir))
	}
	for _, h := range homeDirs {
		if under(dir, h) {
			d.homeVisible = true
		}
	}
	return d, nil
}

// service is the drop-in's [Service] settings, for a unit file or for
// systemd-run's --property.
func (d *sandboxDropIn) service(unitFile bool) []string {
	entry, _ := readWritePathsEntry(d.dir, unitFile) // cannot fail: dropInFor checked the directory
	out := []string{"ReadWritePaths=" + entry}
	if d.homeVisible {
		out = append(out, "ProtectHome=read-only")
	}
	return out
}

// unitFile renders the drop-in.
func (d *sandboxDropIn) unitFile() string {
	var b strings.Builder
	b.WriteString("# Written by `logline backup target set`: the nightly backup may write to the path target.\n")
	b.WriteString("# `sudo logline backup target test` checks it inside the same sandbox (docs/BACKUP.md).\n")
	b.WriteString("[Unit]\nAfter=" + strings.Join(d.after, " ") + "\n\n[Service]\n")
	for _, s := range d.service(true) {
		b.WriteString(s + "\n")
	}
	return b.String()
}

// MountUnitName is the name systemd gives the mount unit of a mount
// point, as `systemd-escape --path --suffix=mount` makes it.
func MountUnitName(dir string) string {
	dir = path.Clean("/" + unitPath(dir))
	if dir == "/" {
		return "-.mount"
	}
	var b strings.Builder
	for i, c := range []byte(strings.Trim(dir, "/")) {
		switch {
		case c == '/':
			b.WriteByte('-')
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ':', c == '_', c == '.' && i > 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String() + ".mount"
}

// readTargetFile reads the target's file without opening its secrets:
// the kind and the path are what the sandbox needs. nil when there is
// none or it cannot be read.
func readTargetFile(p Paths) *BackupTarget {
	var t BackupTarget
	if err := readJSON(p.BackupTargetFile(), &t); err != nil {
		return nil
	}
	return &t
}

// backupTargetDropIn renders the drop-in for the host's target: "" when
// it is not a path (or there is none), and an error when the path
// cannot be named in a unit.
func backupTargetDropIn(p Paths) (string, error) {
	d, err := dropInFor(readTargetFile(p))
	if d == nil {
		return "", err
	}
	return d.unitFile(), nil
}

// writeBackupTargetDropIn writes or removes the drop-in to match the
// target; changed says whether systemd needs a daemon-reload. A path
// that cannot be named in a unit removes the drop-in and is the error.
func writeBackupTargetDropIn(p Paths, sys *Sys) (changed bool, err error) {
	want, werr := backupTargetDropIn(p)
	file := p.BackupTargetDropIn()
	have, rerr := os.ReadFile(file) // #nosec G304 -- the drop-in under /etc/systemd/system, which only root writes
	switch {
	case want == "" && errors.Is(rerr, os.ErrNotExist):
		return false, werr
	case want == "":
		if err := os.Remove(file); err != nil {
			return false, err
		}
		return true, werr
	case rerr == nil && bytes.Equal(have, []byte(want)):
		return false, nil
	}
	if err := sys.Dir(filepath.Dir(file), 0o755, "", ""); err != nil {
		return false, err
	}
	return true, sys.WriteFile(file, []byte(want), 0o644, "", "")
}

// ApplyBackupTargetDropIn brings the nightly backup's drop-in to the
// target just set or cleared and reloads systemd when it changed.
func ApplyBackupTargetDropIn(ctx context.Context, p Paths, sys *Sys) error {
	changed, err := writeBackupTargetDropIn(p, sys)
	if changed && !sys.Rehearsal {
		if rerr := sys.Systemctl(ctx, "daemon-reload"); rerr != nil && err == nil {
			err = rerr
		}
	}
	return err
}

// BackupDropInCurrent says whether the drop-in on disk is the one the
// host's target needs: "" when it is, else what is wrong, for doctor.
func BackupDropInCurrent(p Paths) string {
	want, werr := backupTargetDropIn(p)
	if werr != nil {
		return werr.Error()
	}
	have, err := os.ReadFile(p.BackupTargetDropIn()) // #nosec G304 -- the drop-in under /etc/systemd/system, which only root writes
	switch {
	case want == "" && errors.Is(err, os.ErrNotExist):
		return ""
	case want == "":
		return p.Host(p.BackupTargetDropIn()) + " is there, but the target is not a directory on this host"
	case errors.Is(err, os.ErrNotExist):
		return p.Host(p.BackupTargetDropIn()) + " is missing, so the nightly backup cannot write to the target"
	case err != nil:
		return err.Error()
	case !bytes.Equal(have, []byte(want)):
		return p.Host(p.BackupTargetDropIn()) + " does not name the target's directory as it is now"
	}
	return ""
}

// skippedUnitKeys are the nightly unit's settings a check's transient
// unit leaves out: how the unit starts and what it runs, its priority
// (a check from the page should not wait behind every other process)
// and its accounting. Everything else, the sandbox, is kept.
var skippedUnitKeys = map[string]bool{"Type": true, "ExecStart": true, "Nice": true, "IOSchedulingClass": true,
	"CPUAccounting": true, "MemoryAccounting": true, "IOAccounting": true}

// backupSandboxProps are the properties of the nightly backup's sandbox
// with t as the target: the [Service] settings of the unit the install
// writes and of the drop-in t would get, as systemd-run's --property
// takes them. Derived from the same text the unit is written from, so
// a check cannot drift from the night.
func backupSandboxProps(p Paths, t *BackupTarget) []string {
	var props []string
	inService := false
	for _, line := range strings.Split(BackupUnitFile(p, DefaultBackupKeep), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			inService = line == "[Service]"
			continue
		case !inService || line == "" || strings.HasPrefix(line, "#"):
			continue
		}
		k, _, ok := strings.Cut(line, "=")
		if !ok || skippedUnitKeys[k] {
			continue
		}
		props = append(props, line)
	}
	if d, _ := dropInFor(t); d != nil { // best effort: a path the unit cannot name gets no drop-in at night either
		props = append(props, d.service(false)...)
	}
	return props
}
