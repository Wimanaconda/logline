// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// errReadOnlyFS is a write refused by a read-only file system (or a
// sandbox that mounts one over the path).
var errReadOnlyFS error = syscall.EROFS

// lockFile takes an exclusive, non-blocking lock so a nightly backup and
// a restore never run at the same time.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- the backup's lock file under the data directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another backup or restore is running")
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // best effort: closing the file below releases the lock too
		f.Close()
	}, nil
}

// rootOnly reports why a backup archive could have been changed by
// someone other than root, or nil.
func rootOnly(info fs.FileInfo) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("it is writable by group or others (mode %04o)", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return fmt.Errorf("it is owned by uid %d, not root", st.Uid)
	}
	return nil
}

// appendNoFollow appends a line to dir/sub/name as root without following
// a symlink at any of the three steps (dir is in a root-owned parent; sub
// and name are in directories an unprivileged user owns), creating the
// file with mode if needed, and sets its owner and group on the open file.
func appendNoFollow(dir, sub, name string, line []byte, mode uint32, uid, gid int) error {
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer unix.Close(dfd)
	if err := unix.Mkdirat(dfd, sub, 0o750); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	sfd, err := unix.Openat(dfd, sub, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s/%s: %w", dir, sub, err)
	}
	defer unix.Close(sfd)
	fd, err := unix.Openat(sfd, name, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, mode)
	if err != nil {
		return fmt.Errorf("%s/%s/%s: %w", dir, sub, name, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%s/%s/%s is not a regular file", dir, sub, name)
	}
	if uid >= 0 {
		_ = unix.Fchown(sfd, uid, gid) // best effort: the line is appended whoever owns the directory; the owner is put right at the next append
		_ = unix.Fchown(fd, uid, gid)  // best effort: as above, for the file
		_ = unix.Fchmod(fd, mode)      // best effort: as above, for its mode
	}
	_, err = unix.Write(fd, line)
	return err
}
