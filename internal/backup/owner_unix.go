// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package backup

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"sync"
	"syscall"
)

var (
	nameMu sync.Mutex
	users  = map[uint32]string{}
	groups = map[uint32]string{}
)

// ownerNames returns the owner and group names of a file, or the numeric
// ids when the names are unknown.
func ownerNames(info fs.FileInfo) (string, string) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}
	nameMu.Lock()
	defer nameMu.Unlock()
	u, ok := users[st.Uid]
	if !ok {
		u = strconv.FormatUint(uint64(st.Uid), 10)
		if x, err := user.LookupId(u); err == nil {
			u = x.Username
		}
		users[st.Uid] = u
	}
	g, ok := groups[st.Gid]
	if !ok {
		g = strconv.FormatUint(uint64(st.Gid), 10)
		if x, err := user.LookupGroupId(g); err == nil {
			g = x.Name
		}
		groups[st.Gid] = g
	}
	return u, g
}

// openRegular opens a file for reading without following a symlink and
// without blocking on a FIFO, and returns it with what fstat says about
// the open file, or ok=false when it is not a regular file. An
// unprivileged owner swapping the path between listing and reading can
// therefore make root read only a regular file that really is at the path.
func openRegular(path string) (f *os.File, info fs.FileInfo, ok bool, err error) {
	f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- opened without following a link at its end, and checked to be a regular file
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, false, nil // a symlink now
		}
		return nil, nil, false, err
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, false, err
	}
	return f, info, true, nil
}
