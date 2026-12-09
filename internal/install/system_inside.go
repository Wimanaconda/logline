// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The installer runs as root, and some of what it chowns and chmods sits
// in directories the engine's user can write to (the engine's data
// directory). os.Chown and os.Chmod follow a symbolic link, so a link
// planted there, or a directory swapped for one in the middle of a walk,
// would have root hand any file on the host (/etc/shadow, say) to the
// engine's user. Everything below stays inside the directory it is given
// (os.Root) and never follows a link at the end of a path.

// ChownTree chowns a directory and everything in it, links themselves
// rather than what they point at, and nothing outside it.
func (s *Sys) ChownTree(root, owner, group string) error {
	if s.Rehearsal {
		return nil
	}
	uid, gid, err := ids(owner, group)
	if err != nil {
		return err
	}
	return chownTree(root, uid, gid)
}

func chownTree(root string, uid, gid int) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	return fs.WalkDir(r.FS(), ".", func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return r.Lchown(path, uid, gid)
	})
}

// OwnInside sets the mode (unless 0) and the owner of path, which must be
// inside root, without leaving root: a link in the way is never followed
// out of it, and a link at the end is chowned itself and its mode left
// alone.
func (s *Sys) OwnInside(root, path string, mode os.FileMode, owner, group string) error {
	if s.Rehearsal {
		return nil
	}
	uid, gid, err := ids(owner, group)
	if err != nil {
		return err
	}
	return ownInside(root, path, mode, uid, gid)
}

func ownInside(root, path string, mode os.FileMode, uid, gid int) error {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%s is not inside %s", path, root)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	st, err := r.Lstat(rel)
	if err != nil {
		return err
	}
	if mode != 0 && st.Mode()&fs.ModeSymlink == 0 {
		if err := r.Chmod(rel, mode); err != nil {
			return err
		}
	}
	return r.Lchown(rel, uid, gid)
}

// DirInside is Dir for a directory inside root, a directory the engine's
// user can write to: made inside root (a link on the way that leads out
// of it is refused), then its mode and owner set as OwnInside does, so a
// link in its place is chowned itself and nothing it points at changes.
func (s *Sys) DirInside(root, path string, mode os.FileMode, owner, group string) error {
	if err := mkdirInside(root, path, mode); err != nil {
		return err
	}
	return s.OwnInside(root, path, mode, owner, group)
}

// mkdirInside makes path and its parents inside root, never through a
// link that leads out of it.
func mkdirInside(root, path string, mode os.FileMode) error {
	if !inside(root, path) {
		return fmt.Errorf("%s is not inside %s", path, root)
	}
	rel, _ := filepath.Rel(root, path) // cannot fail: inside checked it
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.MkdirAll(rel, mode.Perm())
}

// inside says whether path is below root, not root itself.
func inside(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// setOwnerNoFollow sets the mode and the owner of a file the installer
// has just written, through a descriptor opened without following a link
// at the end of the path: one swapped in after the write fails rather
// than redirecting root.
func setOwnerNoFollow(path string, mode os.FileMode, uid, gid int) error {
	f, err := openNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return f.Chown(uid, gid)
}
