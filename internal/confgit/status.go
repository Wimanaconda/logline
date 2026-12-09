// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// Status is config-git-status.json: the last commit attempt's outcome,
// written by whoever committed last (the engine or the CLI) and read by
// doctor and the Health page.
type Status struct {
	// OK is whether the last attempt succeeded, which includes finding
	// nothing to commit.
	OK bool `json:"ok"`
	// At is the last attempt.
	At time.Time `json:"at"`
	// Head is the latest commit, Commits how many there are, LastCommit
	// when it was written.
	Head       string    `json:"head,omitempty"`
	Commits    int       `json:"commits,omitempty"`
	LastCommit time.Time `json:"last_commit,omitzero"`
	// Error is why the last attempt failed.
	Error string `json:"error,omitempty"`
	// Pending counts the changes waiting for a successful commit.
	Pending int `json:"pending,omitempty"`
}

// StatusPath is where the status file lives under a data directory.
func StatusPath(dataDir string) string { return filepath.Join(dataDir, StatusFile) }

// ReadStatus reads the status file.
func ReadStatus(dataDir string) (Status, error) {
	var st Status
	// Inside an os.Root of the data directory, a regular file: doctor
	// reads it as root (F-417-8).
	err := fsutil.ReadJSONInside(dataDir, StatusFile, &st, 4<<20)
	return st, err
}

// Status is the state as this process last saw it.
func (r *Repo) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *Repo) writeStatus() {
	if err := fsutil.WriteJSON(StatusPath(r.dir), r.status, 0o640); err != nil {
		r.logger.Warn("cannot write the configuration history status", "path", StatusPath(r.dir), "err", err.Error())
	}
}

// refreshStatus records the head after opening an existing repository.
// Caller holds no lock.
func (r *Repo) refreshStatus(ctx context.Context) {
	head, _ := r.head(ctx) // best effort: "" when the history is empty or git fails; the next commit reports that
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.OK = true
	r.status.At = r.now()
	r.status.Error = ""
	r.noteHead(ctx, head)
	r.writeStatus()
}

// noteHead brings the status to the head git has, which another
// process (the CLI beside the engine) may have moved: the count and the
// last commit's time come from git when the head is new to us. Caller
// holds r.mu.
func (r *Repo) noteHead(ctx context.Context, head string) {
	if head == "" || head == r.status.Head {
		return
	}
	r.status.Head = head
	r.status.Commits = r.count(ctx)
	if r.remote.URL != "" && r.remote.Pushed != head {
		r.pushDue = true
	}
	if out, err := r.run(ctx, nil, nil, "log", "-1", "--format=%ct", head); err == nil {
		if secs, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil {
			r.status.LastCommit = time.Unix(secs, 0).UTC()
		}
	}
}

// count is the number of commits; 0 when git cannot say.
func (r *Repo) count(ctx context.Context) int {
	out, err := r.run(ctx, nil, nil, "rev-list", "--count", "refs/heads/"+Branch)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(out)) // cannot fail: git prints an integer
	return n
}
