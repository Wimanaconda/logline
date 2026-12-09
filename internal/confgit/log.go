// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Entry is one commit of the history.
type Entry struct {
	SHA       string       `json:"sha"`
	Short     string       `json:"short"`
	At        time.Time    `json:"at"`
	Author    string       `json:"author"`
	Subject   string       `json:"subject"`
	Body      string       `json:"body,omitempty"`
	RequestID string       `json:"request_id,omitempty"`
	Via       string       `json:"via,omitempty"`
	Files     []FileChange `json:"files"`
}

// FileChange is one file of a commit: A added, M modified, D deleted.
type FileChange struct {
	Status string `json:"status"`
	Path   string `json:"path"`
}

// MaxLog caps how many entries Log returns.
const MaxLog = 500

// Log is the history, newest first: up to n entries (0 is 50), only
// those touching path when it is set ("dashboards/" is a kind,
// "dashboards/ops.json" one object).
func (r *Repo) Log(ctx context.Context, n int, path string) ([]Entry, error) {
	if r.unavailable != nil {
		return nil, r.unavailable
	}
	if n <= 0 {
		n = 50
	}
	if n > MaxLog {
		n = MaxLog
	}
	if err := checkPath(path); err != nil {
		return nil, err
	}
	head, err := r.head(ctx)
	if err != nil {
		return nil, err
	}
	if head == "" {
		return []Entry{}, nil
	}
	args := []string{"log", "--format=%x1e%H%x1f%h%x1f%aI%x1f%an%x1f%s%x1f%b%x1f", "--name-status", "--no-renames", "-n", fmt.Sprint(n), "refs/heads/" + Branch}
	if path != "" {
		args = append(args, "--", path)
	}
	out, err := r.run(ctx, nil, nil, args...)
	if err != nil {
		return nil, err
	}
	entries := []Entry{}
	for _, rec := range strings.Split(out, "\x1e") {
		f := strings.SplitN(rec, "\x1f", 7)
		if len(f) < 7 {
			continue
		}
		e := Entry{SHA: f[0], Short: f[1], Author: f[3], Subject: f[4], Body: strings.TrimSpace(f[5]), Files: []FileChange{}}
		e.At, _ = time.Parse(time.RFC3339, f[2]) // cannot fail: git prints RFC 3339 for %aI
		for _, line := range strings.Split(e.Body, "\n") {
			if v, ok := strings.CutPrefix(line, "Request-Id: "); ok {
				e.RequestID = v
			} else if v, ok := strings.CutPrefix(line, "Via: "); ok {
				e.Via = v
			}
		}
		for _, line := range strings.Split(strings.TrimSpace(f[6]), "\n") {
			status, p, ok := strings.Cut(line, "\t")
			if ok && status != "" {
				e.Files = append(e.Files, FileChange{Status: status[:1], Path: p})
			}
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Diff is the unified diff between two commits, or between a commit
// and its parent when to is "", for path only when it is set.
func (r *Repo) Diff(ctx context.Context, from, to, path string) (string, error) {
	if r.unavailable != nil {
		return "", r.unavailable
	}
	if err := checkPath(path); err != nil {
		return "", err
	}
	fromSHA, err := r.Resolve(ctx, from)
	if err != nil {
		return "", err
	}
	var args []string
	if to == "" {
		args = []string{"show", "--format=", "--no-renames", "--no-color", fromSHA}
	} else {
		toSHA, err := r.Resolve(ctx, to)
		if err != nil {
			return "", err
		}
		args = []string{"diff", "--no-renames", "--no-color", fromSHA, toSHA}
	}
	if path != "" {
		args = append(args, "--", path)
	}
	return r.run(ctx, nil, nil, args...)
}

// Resolve turns a ref a user typed (a hash, a prefix, HEAD~2, main)
// into a commit hash.
func (r *Repo) Resolve(ctx context.Context, ref string) (string, error) {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\r\n") {
		return "", fmt.Errorf("%q is not a commit", ref)
	}
	name := ref
	if ref == "HEAD" || strings.HasPrefix(ref, "HEAD~") || strings.HasPrefix(ref, "HEAD^") {
		name = Branch + ref[4:]
	}
	out, err := r.run(ctx, nil, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("%q is not a commit in the configuration history", ref)
	}
	return strings.TrimSpace(out), nil
}

// checkPath keeps a path filter to the repository's own names.
func checkPath(p string) error {
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "-") || strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n\\") {
		return errors.New("path must be a repository path such as dashboards/ or inputs/syslog.json")
	}
	return nil
}
