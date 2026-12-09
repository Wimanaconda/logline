// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- git object ids are SHA-1 by git's format
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Change is one configuration change to commit: the audit event and
// its target make the subject, the actor is the author, and the
// request id and via go into the body (D29-6).
type Change struct {
	Event, Target string
	// Actor is the account; "" is the engine itself.
	Actor string
	// Via is session, token, cli or import.
	Via       string
	RequestID string
	// Note is added to the body: what a restore restored.
	Note string
}

// subjectOutside is the commit for a change made by editing a store by
// hand, which no audit line describes (D29-2).
const subjectOutside = "changed outside logline"

// Enqueue records a change for the worker (Run) to commit. It never
// blocks.
func (r *Repo) Enqueue(ch Change) {
	r.mu.Lock()
	r.pending = append(r.pending, ch)
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// CommitNow records a change and commits it with everything pending,
// for the CLI, which has no worker.
func (r *Repo) CommitNow(ctx context.Context, ch Change) error {
	r.mu.Lock()
	r.pending = append(r.pending, ch)
	r.mu.Unlock()
	return r.Flush(ctx)
}

// Flush commits the pending changes, or whatever differs from the last
// commit when nothing is pending. Nothing to commit is not an error.
func (r *Repo) Flush(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.commit(ctx)
	r.status.At = r.now()
	r.status.Pending = len(r.pending)
	if err != nil {
		r.status.OK = false
		r.status.Error = err.Error()
		if err.Error() != r.lastErr {
			r.logger.Error("configuration not committed; the change stands and the next commit picks it up", "err", err.Error(), "pending", len(r.pending))
			r.lastErr = err.Error()
		}
	} else {
		r.status.OK = true
		r.status.Error = ""
		if r.lastErr != "" {
			r.logger.Info("configuration commits work again")
			r.lastErr = ""
		}
	}
	r.writeStatus()
	return err
}

// Run commits changes as they are enqueued and, every interval, picks
// up hand edits of the stores. It returns when ctx ends, after a last
// attempt at what is pending.
func (r *Repo) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			r.Flush(fctx) // best effort: the outcome is in the status file and the log
			cancel()
			return
		case <-r.wake:
			r.Flush(ctx) // best effort: logged by Flush
		case <-t.C:
			r.Flush(ctx) // best effort: same
		}
		r.pushIfDue(ctx)
	}
}

// commit does one commit. Caller holds r.mu.
func (r *Repo) commit(ctx context.Context) error {
	if r.unavailable != nil {
		return r.unavailable
	}
	tree, err := Export(r.st)
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if err := Scan(tree); err != nil {
		return err
	}
	want := blobs(tree)
	if r.headTree != nil && same(r.headTree, want) {
		// Nothing changed since the commit this process last saw: no
		// git needed. Changes whose write produced no exported
		// difference (a password reset) are done with.
		r.pending = nil
		return nil
	}
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	head, err := r.head(ctx)
	if err != nil {
		return err
	}
	have := map[string]string{}
	if head != "" {
		if have, err = r.lsTree(ctx, head); err != nil {
			return err
		}
	}
	if head != "" && same(have, want) {
		// Another process committed this state already (the CLI beside
		// the engine), or the change exported nothing new.
		r.headTree = want
		r.pending = nil
		r.noteHead(ctx, head)
		return nil
	}
	if head != r.status.Head {
		r.noteHead(ctx, head) // another process moved the head; the mirror wants that too
	}
	changes := r.pending
	subject, body, author := message(changes)
	sha, err := r.fastImport(ctx, head, tree, author, subject, body)
	if err != nil {
		return err
	}
	r.fixOwner()
	r.headTree = want
	r.pending = nil
	r.noteHead(ctx, sha)
	r.pushDue = r.remote.URL != ""
	r.logger.Info("configuration committed", "commit", sha[:12], "subject", subject, "files", countChanged(have, want))
	return nil
}

// author of a commit.
type author struct{ name, email string }

var engineAuthor = author{"logline", "engine@logline"}

// message builds the subject, body and author: one change is itself,
// several changes are listed (D29-8), none is a hand edit.
func message(changes []Change) (subject, body string, a author) {
	switch len(changes) {
	case 0:
		return subjectOutside, "", engineAuthor
	case 1:
		ch := changes[0]
		subject = strings.TrimSpace(ch.Event + " " + ch.Target)
		var lines []string
		if ch.RequestID != "" {
			lines = append(lines, "Request-Id: "+ch.RequestID)
		}
		if ch.Via != "" {
			lines = append(lines, "Via: "+ch.Via)
		}
		if ch.Note != "" {
			lines = append(lines, "", ch.Note)
		}
		return subject, strings.Join(lines, "\n"), authorOf(ch.Actor)
	}
	var lines []string
	for _, ch := range changes {
		line := "- " + strings.TrimSpace(ch.Event+" "+ch.Target)
		var meta []string
		if ch.Actor != "" {
			meta = append(meta, "by "+ch.Actor)
		}
		if ch.RequestID != "" {
			meta = append(meta, "Request-Id: "+ch.RequestID)
		}
		if ch.Via != "" {
			meta = append(meta, "Via: "+ch.Via)
		}
		if len(meta) > 0 {
			line += " (" + strings.Join(meta, "; ") + ")"
		}
		lines = append(lines, line)
	}
	return fmt.Sprintf("several changes (%d)", len(changes)), strings.Join(lines, "\n"), engineAuthor
}

// authorOf is the actor as git's author: the name as it is, minus the
// characters git's format reserves, and <actor@logline>.
func authorOf(actor string) author {
	name := strings.Map(func(c rune) rune {
		if c == '<' || c == '>' || c == '\n' || c == '\r' {
			return -1
		}
		return c
	}, actor)
	name = strings.TrimSpace(name)
	if name == "" {
		return engineAuthor
	}
	local := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			return c
		}
		return -1
	}, name)
	if local == "" {
		local = "actor"
	}
	return author{name, local + "@logline"}
}

// fastImport writes one commit holding exactly the tree, on top of
// parent ("" for the first), and returns its hash.
func (r *Repo) fastImport(ctx context.Context, parent string, tree Tree, a author, subject, body string) (string, error) {
	msg := subject
	if body != "" {
		msg += "\n\n" + body
	}
	msg += "\n"
	ts := fmt.Sprintf("%d +0000", r.now().Unix())
	var in bytes.Buffer
	fmt.Fprintf(&in, "commit refs/heads/%s\nmark :1\nauthor %s <%s> %s\ncommitter %s <%s> %s\ndata %d\n%s\n", Branch, a.name, a.email, ts, engineAuthor.name, engineAuthor.email, ts, len(msg), msg)
	if parent != "" {
		fmt.Fprintf(&in, "from %s\n", parent)
	}
	in.WriteString("deleteall\n")
	for _, p := range tree.Paths() {
		fmt.Fprintf(&in, "M 100644 inline %s\ndata %d\n", p, len(tree[p]))
		in.Write(tree[p])
		in.WriteString("\n")
	}
	in.WriteString("done\n")
	if _, err := r.run(ctx, &in, nil, "fast-import", "--quiet", "--done"); err != nil {
		return "", err
	}
	sha, err := r.head(ctx)
	if err != nil {
		return "", err
	}
	if sha == "" || sha == parent {
		return "", fmt.Errorf("git fast-import wrote no commit")
	}
	return sha, nil
}

// head is the latest commit, or "" when there is none yet.
func (r *Repo) head(ctx context.Context) (string, error) {
	out, err := r.run(ctx, nil, nil, "rev-parse", "--verify", "--quiet", "refs/heads/"+Branch)
	if err != nil {
		var ge *gitError
		if strings.TrimSpace(out) == "" && errors.As(err, &ge) && ge.stderr == "" {
			return "", nil // no commits yet
		}
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// lsTree is the files of a commit with their blob hashes.
func (r *Repo) lsTree(ctx context.Context, commit string) (map[string]string, error) {
	out, err := r.run(ctx, nil, nil, "ls-tree", "-r", "-z", commit)
	if err != nil {
		return nil, err
	}
	have := map[string]string{}
	for _, rec := range strings.Split(out, "\x00") {
		// <mode> blob <sha>\t<path>
		meta, path, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		f := strings.Fields(meta)
		if len(f) == 3 {
			have[path] = f[2]
		}
	}
	return have, nil
}

// blobs hashes the tree's files as git would.
func blobs(t Tree) map[string]string {
	out := make(map[string]string, len(t))
	for p, b := range t {
		h := sha1.New() // #nosec G401 -- git object ids are SHA-1 by git's format
		fmt.Fprintf(h, "blob %d\x00", len(b))
		h.Write(b)
		out[p] = hex.EncodeToString(h.Sum(nil))
	}
	return out
}

func same(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func countChanged(have, want map[string]string) int {
	n := 0
	for k, v := range want {
		if have[k] != v {
			n++
		}
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			n++
		}
	}
	return n
}

// IsConfigEvent says whether an audit event changes the configuration
// the repository holds, so the server knows which successful events to
// commit after.
func IsConfigEvent(event string) bool {
	switch event {
	case "sso.provider.test", "savedsearch.run", "mail.test", "detection.test", "detection.preview", "destination.test", "intel.preview", "intel.taxii.discover", "egress.test":
		return false // tried something; changed nothing
	case "intel.feed.refresh", "intel.build":
		return false // fetched or rebuilt data; the configuration is as it was
	case "vuln.check", "vuln.upload", "vuln.inbox", "vuln.export":
		return false // checked the platform or filed a finding; the decisions are as they were
	case "dashboard.export", "dashboard.report", "dashboard.embed.create", "dashboard.embed.delete":
		return false // drew or mailed a dashboard; embed links hold secrets and stay out of the history
	}
	switch event {
	case "agents.setup":
		return true // makes the agents' input and imports their sourcetype
	case "agent.update", "agent.remove", "agent.enroll", "agent.cert.revoke", "agent.cert.allow":
		return true // an agent's record, agents/<id>.json
	case "guard.update":
		return true // resource protection's settings, resource-guard.json; its halts and roll-offs are not configuration
	}
	for _, p := range []string{"input.", "hec.token.", "sourcetype.", "dashboard.", "user.", "role.", "sso.", "config.", "retention.", "savedsearch.", "mail.", "agent.group.",
		"agent.config.", "agent.action.", "agent.job.", "app.", "lookup.", "macro.", "extraction.", "detection.", "inbox.settings", "inbox.view.", "destination.", "intel.", "vuln.", "firewall.", "egress."} {
		if strings.HasPrefix(event, p) {
			return true
		}
	}
	return false
}
