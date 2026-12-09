// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
)

// The helper's own log of destructive steps (D-SEC-7). The pages ask for
// a restore, a passphrase replacement, a node's or a shard's removal and
// an upgrade with --force after a "type the name" confirmation that the
// engine checks, which guards nothing against an engine that is not
// itself. So the helper writes each such step, before it starts it, to a
// log the engine cannot write: /var/log/logline/helper.log, root's,
// opened for appending only, readable by the engine's group so the
// Health page can show it. doctor and the Health page show the last ten,
// and warn for a day after one, so such a step never runs unseen.

// HelperLog is the helper's log of destructive steps.
func (p Paths) HelperLog() string { return filepath.Join(p.Logs(), "helper.log") }

// HelperLogEntry is one line of the helper's log.
type HelperLogEntry struct {
	Time      time.Time `json:"time"`
	Step      string    `json:"step"`
	Title     string    `json:"title,omitempty"`
	Command   string    `json:"command"`
	Job       string    `json:"job,omitempty"`
	Actor     string    `json:"actor,omitempty"`
	Via       string    `json:"via,omitempty"`
	RequestID string    `json:"request_id,omitempty"`
	// PeerUID is who asked the helper, by the kernel's word: the engine's
	// user for the pages, 0 for root.
	PeerUID int `json:"peer_uid"`
}

// helperLogShown is how many entries doctor and the Health page show.
const helperLogShown = 10

// helperLogRecent is how long after a destructive step the check warns.
const helperLogRecent = 24 * time.Hour

// AppendHelperLog appends one entry to the helper's log, creating it
// root:<engine group> 0640 when missing. A link in its place is refused.
// rehearsal leaves the owner alone.
func AppendHelperLog(p Paths, e HelperLogEntry, rehearsal bool) error {
	if err := os.MkdirAll(p.Logs(), 0o755); err != nil {
		return err
	}
	file := p.HelperLog()
	r, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return err
	}
	defer r.Close()
	name := filepath.Base(file)
	if st, err := r.Lstat(name); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", file)
	}
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", file)
	}
	if !rehearsal {
		_, gid, err := ids("", EngineUser)
		if err != nil {
			gid = 0
		}
		if err := f.Chown(0, gid); err != nil {
			return err
		}
		if err := f.Chmod(0o640); err != nil {
			return err
		}
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// maxHelperLogRead bounds how much of the log's end is read.
const maxHelperLogRead = 1 << 20

// ReadHelperLog returns the last n entries of the helper's log, newest
// first; none when there is no log.
func ReadHelperLog(p Paths, n int) ([]HelperLogEntry, error) {
	f, err := os.Open(p.HelperLog())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if off := st.Size() - maxHelperLogRead; off > 0 {
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHelperLogRead))
	if err != nil {
		return nil, err
	}
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	var out []HelperLogEntry
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var e HelperLogEntry
		if json.Unmarshal(lines[i], &e) != nil {
			continue // the first line of a cut read, or a line not ours
		}
		out = append(out, e)
	}
	return out, nil
}

// helperLog is the check doctor and the Health page share: the last ten
// destructive steps through the helper, a warning for a day after one.
func (c *checker) helperLog(now time.Time) {
	entries, err := ReadHelperLog(c.p, helperLogShown)
	switch {
	case errors.Is(err, os.ErrPermission):
		return
	case err != nil:
		c.r.Add("helper log", health.Warn, "cannot read "+c.p.Host(c.p.HelperLog())+": "+err.Error(), "")
		return
	case len(entries) == 0:
		c.r.Add("helper log", health.OK, "no restore, passphrase replacement, node removal or forced upgrade has gone through the helper", "")
		return
	}
	var parts []string
	recent := 0
	for _, e := range entries {
		if now.Sub(e.Time) < helperLogRecent {
			recent++
		}
		who := e.Actor
		if who == "" {
			who = "unknown"
		}
		if e.Via != "" {
			who += " (" + e.Via + ")"
		}
		parts = append(parts, fmt.Sprintf("%s %s by %s: %s", e.Time.UTC().Format("2006-01-02 15:04 UTC"), e.Step, who, e.Command))
	}
	msg := "the one destructive step through the helper: " + parts[0]
	if len(entries) > 1 {
		msg = fmt.Sprintf("the last %d destructive steps through the helper, newest first: %s", len(entries), strings.Join(parts, "; "))
	}
	if recent > 0 {
		c.r.Add("helper log", health.Warn, fmt.Sprintf("%d in the last 24 hours; %s", recent, msg),
			"check that each was asked for by someone who should have; the log is "+c.p.Host(c.p.HelperLog())+" and the audit log has the same steps (event=ops.*)")
		return
	}
	c.r.Add("helper log", health.OK, msg, "")
}
