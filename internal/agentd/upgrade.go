// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

// Upgrades from the engine (docs/AGENT.md, "Upgrades"; D118-10). The
// engine offers its build when an agent is behind and an operator or the
// agent's group asks. The agent downloads it over its pinned connection,
// checks the size and SHA-256 the engine announced, runs the new build's
// version and self-test, notes what it is about to do in upgrade.json,
// switches to it and exits for its service manager to start the new one.
// The new build clears the note at its first check-in; one that does not
// start cleanly three times, or cannot check in for five minutes,
// switches back, and the old build, started again, records the version
// as failed so it is not tried again for a day.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/releasekey"
)

// Layout is how the agent is installed, which says how it switches
// builds; nil for an agent not run as an installed service, which is not
// upgraded from the engine.
type Layout struct {
	// Linux: a directory per version and a link to the one that runs.
	Versions string // /opt/logline-agent/versions
	Current  string // /opt/logline-agent/current, a link to versions/<v>
	// Windows and macOS: the one program file the service runs, swapped
	// with the new build (the running file can be renamed).
	Program string
}

func (l *Layout) linked() bool { return l.Versions != "" }

// upgradeMarker is upgrade.json in the state directory.
type upgradeMarker struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Prev     string    `json:"prev"` // the link's old target, or the program's old copy
	Switched time.Time `json:"switched"`
	Starts   int       `json:"starts"`           // starts of the new build before its first check-in
	Failed   string    `json:"failed,omitempty"` // why it was switched back
}

const (
	upgradeMarkerFile = "upgrade.json"
	upgradeFailedFile = "upgrade-failed.json"
	upgradeMaxStarts  = 3
	upgradeCheckin    = 5 * time.Minute
	upgradeFailedFor  = 24 * time.Hour
	upgradeExitCode   = 75 // the service manager starts the agent again
)

// trialBuild runs a downloaded build before the switch: its version must
// be the one asked for, and its self-test with this agent's file and
// state must find nothing this build does not find too (an input that
// cannot run on this host fails both, and is no reason to stay). A
// variable for tests.
var trialBuild = func(ctx context.Context, path, version string, l *Local) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("the new build does not run here: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), version) {
		return fmt.Errorf("the new build says it is %q, not %s", strings.TrimSpace(string(out)), version)
	}
	if l.Path != "" {
		out, err = exec.CommandContext(ctx, path, "self-test", "--config", l.Path, "--state", l.StateDir).CombinedOutput() // #nosec G204 -- the build just downloaded, checked against the announced SHA-256 and the release key's signature, run with fixed arguments and no shell
		if err != nil {
			if fresh := newProblems(string(out), SelfTest(l)); len(fresh) > 0 {
				return fmt.Errorf("the new build's self-test: %s", strings.Join(fresh, "; "))
			}
		}
	}
	return nil
}

// newProblems are the problems a new build's self-test printed that the
// running build's own self-test does not have. An input's problem counts
// as known when the running build has one for the same input, whatever
// its words. A self-test that failed without saying why is a problem.
func newProblems(out string, known []string) []string {
	key := func(p string) string {
		if strings.HasPrefix(p, "input ") {
			if id, _, ok := strings.Cut(p, ":"); ok {
				return id
			}
		}
		return p
	}
	have := map[string]bool{}
	for _, p := range known {
		have[key(p)] = true
	}
	var fresh []string
	said := false
	for _, line := range strings.Split(out, "\n") {
		p, ok := strings.CutPrefix(strings.TrimSpace(line), "problem: ")
		if !ok {
			continue
		}
		said = true
		if !have[key(p)] {
			fresh = append(fresh, p)
		}
	}
	if !said {
		return []string{strings.TrimSpace(out)}
	}
	return fresh
}

func (a *Agent) setUpgradeState(s string) { a.upgradeState.Store(s) }

// upgrade takes the engine's offer, once at a time, off the check-in's
// path.
func (a *Agent) upgrade(ctx context.Context, u *agent.Upgrade) {
	switch {
	case u.Version == a.Version:
		return
	case a.Layout == nil:
		a.setUpgradeState("offered " + u.Version + "; this agent is not run as an installed service, so it is upgraded by installing a new download")
		return
	case !agent.VersionRe.MatchString(u.Version) || !strings.HasPrefix(u.Path, agent.PathPrefix+"/builds/") || u.Size <= 0 || u.Size > 256<<20 || len(u.SHA256) != 64:
		a.setUpgradeState("the engine's upgrade offer is not one the agent takes")
		return
	case a.failedRecently(u.Version):
		a.setUpgradeState("offered " + u.Version + ": not taken, it failed on this host within the last day")
		return
	}
	// The build's signature, before a byte is downloaded: the SHA-256 it
	// covers is the one the download is checked against.
	unsigned, err := a.checkBuild(u)
	if err != nil {
		msg := "offered " + u.Version + ": refused, " + err.Error() + "; this version keeps running (a build made without the release key needs the agent installed with --trust-unsigned-builds)"
		if prev, _ := a.upgradeState.Load().(string); prev != msg {
			a.Log.Warn("upgrade refused; this version keeps running", "to", u.Version, "why", err.Error())
		}
		a.setUpgradeState(msg)
		return
	}
	if !a.upgrading.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer a.upgrading.Store(false)
		if unsigned {
			a.setUpgradeState("upgrading to " + u.Version + ", a build without the release key's signature, taken as this agent was installed with --trust-unsigned-builds")
			a.Log.Warn("upgrading to a build without the release key's signature (--trust-unsigned-builds)", "from", a.Version, "to", u.Version)
		} else {
			a.setUpgradeState("upgrading to " + u.Version)
			a.Log.Info("upgrading", "from", a.Version, "to", u.Version)
		}
		if err := a.doUpgrade(ctx, u); err != nil {
			a.discardBuild(u.Version)
			if ctx.Err() != nil {
				return
			}
			a.Log.Error("upgrade failed; this version keeps running", "to", u.Version, "err", err.Error())
			a.recordFailed(u.Version)
			a.setUpgradeState("upgrade to " + u.Version + " failed: " + err.Error())
		}
	}()
}

// upgradeTrust is how this agent takes builds (Status.UpgradeTrust).
func (a *Agent) upgradeTrust() string {
	switch {
	case !releasekey.Carried():
		return agent.TrustSHA256
	case a.Local != nil && a.Local.TrustUnsignedBuilds:
		return agent.TrustUnsigned
	}
	return agent.TrustReleaseKey
}

// checkBuild checks an offered build's signature against the release
// keys this agent carries (D-SEC-5; any of them, while the key is
// rotated, D417-29). An agent without a key takes the build by its
// SHA-256, as before 1.6. One installed with --trust-unsigned-builds
// takes a build whose signature is missing or does not verify, and says
// so (unsigned); any other is refused.
func (a *Agent) checkBuild(u *agent.Upgrade) (unsigned bool, err error) {
	ks := releasekey.Keys()
	if len(ks) == 0 {
		return false, nil
	}
	err = releasekey.VerifyAgentBuildByAny(ks, u.Signature, runtime.GOOS, runtime.GOARCH, u.Version, u.SHA256)
	if err == nil {
		return false, nil
	}
	if a.Local != nil && a.Local.TrustUnsignedBuilds {
		return true, nil
	}
	return false, err
}

func (a *Agent) doUpgrade(ctx context.Context, u *agent.Upgrade) error {
	l := a.Layout
	var dir, final string
	if l.linked() {
		dir = filepath.Join(l.Versions, u.Version)
		final = filepath.Join(dir, "logline-agent")
	} else {
		dir = filepath.Dir(l.Program)
		final = l.Program + ".new"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".download")
	if err := a.download(ctx, u, tmp); err != nil {
		os.Remove(tmp) // best effort: a partial download
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp) // best effort: a partial download
		return err
	}
	if err := trialBuild(ctx, final, u.Version, a.Local); err != nil {
		return err
	}
	m := upgradeMarker{From: a.Version, To: u.Version, Switched: time.Now().UTC()}
	if l.linked() {
		prev, err := os.Readlink(l.Current)
		if err != nil {
			return fmt.Errorf("reading %s: %w", l.Current, err)
		}
		m.Prev = prev
	} else {
		m.Prev = l.Program + ".old"
	}
	if err := a.state.writeJSON(upgradeMarkerFile, &m, 0o600); err != nil {
		return err
	}
	if err := switchTo(l, final, u.Version); err != nil {
		os.Remove(filepath.Join(a.state.Dir, upgradeMarkerFile)) // best effort: nothing switched
		return err
	}
	a.Log.Info("switched to the new build; restarting into it", "to", u.Version)
	a.stopAll()
	if err := a.state.Flush(0, true); err != nil {
		a.Log.Warn("positions not saved", "err", err.Error())
	}
	a.Exit(upgradeExitCode)
	return nil
}

// download fetches the build to path, checking the announced size and
// sum, and makes it executable.
func (a *Agent) download(ctx context.Context, u *agent.Upgrade, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700) // #nosec G304 -- the download's place in the agent's own build directory
	if err != nil {
		return err
	}
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h)}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	err = a.client.Download(dctx, u.Path, u.Size, &pacedWriter{ctx: dctx, w: cw, gov: a.gov})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("downloading the build: %w", err)
	}
	if cw.n != u.Size {
		return fmt.Errorf("the build is %d bytes, the engine announced %d", cw.n, u.Size)
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != u.SHA256 {
		return fmt.Errorf("the build's SHA-256 is %s, the engine announced %s", sum[:12], u.SHA256[:12])
	}
	return os.Chmod(path, 0o755)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// pacedWriter holds a download to the agent's CPU budget.
type pacedWriter struct {
	ctx context.Context
	w   io.Writer
	gov *Governor
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	if p.gov != nil {
		if err := p.gov.Pace(p.ctx); err != nil {
			return 0, err
		}
	}
	return p.w.Write(b)
}

// switchTo makes the new build the one the service runs.
func switchTo(l *Layout, final, version string) error {
	if l.linked() {
		rel, err := filepath.Rel(filepath.Dir(l.Current), filepath.Dir(final))
		if err != nil {
			return err
		}
		return relink(l.Current, rel)
	}
	old := l.Program + ".old"
	os.Remove(old) // best effort: the copy before last
	if err := os.Rename(l.Program, old); err != nil {
		return fmt.Errorf("moving the running build aside: %w", err)
	}
	if err := os.Rename(final, l.Program); err != nil {
		if rerr := os.Rename(old, l.Program); rerr != nil {
			return fmt.Errorf("putting the new build in place: %v; and putting the old one back: %v", err, rerr)
		}
		return fmt.Errorf("putting the new build in place: %w", err)
	}
	return nil
}

// relink points the link at target, atomically: a new link renamed over
// the old one.
func relink(link, target string) error {
	tmp := link + ".new"
	os.Remove(tmp) // best effort: left by an interrupted switch
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, link)
}

// switchBack undoes a switch.
func switchBack(l *Layout, m *upgradeMarker) error {
	if l.linked() {
		return relink(l.Current, m.Prev)
	}
	if _, err := os.Stat(m.Prev); err != nil {
		return err
	}
	failed := l.Program + ".failed"
	os.Remove(failed) // best effort: an earlier failure's copy
	if err := os.Rename(l.Program, failed); err != nil {
		return err
	}
	return os.Rename(m.Prev, l.Program)
}

// checkUpgrade runs at start. The new build counts its starts and
// switches back after too many; the old one, started after a switch back,
// records the version as failed. It answers true when the agent must exit
// for its service manager to start the other build.
func (a *Agent) checkUpgrade() bool {
	var m upgradeMarker
	ok, err := a.state.readJSON(upgradeMarkerFile, &m)
	if err != nil || !ok {
		if err != nil {
			a.Log.Warn("upgrade.json does not read; removed", "err", err.Error())
			os.Remove(filepath.Join(a.state.Dir, upgradeMarkerFile)) // best effort: unreadable
		}
		return false
	}
	if m.To != a.Version {
		why := m.Failed
		if why == "" {
			why = "the new build is not the one running"
		}
		a.Log.Error("the upgrade was undone", "to", m.To, "why", why)
		a.recordFailed(m.To)
		a.setUpgradeState("upgrade to " + m.To + " was undone: " + why)
		os.Remove(filepath.Join(a.state.Dir, upgradeMarkerFile)) // best effort: noted above
		return false
	}
	m.Starts++
	if m.Starts > upgradeMaxStarts && a.Layout != nil {
		return a.rollback(&m, fmt.Sprintf("it did not start cleanly %d times", upgradeMaxStarts))
	}
	if err := a.state.writeJSON(upgradeMarkerFile, &m, 0o600); err != nil {
		a.Log.Warn("upgrade.json not written", "err", err.Error())
	}
	a.mu.Lock()
	a.pendingUpgrade = &m
	a.mu.Unlock()
	a.setUpgradeState("upgraded from " + m.From + "; waiting for the first check-in")
	return false
}

// upgradeCheckedIn is called after every check-in: the first one that
// works confirms the new build; five minutes without one undoes it.
func (a *Agent) upgradeCheckedIn(ok bool) {
	a.mu.Lock()
	m := a.pendingUpgrade
	a.mu.Unlock()
	if m == nil {
		return
	}
	if ok {
		a.mu.Lock()
		a.pendingUpgrade = nil
		a.mu.Unlock()
		os.Remove(filepath.Join(a.state.Dir, upgradeMarkerFile)) // best effort: confirmed
		a.Log.Info("upgrade confirmed", "from", m.From, "to", m.To)
		a.setUpgradeState("upgraded from " + m.From + " at " + m.Switched.Format(time.RFC3339))
		a.pruneBuilds(m)
		return
	}
	if time.Since(m.Switched) > upgradeCheckin && a.Layout != nil {
		if a.rollback(m, "it could not check in for five minutes") {
			a.stopAll()
			if err := a.state.Flush(0, true); err != nil {
				a.Log.Warn("positions not saved", "err", err.Error())
			}
			a.Exit(upgradeExitCode)
		}
	}
}

// rollback switches back to the previous build and says whether the
// agent must exit for it to start.
func (a *Agent) rollback(m *upgradeMarker, why string) bool {
	m.Failed = why
	if err := a.state.writeJSON(upgradeMarkerFile, m, 0o600); err != nil {
		a.Log.Warn("upgrade.json not written", "err", err.Error())
	}
	if err := switchBack(a.Layout, m); err != nil {
		a.Log.Error("the upgrade could not be undone; this build keeps running", "to", m.To, "why", why, "err", err.Error())
		os.Remove(filepath.Join(a.state.Dir, upgradeMarkerFile)) // best effort: nothing to go back to
		return false
	}
	a.Log.Error("undoing the upgrade", "to", m.To, "back to", m.From, "why", why)
	return true
}

// rollbackUpgrade goes back to the build that ran before this one, as the
// engine asks when a group upgrade's health check failed on this agent
// (agent.CommandRollback). It notes the switch in upgrade.json as an
// undone upgrade, so the previous build, started again, records this
// version as failed and says why in its status, and exits for the
// service manager to start that build.
func (a *Agent) rollbackUpgrade(ctx context.Context, why string) error {
	l := a.Layout
	if l == nil {
		a.setUpgradeState("asked to go back to the previous build; this agent is not run as an installed service")
		return errors.New("this agent is not run as an installed service, so it keeps no previous build")
	}
	m := upgradeMarker{To: a.Version, Switched: time.Now().UTC(), Failed: why}
	if l.linked() {
		prev := previousBuild(l.Versions, a.Version)
		if prev == "" {
			a.Log.Error("asked to go back to the previous build, and none is kept", "version", a.Version)
			a.setUpgradeState("asked to go back to the previous build, and none is kept")
			return errors.New("no previous build is kept on this host")
		}
		rel, err := filepath.Rel(filepath.Dir(l.Current), filepath.Join(l.Versions, prev))
		if err != nil {
			a.Log.Error("going back to the previous build", "err", err.Error())
			return err
		}
		m.From, m.Prev = prev, rel
	} else {
		m.From, m.Prev = "the previous build", l.Program+".old"
		if _, err := os.Stat(m.Prev); err != nil {
			a.Log.Error("asked to go back to the previous build, and none is kept", "version", a.Version)
			a.setUpgradeState("asked to go back to the previous build, and none is kept")
			return errors.New("no previous build is kept on this host")
		}
	}
	// A build before 1.6 refuses an agent.json with a proxy setting or
	// trust_unsigned_builds and would not start: the rollback waits until
	// the setting is gone.
	if a.Local.Proxy != nil || a.Local.TrustUnsignedBuilds {
		prev := m.From
		if !l.linked() {
			prev = buildVersion(m.Prev)
		}
		if prev == "" || agent.Older(prev, proxyVersion) {
			var msg string
			if a.Local.Proxy != nil {
				msg = "asked to go back to the previous build, which does not read agent.json's proxy setting and would not start; remove the setting first (logline-agent proxy set environment), then roll back"
			} else {
				msg = "asked to go back to the previous build, which does not read agent.json's trust_unsigned_builds and would not start; remove that line from " + a.Local.Path + " and restart the agent first, then roll back"
			}
			a.Log.Error(msg, "previous", prev)
			a.setUpgradeState(msg)
			return errors.New(msg)
		}
	}
	if !a.upgrading.CompareAndSwap(false, true) {
		return errors.New("an upgrade or a rollback is in progress")
	}
	go func() {
		defer a.upgrading.Store(false)
		if err := a.state.writeJSON(upgradeMarkerFile, &m, 0o600); err != nil {
			a.Log.Error("upgrade.json not written; the rollback is not done", "err", err.Error())
			return
		}
		if err := switchBack(l, &m); err != nil {
			os.Remove(filepath.Join(a.state.Dir, upgradeMarkerFile)) // best effort: nothing switched
			a.Log.Error("the rollback could not switch builds; this build keeps running", "err", err.Error())
			a.setUpgradeState("asked to go back to the previous build, and the switch failed: " + err.Error())
			return
		}
		a.Log.Error("going back to the previous build, as the engine asked", "from", a.Version, "to", m.From, "why", why)
		a.stopAll()
		if err := a.state.Flush(0, true); err != nil {
			a.Log.Warn("positions not saved", "err", err.Error())
		}
		if ctx.Err() == nil {
			a.Exit(upgradeExitCode)
		}
	}()
	return nil
}

// proxyVersion is the first version that reads agent.json's proxy.
const proxyVersion = "1.6.0"

// buildVersion is the version a build says it is ("logline-agent
// 1.4.0"), or "" when it does not run. A variable for tests.
var buildVersion = func(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if f := strings.Fields(string(out)); err == nil && len(f) == 2 {
		return f[1]
	}
	return ""
}

// previousBuild is the newest build in versions older than version that
// is still there to run, or "".
func previousBuild(versions, version string) string {
	ents, err := os.ReadDir(versions)
	if err != nil {
		return ""
	}
	best := ""
	for _, e := range ents {
		v := e.Name()
		if !e.IsDir() || v == version || !agent.VersionRe.MatchString(v) || !agent.Older(v, version) {
			continue
		}
		if _, err := os.Stat(filepath.Join(versions, v, "logline-agent")); err != nil {
			continue
		}
		if best == "" || agent.Older(best, v) {
			best = v
		}
	}
	return best
}

// pruneBuilds keeps the running build and the one before it.
func (a *Agent) pruneBuilds(m *upgradeMarker) {
	l := a.Layout
	if l == nil || !l.linked() {
		return
	}
	keep := map[string]bool{m.To: true, filepath.Base(m.Prev): true}
	ents, err := os.ReadDir(l.Versions)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() && !keep[e.Name()] && agent.VersionRe.MatchString(e.Name()) {
			os.RemoveAll(filepath.Join(l.Versions, e.Name())) // best effort: an old build
		}
	}
}

// discardBuild removes a build that was downloaded and not switched to.
func (a *Agent) discardBuild(version string) {
	l := a.Layout
	if l.linked() {
		cur, _ := os.Readlink(l.Current) // best effort: an unreadable link is not this version
		if filepath.Base(cur) != version {
			os.RemoveAll(filepath.Join(l.Versions, version)) // best effort: a failed download
		}
		return
	}
	os.Remove(l.Program + ".new") // best effort: a failed download
}

func (a *Agent) failedRecently(version string) bool {
	failed := map[string]time.Time{}
	if _, err := a.state.readJSON(upgradeFailedFile, &failed); err != nil {
		return false
	}
	t, ok := failed[version]
	return ok && time.Since(t) < upgradeFailedFor
}

func (a *Agent) recordFailed(version string) {
	failed := map[string]time.Time{}
	a.state.readJSON(upgradeFailedFile, &failed) // best effort: a fresh list when it does not read
	for v, t := range failed {
		if time.Since(t) > upgradeFailedFor {
			delete(failed, v)
		}
	}
	failed[version] = time.Now().UTC()
	if err := a.state.writeJSON(upgradeFailedFile, failed, 0o600); err != nil {
		a.Log.Warn("upgrade-failed.json not written", "err", err.Error())
	}
}
