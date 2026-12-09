// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	rguard "github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/selfmetrics"
)

// The Health page: the doctor's checks, the three services with restart
// and logs through the root helper, host resources and ingest figures.

func (s *Server) statusOptions() install.StatusOptions {
	o := install.StatusOptions{
		Paths:   s.paths(),
		Sys:     &install.Sys{Log: &install.Log{Out: io.Discard}},
		Client:  s.cfg.Client,
		DB:      s.cfg.Database,
		Version: s.cfg.Version,
		Started: s.started,
		// The shard checks reach the other nodes as the engine does.
		NodeClient: s.nodeClient,
	}
	if s.cfg.Store != nil {
		o.DataDir = s.cfg.Store.Dir
		o.Store = s.cfg.Store
	}
	return o
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	rep := s.statusReport(r.Context())
	st := s.visibleSearches(r)
	rep.Searches = &st
	writeJSON(w, http.StatusOK, healthPage{StatusReport: rep, Guard: s.healthGuard()})
}

// healthPage is the report with what the Health page measures it
// against: resource protection's marks and this node's resources, so
// the page's "normal", "busy" and "high" are where the engine acts.
type healthPage struct {
	*install.StatusReport
	Guard healthGuard `json:"guard"`
}

// healthGuard is resource protection as the Health page reads it, for
// anyone with health.read: the marks and actions, and this node's
// resources with their levels (Settings, Resource protection has the
// rest, for settings.write). Running is false where the guard is not
// running in this engine: the marks are then the defaults, which a
// guard would start with.
type healthGuard struct {
	Running      bool                `json:"running"`
	Off          bool                `json:"off,omitempty"`
	Disk         rguard.Thresholds   `json:"disk"`
	Memory       rguard.Thresholds   `json:"memory"`
	DiskAction   string              `json:"disk_action"`
	MemoryAction string              `json:"memory_action"`
	EarlyMinutes int                 `json:"early_minutes"`
	Halted       bool                `json:"halted,omitempty"`
	Shedding     bool                `json:"shedding,omitempty"`
	Reason       string              `json:"reason,omitempty"`
	Since        time.Time           `json:"since,omitzero"`
	Resources    []healthGuardResult `json:"resources"`
}

// healthGuardResult is one filesystem or the memory as the guard
// judged it at its last measure.
type healthGuardResult struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Total     int64             `json:"total"`
	Used      int64             `json:"used"`
	Free      int64             `json:"free"`
	Pct       float64           `json:"pct"`
	Level     rguard.Level      `json:"level"`
	Since     time.Time         `json:"since,omitzero"`
	FullInMin *float64          `json:"full_in_min,omitempty"`
	Early     bool              `json:"early,omitempty"`
	Grace     bool              `json:"grace,omitempty"`
	Headroom  bool              `json:"headroom"`
	Uses      []string          `json:"uses,omitempty"`
	Marks     rguard.Thresholds `json:"thresholds"`
	// HostPct and ClickHousePct are the memory's two figures (the worse
	// counts): the host's share in use and ClickHouse's share of its own
	// limit.
	HostPct       float64 `json:"host_pct,omitempty"`
	ClickHousePct float64 `json:"clickhouse_pct,omitempty"`
	Error         string  `json:"error,omitempty"`
}

func (s *Server) healthGuard() healthGuard {
	set := rguard.Defaults()
	out := healthGuard{Resources: []healthGuardResult{}}
	g := s.cfg.Guard
	if g != nil {
		set = g.Settings()
		st := g.Status()
		out.Running, out.Off = true, set.Off || st.Off
		out.Halted, out.Shedding, out.Reason, out.Since = st.Halted, st.Shedding, st.Reason, st.Since
		for _, r := range st.Resources {
			x := healthGuardResult{ID: r.ID, Kind: r.Kind, Name: r.Name, Total: r.Total, Used: r.Used, Free: r.Free, Pct: r.Pct, Level: r.Level,
				Since: r.Since, FullInMin: r.FullInMin, Early: r.Early, Grace: r.Grace, Headroom: r.Headroom, Marks: r.Thresholds, Error: r.Error}
			for _, u := range r.Uses {
				x.Uses = append(x.Uses, u.What)
			}
			if r.Memory != nil {
				x.HostPct, x.ClickHousePct = r.Memory.HostPct(), r.Memory.ClickHousePct()
			}
			out.Resources = append(out.Resources, x)
		}
	}
	out.Disk, out.Memory = set.Disk, set.Memory
	out.DiskAction, out.MemoryAction, out.EarlyMinutes = set.DiskAction, set.MemoryAction, set.EarlyMinutes
	return out
}

// visibleSearches is the limiter's status with the searches the caller
// may see: everyone's for an admin, their own for anyone else. The counts
// are the host's either way.
func (s *Server) visibleSearches(r *http.Request) limits.Status {
	p, _ := principalFrom(r.Context())
	st := s.searches.Status()
	mine := st.Searches[:0:0]
	for _, x := range st.Searches {
		if p.can(auth.CapSearchesAdmin) || x.User == p.User.Name {
			mine = append(mine, x)
		}
	}
	st.Searches = mine
	if !p.can(auth.CapSearchesAdmin) {
		st.ByUser = map[string]int{p.User.Name: st.ByUser[p.User.Name]}
	}
	return st
}

// handleBackups is the Storage page's backups panel: the index root
// writes after every backup and target change (the backups directory
// itself is root's alone) and the last run's status.
func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	p := s.paths()
	var out struct {
		install.BackupIndex
		Indexed bool                  `json:"indexed"`
		Status  *install.BackupStatus `json:"status,omitempty"`
		Error   string                `json:"error,omitempty"`
		// Keep is how many nightly backups the host keeps, from the
		// nightly unit; 0 when it is not installed.
		Keep int `json:"keep"`
		// Schedule is the nightly backup's time and its next window
		// (local time on the host, as RFC 3339 with the offset); empty
		// when the timer is not installed.
		Schedule *backupSchedule `json:"schedule,omitempty"`
		// Check is the last check of the target in the nightly backup's
		// sandbox (backup-check.json), when it is for the target set now.
		Check *install.BackupCheck `json:"check,omitempty"`
		// Verified is the last verification of each backup, on the host
		// and at the target (backup-verify.json).
		Verified install.BackupVerifications `json:"verified"`
		// Local is the space of the file system the backups are on.
		Local *diskSpace `json:"local,omitempty"`
	}
	idx, err := install.ReadBackupIndex(p)
	switch {
	case err == nil:
		out.BackupIndex, out.Indexed = idx, true
	case !errors.Is(err, os.ErrNotExist):
		out.Error = err.Error()
	}
	if out.Backups == nil {
		out.Backups = []install.BackupIndexEntry{}
	}
	if st, err := install.ReadBackupStatus(p); err == nil {
		out.Status = &st
	}
	out.Keep = install.UnitBackupKeep(p)
	if at := install.UnitBackupSchedule(p); at != "" {
		from, to := install.NextBackupWindow(at, time.Now())
		out.Schedule = &backupSchedule{At: at, NextFrom: from.Format(time.RFC3339), NextTo: to.Format(time.RFC3339), DelayMinutes: int(install.BackupTimerDelay.Minutes())}
	}
	if c, err := install.ReadBackupCheck(p); err == nil && (out.Location == "" || c.Location == out.Location) {
		out.Check = &c
	}
	out.Verified = install.ReadBackupVerifications(p)
	for name, rec := range out.Verified.Target {
		// A copy read from another target is not this one's.
		if rec.Location != out.Location {
			delete(out.Verified.Target, name)
		}
	}
	if free, total, err := install.DiskFree(p.Data()); err == nil {
		out.Local = &diskSpace{Free: free, Total: total}
	}
	writeJSON(w, http.StatusOK, out)
}

// backupSchedule is the nightly backup's time for the Backups page.
type backupSchedule struct {
	At           string `json:"at"`
	NextFrom     string `json:"next_from"`
	NextTo       string `json:"next_to"`
	DelayMinutes int    `json:"delay_minutes"`
}

// diskSpace is a file system's free and total bytes.
type diskSpace struct {
	Free  int64 `json:"free"`
	Total int64 `json:"total"`
}

// backupCheckEvery is how often the engine has the helper check the
// backup target inside the nightly backup's sandbox; backupCheckFirst
// is the first check's delay after a start.
const (
	backupCheckEvery = 12 * time.Hour
	backupCheckFirst = 3 * time.Minute
)

// RunBackupChecks has the root helper check the backup target twice a
// day inside the nightly backup's sandbox (docs/BACKUP.md, "The nightly
// backup's sandbox"), so the Health page's "backup target access" and
// its built-in alert know before the night whether the night's copy
// can work. Only while a target is set; quietly nothing without the
// helper (a host logline install did not set up).
func (s *Server) RunBackupChecks(ctx context.Context) {
	t := time.NewTimer(backupCheckFirst)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		t.Reset(backupCheckEvery)
		idx, err := install.ReadBackupIndex(s.paths())
		if err != nil || (idx.Target != install.TargetPath && idx.Target != install.TargetS3 && idx.Target != install.TargetSFTP) {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, install.BackupCheckTimeout+10*time.Second)
		c, err := s.helper().CheckBackupTarget(cctx)
		cancel()
		switch {
		case errors.Is(err, install.ErrNoHelper):
		case err != nil:
			s.cfg.Logger.Warn("backups: the target's check through the helper did not run", "err", err.Error())
		case !c.OK:
			s.cfg.Logger.Warn("backups: the nightly backup cannot use the target", "target", c.Location, "err", c.Error)
		}
	}
}

// paths is the installation layout under cfg.Root.
func (s *Server) paths() install.Paths {
	if s.cfg.Root == "" {
		return install.Paths{Root: "/"}
	}
	return install.Paths{Root: s.cfg.Root}
}

func (s *Server) helper() install.HelperClient {
	return install.HelperClient{SocketPath: s.paths().HelperSocket()}
}

func (s *Server) handleServiceRestart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := install.ServiceUnits[name]; !ok {
		writeError(w, http.StatusNotFound, "no such service")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	out, err := s.helper().Restart(ctx, name)
	s.audit(r, "service.restart", name, err, nil)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, install.ErrNoHelper) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": out})
}

func (s *Server) handleServiceLogs(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := install.ServiceUnits[name]; !ok {
		writeError(w, http.StatusNotFound, "no such service")
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("lines")) // best effort: a bad lines= is the default
	if n <= 0 {
		n = 200
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out, err := s.helper().Logs(ctx, name, n)
	s.audit(r, "service.logs", name, err, map[string]any{"lines": n})
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, install.ErrNoHelper) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, out) // #nosec G705 -- journal lines served as text/plain with nosniff, never HTML; best effort: a client that went away gets nothing
}

// EngineStats is what the self-metrics collector samples from the engine
// itself: searches running now and the search jobs by state.
func (s *Server) EngineStats() selfmetrics.EngineStats {
	st, js := s.searches.Status(), s.jobs.Status()
	out := selfmetrics.EngineStats{SearchesRunning: st.Running, JobsQueued: js.Queued, JobsRunning: js.Running}
	if s.cfg.Firewall != nil {
		// The HEC front shares the guard, so its inputs' counts are here
		// too.
		out.Firewall = map[string]selfmetrics.FirewallCount{}
		for scope, c := range s.cfg.Firewall.Counts() {
			out.Firewall[scope] = selfmetrics.FirewallCount{Allowed: c.Allowed, Refused: c.Refused, WouldRefuse: c.WouldRefuse}
		}
		// Vector's inputs: what Vector refused since it started (its own
		// counters, which restart with it).
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if counts, _, err := s.vectorRefusals(ctx); err == nil {
			for scope, n := range counts {
				c := out.Firewall[scope]
				c.Refused += n
				out.Firewall[scope] = c
			}
		}
	}
	return out
}
