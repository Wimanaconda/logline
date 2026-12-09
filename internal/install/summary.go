// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// InstallSummaryFile is the marker the installer leaves in the engine's
// data directory: what the run did, for the engine to log once into
// index=_internal on its next start and then remove (docs/SELF-LOGGING.md,
// "How errors are reported"). The engine's user owns it, so the engine
// can read and remove it; the installer runs as root.
const InstallSummaryFile = "install-summary.json"

// InstallSummary is the marker's content.
type InstallSummary struct {
	Command         string      `json:"command"` // install or upgrade
	Version         string      `json:"version"`
	PreviousVersion string      `json:"previous_version,omitempty"`
	Upgrade         bool        `json:"upgrade"` // an existing install moved to another engine version
	Rehearsal       bool        `json:"rehearsal,omitempty"`
	Started         time.Time   `json:"started"`
	DurationMS      int64       `json:"duration_ms"`
	Phases          []PhaseTime `json:"phases"`
	Outcome         string      `json:"outcome"` // ok or failed
	FailedPhase     string      `json:"failed_phase,omitempty"`
	Error           string      `json:"error,omitempty"`
}

// InstallSummary is where the installer leaves the marker.
func (p Paths) InstallSummary() string { return filepath.Join(p.EngineData(), InstallSummaryFile) }

// WriteInstallSummary writes the marker for the engine's user. It is
// quiet: the run's log has already said everything the summary holds.
func WriteInstallSummary(sys *Sys, path string, s InstallSummary) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(path, append(data, '\n'), 0o640); err != nil {
		return err
	}
	return sys.OwnInside(filepath.Dir(path), path, 0, EngineUser, EngineUser)
}

// LogInstallSummary logs the marker at path as one INFO line, msg=install,
// with the summary's fields, and removes the marker so the line is logged
// once. It reports whether there was one. A marker that cannot be read
// is reported and left for the operator; one that cannot be removed is
// logged and reported, since the engine would otherwise log it again on
// its next start.
func LogInstallSummary(logger *slog.Logger, path string) (bool, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the install summary in the data directory
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	var s InstallSummary
	if err := json.Unmarshal(data, &s); err != nil {
		return true, fmt.Errorf("%s: %w", path, err)
	}
	attrs := []any{"command", s.Command, "version", s.Version, "outcome", s.Outcome, "duration_ms", s.DurationMS, "started", s.Started.UTC().Format(time.RFC3339), "upgrade", s.Upgrade}
	if s.PreviousVersion != "" {
		attrs = append(attrs, "previous_version", s.PreviousVersion)
	}
	if s.Rehearsal {
		attrs = append(attrs, "rehearsal", true)
	}
	if s.FailedPhase != "" {
		attrs = append(attrs, "failed_phase", s.FailedPhase)
	}
	if s.Error != "" {
		attrs = append(attrs, "err", s.Error)
	}
	attrs = append(attrs, "phases", s.Phases)
	logger.Info("install", attrs...)
	if err := os.Remove(path); err != nil {
		return true, fmt.Errorf("the install summary was logged but not removed: %w", err)
	}
	return true, nil
}
