// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package guard is resource protection (docs/RESOURCE-PROTECTION.md):
// every engine watches, every few seconds, the filesystems that hold
// what Logline writes and the host's memory, and when one becomes
// critical it acts as the administrator chose. Ingestion halts (the
// default) in a way that loses as little as possible: the HEC front
// answers 503 with Retry-After, agents are told to pause and keep their
// positions, Vector's file and journald inputs stop and resume from
// their checkpoints, TCP listeners close so senders keep their queues,
// and what cannot be held (UDP) is counted. On a disk the administrator
// may choose to roll off the oldest whole days instead, and for memory
// to shed load (the heaviest running searches, the scheduled searches,
// the summaries' backfills). Ingestion resumes by itself once the
// resource is back below its resume point.
package guard

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// SettingsDoc is the settings' document in the state store: one for the
// tenant, so every node of a cluster guards itself with the same rules.
const SettingsDoc = "resource-guard.json"

// The actions at critical.
const (
	// ActionHalt stops taking new events until the resource is back
	// below its resume point (disk and memory; the default for both).
	ActionHalt = "halt"
	// ActionRollOff deletes the oldest whole days of events, oldest
	// first, until the filesystem is below its resume point (disk).
	ActionRollOff = "rolloff"
	// ActionShed cancels the heaviest running searches and pauses the
	// scheduled searches and the summaries' backfills (memory).
	ActionShed = "shed"
)

// Thresholds are the percentages a resource changes state at: warning
// from Warn, critical from Critical, and once critical it stays so
// until it is back at or below Resume (hysteresis).
type Thresholds struct {
	Warn     float64 `json:"warn"`
	Critical float64 `json:"critical"`
	Resume   float64 `json:"resume"`
}

// Settings are the administrator's choices.
type Settings struct {
	// Off turns the guard's actions off: the resources are still
	// measured and shown, nothing is halted or rolled off. The zero
	// value is on, so a tenant that never saved settings is guarded.
	Off bool `json:"off,omitempty"`
	// Disk and Memory are the thresholds of the filesystems and of the
	// host's memory (ClickHouse's own memory against its limit counts
	// with the host's: the worse of the two).
	Disk   Thresholds `json:"disk"`
	Memory Thresholds `json:"memory"`
	// DiskAction is ActionHalt or ActionRollOff; MemoryAction is
	// ActionHalt or ActionShed.
	DiskAction   string `json:"disk_action"`
	MemoryAction string `json:"memory_action"`
	// EarlyMinutes raises a filesystem past its warning to critical when
	// at the rate it fills now it would be full within this many
	// minutes; 0 turns the forecast off.
	EarlyMinutes int `json:"early_minutes"`
	// MinDays is how many days back a roll-off keeps every index at
	// least: today is never rolled off, 1 lets yesterday go, 7 keeps the
	// last week. IndexMinDays sets it per index.
	MinDays      int            `json:"min_days"`
	IndexMinDays map[string]int `json:"index_min_days,omitempty"`
	// Protected indexes are never rolled off: their events of a day that
	// goes are kept (copied aside and back). The platform's own indexes
	// that are not protected go last: a first pass keeps them too.
	Protected []string  `json:"protected"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// PlatformIndexes are the platform's own indexes (ingest.PlatformIndexes,
// repeated so this package needs nothing of ingest): a roll-off keeps
// them in its first pass and lets the unprotected ones go only when the
// other indexes' days were not enough.
var PlatformIndexes = []string{"_alerts", "_audit", "_internal", "_metrics"}

// Defaults are the settings of a tenant that never saved any (D448-2):
// guard on, halting for both kinds, nothing deleted unless an
// administrator chooses roll-off; the audit trail protected.
func Defaults() Settings {
	return Settings{
		// ClickHouse needs free room to merge: a merge writes its new
		// part before it drops the old ones, up to the size of the parts
		// it merges, and it stops choosing big merges as the free space
		// shrinks. 10% kept free at critical leaves the day's merges room
		// on all but the smallest disks; the guard also warns when the
		// free space is under the largest day's size (merge headroom).
		Disk: Thresholds{Warn: 80, Critical: 90, Resume: 85},
		// The kernel's out-of-memory killer acts at 100%; ClickHouse's
		// own limit is 90% of the memory by default. Critical at 95% of
		// the host (or 95% of ClickHouse's limit) leaves it room to fail
		// a query instead of the host killing it.
		Memory:       Thresholds{Warn: 85, Critical: 95, Resume: 90},
		DiskAction:   ActionHalt,
		MemoryAction: ActionHalt,
		EarlyMinutes: 10,
		MinDays:      1,
		Protected:    []string{"_audit"},
	}
}

var indexName = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)

// ValidIndex says a name can be an index (lowercase letters, digits, _
// and -, up to 63).
func ValidIndex(s string) bool { return indexName.MatchString(s) }

// Normalized fills what a stored document leaves out with the defaults
// and sorts the lists, so two equal settings marshal the same.
func (s Settings) Normalized() Settings {
	d := Defaults()
	if s.Disk == (Thresholds{}) {
		s.Disk = d.Disk
	}
	if s.Memory == (Thresholds{}) {
		s.Memory = d.Memory
	}
	if s.DiskAction == "" {
		s.DiskAction = d.DiskAction
	}
	if s.MemoryAction == "" {
		s.MemoryAction = d.MemoryAction
	}
	if s.MinDays == 0 {
		s.MinDays = d.MinDays
	}
	if s.Protected == nil {
		s.Protected = d.Protected
	}
	s.Protected = slices.Clone(s.Protected)
	sort.Strings(s.Protected)
	s.Protected = slices.Compact(s.Protected)
	if len(s.IndexMinDays) == 0 {
		s.IndexMinDays = nil
	}
	return s
}

// Validate says what is wrong with settings, in words for the page.
func (s Settings) Validate() error {
	check := func(what string, t Thresholds) error {
		for _, v := range []float64{t.Warn, t.Critical, t.Resume} {
			if v < 10 || v > 99 {
				return fmt.Errorf("%s: every threshold is a percentage from 10 to 99", what)
			}
		}
		if t.Warn > t.Critical {
			return fmt.Errorf("%s: the warning (%g%%) must not be above critical (%g%%)", what, t.Warn, t.Critical)
		}
		if t.Resume >= t.Critical {
			return fmt.Errorf("%s: the resume point (%g%%) must be below critical (%g%%), or ingestion would flap", what, t.Resume, t.Critical)
		}
		if t.Critical-t.Resume < 2 {
			return fmt.Errorf("%s: the resume point must be at least 2 points below critical, or ingestion would flap", what)
		}
		return nil
	}
	if err := check("disk", s.Disk); err != nil {
		return err
	}
	if err := check("memory", s.Memory); err != nil {
		return err
	}
	if s.DiskAction != ActionHalt && s.DiskAction != ActionRollOff {
		return fmt.Errorf("disk_action: %q is not halt or rolloff", s.DiskAction)
	}
	if s.MemoryAction != ActionHalt && s.MemoryAction != ActionShed {
		return fmt.Errorf("memory_action: %q is not halt or shed", s.MemoryAction)
	}
	if s.EarlyMinutes < 0 || s.EarlyMinutes > 1440 {
		return errors.New("early_minutes: from 0 (off) to 1440")
	}
	if s.MinDays < 1 || s.MinDays > 3650 {
		return errors.New("min_days: from 1 to 3650 (today is never rolled off)")
	}
	for ix, n := range s.IndexMinDays {
		if !ValidIndex(ix) {
			return fmt.Errorf("index_min_days: %q is not an index name", ix)
		}
		if n < 1 || n > 3650 {
			return fmt.Errorf("index_min_days %s: from 1 to 3650", ix)
		}
	}
	if len(s.IndexMinDays) > 500 {
		return errors.New("index_min_days: at most 500 indexes")
	}
	if len(s.Protected) > 100 {
		return errors.New("protected: at most 100 indexes")
	}
	for _, ix := range s.Protected {
		if !ValidIndex(ix) {
			return fmt.Errorf("protected: %q is not an index name", ix)
		}
	}
	return nil
}

// MinDaysOf is the days a roll-off keeps of an index at least.
func (s Settings) MinDaysOf(index string) int {
	if n, ok := s.IndexMinDays[index]; ok && n > 0 {
		return n
	}
	return max(s.MinDays, 1)
}

// IsProtected says a roll-off keeps every event of an index.
func (s Settings) IsProtected(index string) bool { return slices.Contains(s.Protected, index) }

// Describe is the settings in a sentence, for the audit line and the
// history.
func (s Settings) Describe() string {
	n := s.Normalized()
	var b strings.Builder
	if n.Off {
		b.WriteString("off (measured, nothing acted on); ")
	}
	fmt.Fprintf(&b, "disk %g/%g/%g%% (warn/critical/resume), %s; memory %g/%g/%g%%, %s",
		n.Disk.Warn, n.Disk.Critical, n.Disk.Resume, n.DiskAction, n.Memory.Warn, n.Memory.Critical, n.Memory.Resume, n.MemoryAction)
	if n.EarlyMinutes > 0 {
		fmt.Fprintf(&b, "; critical early when full within %d min", n.EarlyMinutes)
	}
	fmt.Fprintf(&b, "; roll-off keeps %d day(s)", n.MinDays)
	if len(n.IndexMinDays) > 0 {
		keys := make([]string, 0, len(n.IndexMinDays))
		for k := range n.IndexMinDays {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = fmt.Sprintf("%s %d", k, n.IndexMinDays[k])
		}
		b.WriteString(" (" + strings.Join(parts, ", ") + ")")
	}
	if len(n.Protected) > 0 {
		b.WriteString(", never " + strings.Join(n.Protected, ", "))
	}
	return b.String()
}

// ReadSettings reads the settings, the defaults when none were saved,
// and the document's version for a write that must not overwrite
// another's.
func ReadSettings(st state.Store) (Settings, string, error) {
	s := Defaults()
	ver, err := state.ReadJSON(st, SettingsDoc, &s)
	if err != nil {
		return Defaults(), "", err
	}
	return s.Normalized(), ver, nil
}

// SaveSettings validates and writes the settings over the version read.
func SaveSettings(st state.Store, s Settings, expect string) error {
	s = s.Normalized()
	if err := s.Validate(); err != nil {
		return err
	}
	_, err := state.WriteJSON(st, SettingsDoc, s, expect)
	return err
}
