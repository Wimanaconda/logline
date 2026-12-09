// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// Profile sizes every memory-bound knob from the host's RAM. One function
// decides, so adding RAM later and re-running the installer recomputes
// everything consistently.
type Profile struct {
	Name string `json:"name"` // small, medium, large
	RAM  int64  `json:"ram"`
	CPUs int    `json:"cpus"`

	// ClickHouse
	CHMaxServerMemory   int64 `json:"ch_max_server_memory"`
	CHMarkCache         int64 `json:"ch_mark_cache"`
	CHUncompressedCache int64 `json:"ch_uncompressed_cache"`
	CHMaxQueryMemory    int64 `json:"ch_max_query_memory"`
	CHMaxConcurrent     int   `json:"ch_max_concurrent_queries"`
	CHBackgroundPool    int   `json:"ch_background_pool"`

	// Vector
	VectorBufferBytes int64 `json:"vector_buffer_bytes"`

	// Engine
	MaxEvents int `json:"max_events"`

	// Search bounds one search and how many run at once: the search
	// user's ClickHouse profile and the engine's caps.
	Search limits.Limits `json:"search"`
}

const (
	mib = int64(1) << 20
	gib = int64(1) << 30
)

// Tune picks a profile for a host with ram bytes and cpus cores. name
// forces a profile ("small", "medium", "large"); "" or "auto" decides from
// RAM.
func Tune(ram int64, cpus int, name string) Profile {
	p := Profile{RAM: ram, CPUs: cpus}
	switch name {
	case "small", "medium", "large":
		p.Name = name
	default:
		switch {
		case ram < 6*gib:
			p.Name = "small"
		case ram < 24*gib:
			p.Name = "medium"
		default:
			p.Name = "large"
		}
	}
	// ClickHouse gets about half the host; the OS, Vector and the engine
	// share the rest. Small hosts give ClickHouse a little more because
	// the others' floors are fixed.
	// Searches: the number that may run at once and the size a result may
	// reach grow with the profile; what one search may scan is a backstop
	// behind its time limit, sized to roughly what such a host reads in
	// that time.
	s := &p.Search
	switch p.Name {
	case "small":
		p.CHMaxServerMemory = ram * 55 / 100
		p.VectorBufferBytes = 512 * mib
		p.MaxEvents = 5000
		p.CHMaxConcurrent = 8
		s.Concurrency, s.PerUser, s.PerAdmin = 3, 2, 3
		s.MaxRowsToRead, s.MaxBytesToRead = 1_000_000_000, 1<<40
		s.TableRows, s.TableBytes = 50_000, 32*mib
	case "medium":
		p.CHMaxServerMemory = ram * 50 / 100
		p.VectorBufferBytes = 2 * gib
		p.MaxEvents = 10000
		p.CHMaxConcurrent = 32
		s.Concurrency, s.PerUser, s.PerAdmin = 8, 3, 6
		s.MaxRowsToRead, s.MaxBytesToRead = 5_000_000_000, 4<<40
		s.TableRows, s.TableBytes = 100_000, 64*mib
	default:
		p.CHMaxServerMemory = ram * 50 / 100
		p.VectorBufferBytes = 4 * gib
		p.MaxEvents = 20000
		p.CHMaxConcurrent = 64
		s.Concurrency, s.PerUser, s.PerAdmin = 16, 4, 8
		s.MaxRowsToRead, s.MaxBytesToRead = 20_000_000_000, 16<<40
		s.TableRows, s.TableBytes = 200_000, 128*mib
	}
	// Subsearches are bounded the same on every profile (docs/LOOKUPS.md,
	// "Subsearches"); a role may set its own rows and time.
	s.SubsearchRows, s.SubsearchTimeout, s.SubsearchDepth = 10_000, 60*time.Second, 3
	// A search's text is bounded the same everywhere (D411-2).
	s.MaxQueryBytes = 64 << 10
	p.CHMaxServerMemory = clamp(p.CHMaxServerMemory, 768*mib, 1<<40)
	p.CHMarkCache = clamp(p.CHMaxServerMemory/8, 128*mib, 5*gib)
	p.CHUncompressedCache = clamp(p.CHMaxServerMemory/16, 64*mib, 8*gib)
	p.CHMaxQueryMemory = clamp(p.CHMaxServerMemory*60/100, 512*mib, 64*gib)
	// Never under ClickHouse's own default of 16: its start-up sanity
	// check wants background_pool_size times the merge and mutation
	// concurrency ratio (2) to cover the free-entry thresholds of its
	// merge tree settings (20 and 25), so a smaller pool refuses to
	// start on a host with few cores. The threads idle when there is
	// nothing to merge.
	p.CHBackgroundPool = clampInt(cpus, 16, 32)
	// One search may use a quarter of ClickHouse's memory: one bad search
	// cannot starve ingest, and when several big ones meet,
	// max_server_memory_usage stops them before the host runs out. Half
	// the cores per search leaves the rest to ingest and merges.
	s.Timeout = 2 * time.Minute
	s.MaxMemory = clamp(p.CHMaxServerMemory/4, 512*mib, 16*gib)
	// Every search together may use half of ClickHouse's memory, so a
	// few large ones meeting leave the rest to ingest and merges before
	// max_server_memory_usage stops queries at random (D135-7).
	s.MaxMemoryAll = max(s.MaxMemory, p.CHMaxServerMemory/2)
	s.MaxThreads = clampInt((cpus+1)/2, 1, 16)
	s.Events = p.MaxEvents
	return p
}

func clamp(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Human prints bytes as GiB or MiB.
func Human(b int64) string {
	switch {
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%d MiB", b/mib)
	}
	return fmt.Sprintf("%d B", b)
}

// TuneOptions run `logline tune`.
type TuneOptions struct {
	Root    string
	Profile string // "" keeps what the host has; small, medium, large or auto
	Yes     bool
	Out     io.Writer
	In      io.Reader
}

// Configure writes the configuration the profile feeds, for this version
// and this host, from the install record already on the host: the
// ClickHouse configuration step (config.xml, the search profile and the
// limits in users.xml) and the engine configuration step (engine.env), as
// `logline tune` runs them, without the restarts and doctor. `logline
// restore` runs it on the files an archive brought back (#267): an older
// release's users.xml and engine.env become this version's, sized for
// this host's RAM, keeping the restored passwords (they must decrypt
// with the restored master key), the forced profile, the operator's
// engine.local.env and the recorded store; install.json then names this
// engine version. The caller's Options carry the recorded address and
// ports, as RunTune passes them.
func (i *Installer) Configure(ctx context.Context) error {
	i.facts = Gather(ctx, i.sys)
	ram := i.facts.RAM
	if ram == 0 {
		ram = 4 * gib
	}
	if !exists(i.p.MasterKey()) {
		return fmt.Errorf("no master key at %s", i.p.Host(i.p.MasterKey()))
	}
	k, err := secrets.Load(i.p.MasterKey())
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}
	i.key = k
	if err := readJSON(i.p.State(), &i.state); err != nil {
		return fmt.Errorf("%s: %w", i.p.Host(i.p.State()), err)
	}
	i.previousVersion = i.state.EngineVersion
	if err := openPasswords(i.p, i.key, &i.state); err != nil {
		return err
	}
	i.profile = Tune(ram, i.facts.CPUs, i.state.ForcedProfile)
	i.log.Infof("%s RAM, %d CPUs: profile %s; the configuration is written for engine %s", Human(ram), i.facts.CPUs, i.profile.Name, i.version)
	// Both steps save the state, so the version goes in first.
	i.state.EngineVersion = i.version
	i.state.UpdatedAt = time.Now().UTC()
	for _, s := range []step{
		{"ClickHouse configuration", i.clickhouseConfig},
		{"Engine configuration", i.engineConfig},
	} {
		if err := s.run(ctx); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return nil
}

// RunTune recomputes the limits from the host's RAM (or the profile
// given), on top of the operator's overrides, and applies them: the
// installer's configuration steps with the host's recorded choices, then
// the restarts and doctor (D135-1).
func RunTune(ctx context.Context, opt TuneOptions, version string) error {
	if opt.Root == "" {
		opt.Root = "/"
	}
	p := Paths{Root: opt.Root}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return fmt.Errorf("no install found at %s: %w", p.Host(p.State()), err)
	}
	inst := New(Options{Root: opt.Root, Addr: st.Addr, Names: st.Names, HECPort: st.HECPort, SyslogPort: st.SyslogPort,
		Profile: opt.Profile, Yes: opt.Yes, Out: opt.Out, In: opt.In, Command: "tune", TuneOnly: true}, version)
	return inst.Run(ctx)
}
