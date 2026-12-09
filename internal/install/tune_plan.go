// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"io"
	"strings"

	"github.com/Wimanaconda/logline/internal/limits"
)

// TuneChange is one value `logline tune` sets: what it is now and what
// the tune would make it.
type TuneChange struct {
	Name    string `json:"name"` // the variable, or the profile's field
	What    string `json:"what"` // in words
	Now     string `json:"now"`
	Next    string `json:"next"`
	Changed bool   `json:"changed"`
}

// TunePlan is what `logline tune --dry-run` prints: the host's RAM and
// cores, the profile they give, and every value the tune writes beside
// what the host has now. The Tune entry under Settings shows it before
// it runs the tune (docs/SEARCH-LIMITS.md, "Changing the limits").
type TunePlan struct {
	RAM        int64        `json:"ram"`
	CPUs       int          `json:"cpus"`
	Profile    string       `json:"profile"`     // what the tune would use
	NowProfile string       `json:"now_profile"` // what install.json records
	Forced     bool         `json:"forced"`      // the profile is forced (--profile at install or tune)
	Overrides  []string     `json:"overrides"`   // the variables engine.local.env sets
	Changes    []TuneChange `json:"changes"`
	Changed    int          `json:"changed"`
}

// PlanTune is what a tune with profile ("" keeps the host's, as RunTune
// does; "auto" lets the RAM decide) would write on the host under p with
// ram bytes and cpus cores. It reads install.json, engine.env and
// engine.local.env, and changes nothing.
func PlanTune(p Paths, ram int64, cpus int, profile string) (TunePlan, error) {
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return TunePlan{}, fmt.Errorf("no install found at %s: %w", p.Host(p.State()), err)
	}
	if ram == 0 {
		ram = 4 * gib
	}
	name, forced := profile, st.ForcedProfile
	switch name {
	case "":
		name = st.ForcedProfile
	case "auto":
		name, forced = "", ""
	default:
		forced = name
	}
	next := Tune(ram, cpus, name)
	over, err := readLocalLimits(p)
	if err != nil {
		return TunePlan{}, err
	}
	nextLim := over.WithDefaults(next.Search)
	// What the engine runs with now is engine.env's; a host whose file
	// is unreadable is compared with what install.json recorded.
	nowLim := st.Profile.Search
	if env, err := ReadEnv(p.EngineEnv()); err == nil {
		if l, err := limits.FromEnv(func(k string) string { return env[k] }); err == nil {
			nowLim = l.WithDefaults(st.Profile.Search)
		}
	}
	plan := TunePlan{RAM: ram, CPUs: cpus, Profile: next.Name, NowProfile: st.Profile.Name, Forced: forced != ""}
	for _, kv := range over.Env() {
		if kv[1] != "0" {
			plan.Overrides = append(plan.Overrides, kv[0])
		}
	}
	add := func(name, what, now, nxt string) {
		c := TuneChange{Name: name, What: what, Now: now, Next: nxt, Changed: now != nxt}
		if c.Changed {
			plan.Changed++
		}
		plan.Changes = append(plan.Changes, c)
	}
	cur := st.Profile
	num := func(v int) string {
		if v <= 0 {
			return "unknown"
		}
		return fmt.Sprint(v)
	}
	add("profile", "Sizing profile", orUnknown(cur.Name), next.Name)
	add("clickhouse_memory", "ClickHouse memory limit", humanOrUnknown(cur.CHMaxServerMemory), Human(next.CHMaxServerMemory))
	add("clickhouse_query_memory", "ClickHouse memory of one query", humanOrUnknown(cur.CHMaxQueryMemory), Human(next.CHMaxQueryMemory))
	add("clickhouse_mark_cache", "ClickHouse mark cache", humanOrUnknown(cur.CHMarkCache), Human(next.CHMarkCache))
	add("clickhouse_uncompressed_cache", "ClickHouse uncompressed cache", humanOrUnknown(cur.CHUncompressedCache), Human(next.CHUncompressedCache))
	add("clickhouse_concurrent_queries", "ClickHouse queries at once", num(cur.CHMaxConcurrent), num(next.CHMaxConcurrent))
	add("clickhouse_background_pool", "ClickHouse background threads", num(cur.CHBackgroundPool), num(next.CHBackgroundPool))
	add("vector_buffer", "Vector disk buffer", humanOrUnknown(cur.VectorBufferBytes), Human(next.VectorBufferBytes))
	nowEnv := nowLim.Env()
	for i, kv := range nextLim.Env() {
		add(kv[0], LimitWords[kv[0]], nowEnv[i][1], kv[1])
	}
	return plan, nil
}

// LimitWords names the search limits in words, as the Search limits page
// does.
var LimitWords = map[string]string{
	limits.EnvTimeout:          "Time in ClickHouse (seconds)",
	limits.EnvMaxMemory:        "Memory of one search (bytes)",
	limits.EnvMaxMemoryAll:     "Memory of all searches (bytes)",
	limits.EnvMaxRowsToRead:    "Rows one search may scan",
	limits.EnvMaxBytesToRead:   "Bytes one search may scan",
	limits.EnvMaxThreads:       "Threads per search",
	limits.EnvConcurrency:      "Searches at once on the host",
	limits.EnvPerUser:          "Searches at once per user",
	limits.EnvPerAdmin:         "Searches at once per admin",
	limits.EnvEvents:           "Raw events a search returns",
	limits.EnvTableRows:        "Rows a table returns",
	limits.EnvTableBytes:       "Bytes a table returns",
	limits.EnvSubsearchRows:    "Rows a subsearch returns",
	limits.EnvSubsearchTimeout: "Time of a subsearch (seconds)",
	limits.EnvSubsearchDepth:   "Subsearch depth",
	limits.EnvMaxQueryBytes:    "Length of a search (bytes)",
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func humanOrUnknown(b int64) string {
	if b <= 0 {
		return "unknown"
	}
	return Human(b)
}

// Print writes the plan as `logline tune --dry-run` shows it.
func (t TunePlan) Print(w io.Writer) {
	forced := ""
	if t.Forced {
		forced = ", forced"
	}
	fmt.Fprintf(w, "%s of RAM and %d CPUs: profile %s%s (install.json records %s)\n\n", Human(t.RAM), t.CPUs, t.Profile, forced, orUnknown(t.NowProfile))
	fmt.Fprintf(w, "  %-40s %-16s %s\n", "", "now", "after the tune")
	for _, c := range t.Changes {
		mark := " "
		if c.Changed {
			mark = "*"
		}
		fmt.Fprintf(w, "%s %-40s %-16s %s\n", mark, c.What, c.Now, c.Next)
	}
	fmt.Fprintln(w)
	if len(t.Overrides) > 0 {
		fmt.Fprintf(w, "engine.local.env overrides %s; the tune keeps them.\n", strings.Join(t.Overrides, ", "))
	}
	switch t.Changed {
	case 0:
		fmt.Fprintln(w, "Nothing changes; a tune would write the same values and restart the services.")
	case 1:
		fmt.Fprintln(w, "1 value changes (marked *); `sudo logline tune` writes it and restarts ClickHouse, Vector and the engine.")
	default:
		fmt.Fprintf(w, "%d values change (marked *); `sudo logline tune` writes them and restarts ClickHouse, Vector and the engine.\n", t.Changed)
	}
}
