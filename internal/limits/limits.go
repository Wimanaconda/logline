// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package limits holds what bounds a search: the ClickHouse-side limits of
// the search user's settings profile, the engine's own caps on results and
// time, and how many searches may run at once. The installer derives them
// from the host's RAM (install.Tune), writes them to the engine's
// environment and to ClickHouse's users.xml, and the engine and doctor read
// them back from the environment, so both sides agree.
package limits

import (
	"fmt"
	"strconv"
	"time"
)

// Limits bound one search and how many run at once. Zero means "not set";
// WithDefaults fills those in.
type Limits struct {
	// Timeout is ClickHouse's max_execution_time for a search. The engine
	// gives up a little later (EngineTimeout) and kills the query.
	Timeout time.Duration `json:"timeout"`
	// MaxMemory is max_memory_usage for one search, in bytes.
	MaxMemory int64 `json:"max_memory"`
	// MaxMemoryAll is max_memory_usage_for_user for the search account:
	// every running search's memory together (D135-7).
	MaxMemoryAll int64 `json:"max_memory_all"`
	// MaxRowsToRead and MaxBytesToRead bound what one search may scan.
	MaxRowsToRead  int64 `json:"max_rows_to_read"`
	MaxBytesToRead int64 `json:"max_bytes_to_read"`
	// MaxThreads is max_threads for one search.
	MaxThreads int `json:"max_threads"`

	// Concurrency is how many searches may run at once on the host;
	// PerUser and PerAdmin are how many one account may run, by role.
	Concurrency int `json:"concurrency"`
	PerUser     int `json:"per_user"`
	PerAdmin    int `json:"per_admin"`

	// Events caps raw events per search (LOGLINE_MAX_EVENTS); TableRows
	// and TableBytes cap a results table. The engine cuts the result there
	// and says so; ClickHouse's own result limits sit above them.
	Events     int   `json:"events"`
	TableRows  int   `json:"table_rows"`
	TableBytes int64 `json:"table_bytes"`

	// SubsearchRows, SubsearchTimeout and SubsearchDepth bound a search's
	// [subsearches] (docs/LOOKUPS.md, "Subsearches"): the rows one
	// returns, how long it may run, how deep they nest. A role may set
	// its own rows and time (auth.SearchLimits).
	SubsearchRows    int           `json:"subsearch_rows"`
	SubsearchTimeout time.Duration `json:"subsearch_timeout"`
	SubsearchDepth   int           `json:"subsearch_depth"`

	// MaxQueryBytes is how long a search's text may be once its macros
	// are expanded (spl.SetMaxQueryBytes), checked before it is parsed.
	MaxQueryBytes int64 `json:"max_query_bytes"`
}

// Defaults are what a search gets when nothing is configured, the small
// profile's values: a development engine run by hand gets limits too.
func Defaults() Limits {
	return Limits{
		Timeout:        2 * time.Minute,
		MaxMemory:      512 << 20,
		MaxMemoryAll:   1 << 30,
		MaxRowsToRead:  1_000_000_000,
		MaxBytesToRead: 1 << 40,
		MaxThreads:     1,
		Concurrency:    3,
		PerUser:        2,
		PerAdmin:       3,
		Events:         5000,
		TableRows:      50_000,
		TableBytes:     32 << 20,

		SubsearchRows:    10_000,
		SubsearchTimeout: 60 * time.Second,
		SubsearchDepth:   3,

		MaxQueryBytes: 64 << 10,
	}
}

// WithDefaults fills every unset field from d.
func (l Limits) WithDefaults(d Limits) Limits {
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	if l.MaxMemory <= 0 {
		l.MaxMemory = d.MaxMemory
	}
	if l.MaxMemoryAll <= 0 {
		l.MaxMemoryAll = d.MaxMemoryAll
	}
	// Every search together never gets less than one search may use:
	// a host tuned before the bound existed has none in engine.env.
	l.MaxMemoryAll = max(l.MaxMemoryAll, l.MaxMemory)
	if l.MaxRowsToRead <= 0 {
		l.MaxRowsToRead = d.MaxRowsToRead
	}
	if l.MaxBytesToRead <= 0 {
		l.MaxBytesToRead = d.MaxBytesToRead
	}
	if l.MaxThreads <= 0 {
		l.MaxThreads = d.MaxThreads
	}
	if l.Concurrency <= 0 {
		l.Concurrency = d.Concurrency
	}
	if l.PerUser <= 0 {
		l.PerUser = d.PerUser
	}
	if l.PerAdmin <= 0 {
		l.PerAdmin = d.PerAdmin
	}
	if l.Events <= 0 {
		l.Events = d.Events
	}
	if l.TableRows <= 0 {
		l.TableRows = d.TableRows
	}
	if l.TableBytes <= 0 {
		l.TableBytes = d.TableBytes
	}
	if l.SubsearchRows <= 0 {
		l.SubsearchRows = d.SubsearchRows
	}
	if l.SubsearchTimeout <= 0 {
		l.SubsearchTimeout = d.SubsearchTimeout
	}
	if l.SubsearchDepth <= 0 {
		l.SubsearchDepth = d.SubsearchDepth
	}
	if l.MaxQueryBytes <= 0 {
		l.MaxQueryBytes = d.MaxQueryBytes
	}
	return l
}

// EngineTimeout is how long the engine waits for a search before it kills
// it: ClickHouse's limit plus a margin, so ClickHouse normally stops the
// query first and says why, and the engine only steps in when it does not.
func (l Limits) EngineTimeout() time.Duration {
	margin := l.Timeout / 20
	if margin < 5*time.Second {
		margin = 5 * time.Second
	}
	return l.Timeout + margin
}

// ClickHouseResultRows and ClickHouseResultBytes are max_result_rows and
// max_result_bytes, which throw. The engine asks for at most one row more
// than its own caps and cuts there, so these only trip on a planner bug;
// they leave room above the engine's caps for that reason.
func (l Limits) ClickHouseResultRows() int64 {
	n := int64(l.TableRows)
	if int64(l.Events) > n {
		n = int64(l.Events)
	}
	return 2*n + 1
}

func (l Limits) ClickHouseResultBytes() int64 { return 4 * l.TableBytes }

// Setting is one ClickHouse setting of the search profile.
type Setting struct {
	Name  string
	Value string
	// Const settings are pinned by a constraint: no query can change them.
	Const bool
}

// ClickHouseSettings is the search user's settings profile, in the order
// users.xml lists it. readonly=2 allows SELECT and SETTINGS (spath's
// clause, the client's output format) but nothing that writes; every limit
// is const, so not even a query from a planner bug can raise it.
func (l Limits) ClickHouseSettings() []Setting {
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	return []Setting{
		{"readonly", "2", false},
		{"max_execution_time", i(int64(l.Timeout / time.Second)), true},
		{"timeout_overflow_mode", "throw", true},
		{"max_memory_usage", i(l.MaxMemory), true},
		{"max_memory_usage_for_user", i(max(l.MaxMemoryAll, l.MaxMemory)), true}, // WithDefaults keeps it at least MaxMemory; a Limits built by hand may not
		{"max_rows_to_read", i(l.MaxRowsToRead), true},
		{"max_bytes_to_read", i(l.MaxBytesToRead), true},
		{"read_overflow_mode", "throw", true},
		{"max_result_rows", i(l.ClickHouseResultRows()), true},
		{"max_result_bytes", i(l.ClickHouseResultBytes()), true},
		{"result_overflow_mode", "throw", true},
		{"max_threads", i(int64(l.MaxThreads)), true},
		// Belt and braces next to KILL QUERY: ClickHouse may cancel a
		// SELECT itself when the engine drops the connection.
		{"cancel_http_readonly_queries_on_client_close", "1", false},
		{"input_format_try_infer_datetimes", "0", false},
		{"input_format_try_infer_dates", "0", false},
	}
}

// Summary is one line for doctor and the installer's log.
func (l Limits) Summary() string {
	return fmt.Sprintf("each search %s, %s of memory, %d threads, %s rows or %s read; %d at once (%d per user, %d per admin); results %d events, %d table rows, %s",
		l.Timeout, human(l.MaxMemory), l.MaxThreads, count(l.MaxRowsToRead), human(l.MaxBytesToRead),
		l.Concurrency, l.PerUser, l.PerAdmin, l.Events, l.TableRows, human(l.TableBytes))
}

func human(b int64) string {
	switch {
	case b >= 1<<40:
		return fmt.Sprintf("%.0f TiB", float64(b)/(1<<40))
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%d MiB", b>>20)
	}
	return fmt.Sprintf("%d B", b)
}

func count(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%g billion", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%g million", float64(n)/1e6)
	}
	return strconv.FormatInt(n, 10)
}

// Env variable names. LOGLINE_MAX_EVENTS predates the rest.
const (
	EnvTimeout        = "LOGLINE_SEARCH_TIMEOUT" // seconds
	EnvMaxMemory      = "LOGLINE_SEARCH_MAX_MEMORY"
	EnvMaxMemoryAll   = "LOGLINE_SEARCH_MAX_MEMORY_ALL"
	EnvMaxRowsToRead  = "LOGLINE_SEARCH_MAX_ROWS_TO_READ"
	EnvMaxBytesToRead = "LOGLINE_SEARCH_MAX_BYTES_TO_READ"
	EnvMaxThreads     = "LOGLINE_SEARCH_MAX_THREADS"
	EnvConcurrency    = "LOGLINE_SEARCH_CONCURRENCY"
	EnvPerUser        = "LOGLINE_SEARCH_PER_USER"
	EnvPerAdmin       = "LOGLINE_SEARCH_PER_ADMIN"
	EnvEvents         = "LOGLINE_MAX_EVENTS"
	EnvTableRows      = "LOGLINE_SEARCH_TABLE_ROWS"
	EnvTableBytes     = "LOGLINE_SEARCH_TABLE_BYTES"

	EnvSubsearchRows    = "LOGLINE_SUBSEARCH_ROWS"
	EnvSubsearchTimeout = "LOGLINE_SUBSEARCH_TIMEOUT" // seconds
	EnvSubsearchDepth   = "LOGLINE_SUBSEARCH_DEPTH"

	EnvMaxQueryBytes = "LOGLINE_SEARCH_MAX_QUERY_BYTES"
)

// Env renders the limits as environment variables, in a stable order.
func (l Limits) Env() [][2]string {
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	return [][2]string{
		{EnvTimeout, i(int64(l.Timeout / time.Second))},
		{EnvMaxMemory, i(l.MaxMemory)},
		{EnvMaxMemoryAll, i(l.MaxMemoryAll)},
		{EnvMaxRowsToRead, i(l.MaxRowsToRead)},
		{EnvMaxBytesToRead, i(l.MaxBytesToRead)},
		{EnvMaxThreads, i(int64(l.MaxThreads))},
		{EnvConcurrency, i(int64(l.Concurrency))},
		{EnvPerUser, i(int64(l.PerUser))},
		{EnvPerAdmin, i(int64(l.PerAdmin))},
		{EnvEvents, i(int64(l.Events))},
		{EnvTableRows, i(int64(l.TableRows))},
		{EnvTableBytes, i(l.TableBytes)},
		{EnvSubsearchRows, i(int64(l.SubsearchRows))},
		{EnvSubsearchTimeout, i(int64(l.SubsearchTimeout / time.Second))},
		{EnvSubsearchDepth, i(int64(l.SubsearchDepth))},
		{EnvMaxQueryBytes, i(l.MaxQueryBytes)},
	}
}

// FromEnv reads the limits that get(name) sets, leaving the others zero.
// A value that is not a positive whole number is an error naming it.
func FromEnv(get func(string) string) (Limits, error) {
	var l Limits
	var err error
	num := func(name string) int64 {
		v := get(name)
		if v == "" || err != nil {
			return 0
		}
		n, perr := strconv.ParseInt(v, 10, 64)
		if perr != nil || n <= 0 {
			err = fmt.Errorf("%s=%q: want a whole number above 0", name, v)
			return 0
		}
		return n
	}
	l.Timeout = time.Duration(num(EnvTimeout)) * time.Second
	l.MaxMemory = num(EnvMaxMemory)
	l.MaxMemoryAll = num(EnvMaxMemoryAll)
	l.MaxRowsToRead = num(EnvMaxRowsToRead)
	l.MaxBytesToRead = num(EnvMaxBytesToRead)
	l.MaxThreads = int(num(EnvMaxThreads))
	l.Concurrency = int(num(EnvConcurrency))
	l.PerUser = int(num(EnvPerUser))
	l.PerAdmin = int(num(EnvPerAdmin))
	l.Events = int(num(EnvEvents))
	l.TableRows = int(num(EnvTableRows))
	l.TableBytes = num(EnvTableBytes)
	l.SubsearchRows = int(num(EnvSubsearchRows))
	l.SubsearchTimeout = time.Duration(num(EnvSubsearchTimeout)) * time.Second
	l.SubsearchDepth = int(num(EnvSubsearchDepth))
	l.MaxQueryBytes = num(EnvMaxQueryBytes)
	return l, err
}
