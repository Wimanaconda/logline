// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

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

// Role-based access control. A role is a name, a set of capabilities and
// the indexes its accounts may search. Four roles are built in; an admin
// may add custom ones. What an account may do is its role's capabilities,
// and what it may search is its own index list when it has one, else its
// role's. The server enforces capabilities on every endpoint and hands the
// index list to the planner, which puts it in the query's WHERE clause, so
// no API path can read around it.

// Capability is one thing an account may do.
type Capability string

// The capabilities. Reserved ones belong to features that are not built
// yet; roles carry them now so that a role means the same thing once the
// feature lands.
const (
	CapSearch           Capability = "search"
	CapDashboardsRead   Capability = "dashboards.read"
	CapDashboardsWrite  Capability = "dashboards.write"
	CapDashboardsShare  Capability = "dashboards.share"
	CapDashboardsAdmin  Capability = "dashboards.admin"
	CapSearchesSave     Capability = "searches.save"
	CapSearchesShare    Capability = "searches.share"
	CapSearchesSchedule Capability = "searches.schedule"
	CapSearchesAdmin    Capability = "searches.admin"
	CapAlertsWrite      Capability = "alerts.write"
	CapInboxRead        Capability = "inbox.read"
	CapInboxTriage      Capability = "inbox.triage"
	CapInboxAdmin       Capability = "inbox.admin"
	CapLookupsWrite     Capability = "lookups.write"
	CapMacrosWrite      Capability = "macros.write"
	CapFieldsWrite      Capability = "fields.write"
	CapSummariesWrite   Capability = "summaries.write"
	CapSummariesAdmin   Capability = "summaries.admin"
	CapWorkbench        Capability = "sourcetypes.workbench"
	CapTokensWrite      Capability = "tokens.write"
	CapTokensAdmin      Capability = "tokens.admin"
	CapInputsRead       Capability = "inputs.read"
	CapInputsWrite      Capability = "inputs.write"
	CapSourcetypesWrite Capability = "sourcetypes.write"
	CapHealthRead       Capability = "health.read"
	CapServicesControl  Capability = "services.control"
	CapOperationsRun    Capability = "operations.run"
	CapUpgradesRun      Capability = "upgrades.run"
	CapAgentsRead       Capability = "agents.read"
	CapAgentsWrite      Capability = "agents.write"
	CapAppsWrite        Capability = "apps.write"
	CapUsersWrite       Capability = "users.write"
	CapRolesWrite       Capability = "roles.write"
	CapConfigHistory    Capability = "config.history"
	CapSettingsWrite    Capability = "settings.write"
)

// CapabilityInfo describes a capability for the Roles page and the docs.
type CapabilityInfo struct {
	Name        Capability `json:"name"`
	Description string     `json:"description"`
	// Reserved marks a capability whose feature is not built yet.
	Reserved bool `json:"reserved,omitempty"`
}

// Capabilities lists every capability in the order the Roles page shows
// them.
var Capabilities = []CapabilityInfo{
	{CapSearch, "run searches and search jobs; see the data sources, the fields of an index and one's own search history", false},
	{CapDashboardsRead, "view dashboards", false},
	{CapDashboardsWrite, "create dashboards and change or delete one's own", false},
	{CapDashboardsShare, "share a dashboard with everyone who can view dashboards; without it one's dashboards are private", false},
	{CapDashboardsAdmin, "change or delete anyone's dashboard", false},
	{CapSearchesSave, "save searches of one's own and change, run and delete them", false},
	{CapSearchesShare, "share a saved search with everyone who can search", false},
	{CapSearchesSchedule, "give a saved search a schedule", false},
	{CapSearchesAdmin, "see and cancel everyone's running searches and jobs; change, run and delete anyone's saved search and the built-in alerts; the admin concurrency cap", false},
	{CapAlertsWrite, "add an alert to a scheduled search: a condition and what it does when it fires", false},
	{CapInboxRead, "see the alert inbox, its items, cases and metrics, and keep one's own saved views", false},
	{CapInboxTriage, "work the alert inbox: assign, set the status, comment, tag and snooze items; open and change cases; share saved views", false},
	{CapInboxAdmin, "the alert inbox's settings; delete items and cases; change anyone's saved view", false},
	{CapLookupsWrite, "upload, replace, describe and delete lookup tables, and write one with outputlookup", false},
	{CapMacrosWrite, "create, change and delete search macros", false},
	{CapFieldsWrite, "save, change, turn off and delete search-time field extractions made with the field extractor", false},
	{CapSummariesWrite, "make summaries of one's own (saved stats and timechart searches that searches read in place of the events), backfill, pause, rebuild and delete them", false},
	{CapSummariesAdmin, "change, rebuild and delete anyone's summary and see every one", false},
	{CapWorkbench, "try sourcetypes and library entries against sample lines", false},
	{CapTokensWrite, "create and revoke one's own API tokens", false},
	{CapTokensAdmin, "list and revoke everyone's API tokens", false},
	{CapInputsRead, "see the inputs and sourcetypes", false},
	{CapInputsWrite, "create, change, try and delete inputs from the UI and API, and apply the Vector configuration", false},
	{CapSourcetypesWrite, "import and upgrade library sourcetypes; create, change and delete sourcetypes from the UI and API", false},
	{CapHealthRead, "see the Health page", false},
	{CapServicesControl, "restart services and read their logs; support bundles and cases; apply the outbound proxy to ClickHouse", false},
	{CapOperationsRun, "the steps that run through the helper as root: back up now, the backup target, passphrase and how many backups are kept, restore, tune, and the cluster's node and shard changes", false},
	{CapUpgradesRun, "upgrade this host and the cluster: fetch, upload and stage a release, upgrade, roll back, and the update check and banner", false},
	{CapAgentsRead, "see the collection agents, their groups and enrollment keys, and how each is doing", false},
	{CapAgentsWrite, "set up agents, make enrollment keys and downloads, change groups (what agents read), rename, upgrade and remove agents", false},
	{CapAppsWrite, "install, upgrade and remove apps: the connectors, sourcetypes, dashboards and saved searches they bring", false},
	{CapUsersWrite, "list, create, change, reset and delete accounts", false},
	{CapRolesWrite, "create, change and delete roles; per-account index lists; the SSO group mapping", false},
	{CapConfigHistory, "the configuration history and restore", false},
	{CapSettingsWrite, "read the engine's running settings on the Settings pages; set up the SSO providers and the retention policy; see and decide the platform's own vulnerabilities; change the rest when that is built", false},
}

// ValidCapability reports whether c is a known capability.
func ValidCapability(c Capability) bool {
	for _, x := range Capabilities {
		if x.Name == c {
			return true
		}
	}
	return false
}

// The built-in roles. Each one has the capabilities of the one before it.
// The admin role holds every capability and every index and cannot be
// changed, so there is always a way to administer the platform; the
// others' index lists and descriptions may be changed, their capabilities
// not.
var (
	// Every account makes its own API tokens (#364): a token acts within
	// its owner's access, so tokens.write gives a readonly account
	// nothing it does not already hold.
	readonlyCaps = []Capability{CapSearch, CapDashboardsRead, CapTokensWrite}
	userCaps     = append(slices.Clone(readonlyCaps), CapDashboardsWrite, CapSearchesSave, CapInputsRead, CapHealthRead)
	powerCaps    = append(slices.Clone(userCaps), CapDashboardsShare, CapSearchesShare, CapSearchesSchedule, CapAlertsWrite,
		CapLookupsWrite, CapMacrosWrite, CapFieldsWrite, CapSummariesWrite, CapWorkbench, CapAgentsRead, CapInboxRead, CapInboxTriage)
)

// Index patterns. "*" is every ordinary index and "_*" every one of the
// platform's own (_internal, _audit, _metrics), as in a search, where
// index=* does not reach the underscore indexes either. IndexMetrics is
// the one platform index the built-in roles below admin may read: the
// host and component metrics behind the Health page's trends (#5, #33),
// which are not sensitive the way _audit and _internal are. As a pattern
// without a wildcard it grants exactly that index.
const (
	IndexesOrdinary = "*"
	IndexesInternal = "_*"
	IndexMetrics    = "_metrics"
)

// EveryIndex is the index list that reaches every index, ordinary and
// the platform's own: the one list the planner turns into no index
// condition at all (chsql.EveryIndex is the same list). It is what the
// admin role holds and what the terminal searches with, and it is the
// only way to say "unrestricted": a missing list is no index, not every
// index, so nothing read from a file can widen access by being absent.
func EveryIndex() []string { return []string{IndexesOrdinary, IndexesInternal} }

func builtinRoles() []RoleDef {
	all := make([]Capability, len(Capabilities))
	for i, c := range Capabilities {
		all[i] = c.Name
	}
	// Every ordinary index and the metrics, so the Health trends draw for
	// anyone who may see the Health page; _internal and _audit stay with
	// admin.
	ordinary := []string{IndexesOrdinary, IndexMetrics}
	return []RoleDef{
		{Name: RoleAdmin, Builtin: true, Description: "everything: accounts, roles, inputs, services, settings; every index", Capabilities: all, Indexes: EveryIndex()},
		{Name: RolePower, Builtin: true, Description: "a user who also shares dashboards and saved searches and writes alerts, lookups, macros and field extractions", Capabilities: slices.Clone(powerCaps), Indexes: slices.Clone(ordinary)},
		{Name: RoleUser, Builtin: true, Description: "searches, own dashboards, own saved searches and own tokens", Capabilities: slices.Clone(userCaps), Indexes: slices.Clone(ordinary)},
		{Name: RoleReadOnly, Builtin: true, Description: "searches, views dashboards and makes its own API tokens", Capabilities: slices.Clone(readonlyCaps), Indexes: slices.Clone(ordinary)},
	}
}

// RoleDef is a role: its capabilities and the indexes it may search.
type RoleDef struct {
	Name         Role         `json:"name"`
	Description  string       `json:"description,omitempty"`
	Capabilities []Capability `json:"capabilities"`
	Indexes      []string     `json:"indexes"`
	// SearchLimits are the role's own caps on the engine's search limits;
	// nil means the engine's defaults throughout.
	SearchLimits *SearchLimits `json:"search_limits,omitempty"`
	Builtin      bool          `json:"builtin,omitempty"`
	UpdatedAt    time.Time     `json:"updated_at,omitzero"`
	UpdatedBy    string        `json:"updated_by,omitempty"`
}

// SearchLimits are a role's own caps on the engine's search limits
// (SEARCH-LIMITS.md, "Per role"): each 0 means the engine's default.
type SearchLimits struct {
	Concurrent int `json:"concurrent,omitempty"` // searches running at once, per account
	Jobs       int `json:"jobs,omitempty"`       // search jobs held, per account
	MaxEvents  int `json:"max_events,omitempty"` // raw events one search returns
	// SubsearchRows and SubsearchSeconds are what one [subsearch] may
	// return and how long it may run (docs/LOOKUPS.md, "Subsearches").
	SubsearchRows    int `json:"subsearch_rows,omitempty"`
	SubsearchSeconds int `json:"subsearch_seconds,omitempty"`
	// SearchesPerHour and RowsPerHour are quotas over the last hour
	// (D135-5): the searches an account may start, and the rows
	// ClickHouse may read for them; 0 is no quota.
	SearchesPerHour int   `json:"searches_per_hour,omitempty"`
	RowsPerHour     int64 `json:"rows_per_hour,omitempty"`
}

// IsZero reports whether every limit is the default.
func (l SearchLimits) IsZero() bool { return l == SearchLimits{} }

// Validate bounds each limit; 0 is always allowed.
func (l SearchLimits) Validate() error {
	for _, c := range []struct {
		name   string
		v, max int64
	}{{"concurrent", int64(l.Concurrent), 1000}, {"jobs", int64(l.Jobs), 10000}, {"max_events", int64(l.MaxEvents), 10000000},
		{"subsearch_rows", int64(l.SubsearchRows), 1000000}, {"subsearch_seconds", int64(l.SubsearchSeconds), 3600},
		{"searches_per_hour", int64(l.SearchesPerHour), 1000000}, {"rows_per_hour", l.RowsPerHour, 1e15}} {
		if c.v < 0 || c.v > c.max {
			return fmt.Errorf("search_limits.%s must be between 0 (the engine's default) and %d", c.name, c.max)
		}
	}
	return nil
}

// Most takes the higher of each limit: an account with several roles
// gets the most generous value of each, as it gets every capability. A
// quota is the most generous too: a role without one leaves the account
// without one.
func (l SearchLimits) Most(o SearchLimits) SearchLimits {
	quota := func(a, b int64) int64 {
		if a == 0 || b == 0 {
			return 0
		}
		return max(a, b)
	}
	return SearchLimits{Concurrent: max(l.Concurrent, o.Concurrent), Jobs: max(l.Jobs, o.Jobs), MaxEvents: max(l.MaxEvents, o.MaxEvents),
		SubsearchRows: max(l.SubsearchRows, o.SubsearchRows), SubsearchSeconds: max(l.SubsearchSeconds, o.SubsearchSeconds),
		SearchesPerHour: int(quota(int64(l.SearchesPerHour), int64(o.SearchesPerHour))), RowsPerHour: quota(l.RowsPerHour, o.RowsPerHour)}
}

// Over is l with every limit o sets in its place: an account's own
// limits win over its roles', lower or higher (D135-4).
func (l SearchLimits) Over(o SearchLimits) SearchLimits {
	pick := func(own, role int64) int64 {
		if own > 0 {
			return own
		}
		return role
	}
	return SearchLimits{Concurrent: int(pick(int64(o.Concurrent), int64(l.Concurrent))), Jobs: int(pick(int64(o.Jobs), int64(l.Jobs))),
		MaxEvents: int(pick(int64(o.MaxEvents), int64(l.MaxEvents))), SubsearchRows: int(pick(int64(o.SubsearchRows), int64(l.SubsearchRows))),
		SubsearchSeconds: int(pick(int64(o.SubsearchSeconds), int64(l.SubsearchSeconds))),
		SearchesPerHour:  int(pick(int64(o.SearchesPerHour), int64(l.SearchesPerHour))), RowsPerHour: pick(o.RowsPerHour, l.RowsPerHour)}
}

// limits is the role's limits, or none.
func (d RoleDef) limits() SearchLimits {
	if d.SearchLimits == nil {
		return SearchLimits{}
	}
	return *d.SearchLimits
}

// cleanLimits validates a role's limits and drops an all-default set.
func cleanLimits(l *SearchLimits) (*SearchLimits, error) {
	if l == nil || l.IsZero() {
		return nil, nil
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	c := *l
	return &c, nil
}

// SSOMapping maps directory groups to roles for accounts that sign in
// through SSO (OIDC or LDAP, issue #7). An account gets every role one of
// its groups maps to; with none, DefaultRole, unless DenyUnmapped refuses
// the sign-in.
type SSOMapping struct {
	Groups       map[string][]Role `json:"groups"`
	DefaultRole  Role              `json:"default_role,omitempty"`
	DenyUnmapped bool              `json:"deny_unmapped,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at,omitzero"`
	UpdatedBy    string            `json:"updated_by,omitempty"`
}

// rolesFile is roles.json: the custom roles, the changes to built-in ones
// and the SSO mapping. A file that is missing means the built-ins as
// shipped and no mapping.
type rolesFile struct {
	Roles []RoleDef  `json:"roles"`
	SSO   SSOMapping `json:"sso"`
	// Migrations names the one-time changes made to the roles on an
	// upgrade, so each is made once (MigrateCapabilities).
	Migrations []string `json:"migrations,omitempty"`
}

// migrationServicesSplit is the split of services.control into
// operations.run and upgrades.run (#412, D-SEC-3).
const migrationServicesSplit = "services-control-split"

// roleMigrations are every migration this release knows; a roles file
// written from now on has them all.
var roleMigrations = []string{migrationServicesSplit}

// Migrated is one change MigrateCapabilities made: a role or a token
// that held services.control and now holds the capabilities split from
// it too.
type Migrated struct {
	Kind  string       `json:"kind"` // "role" or "token"
	Name  string       `json:"name"` // the role's name, or the token's id
	User  string       `json:"user,omitempty"`
	Added []Capability `json:"added"`
}

// splitCaps are the capabilities split from services.control in 1.6.0.
var splitCaps = []Capability{CapOperationsRun, CapUpgradesRun}

// narrowed says a list holds services.control without both capabilities
// split from it: a list written before the split, or one an
// administrator narrowed after it.
func narrowed(list []Capability) bool {
	return slices.Contains(list, CapServicesControl) && (!slices.Contains(list, CapOperationsRun) || !slices.Contains(list, CapUpgradesRun))
}

// widen adds to a list that holds services.control the capabilities
// split from it that it lacks, and answers them.
func widen(list []Capability) ([]Capability, []Capability) {
	if !slices.Contains(list, CapServicesControl) {
		return list, nil
	}
	var added []Capability
	out := slices.Clone(list)
	for _, c := range splitCaps {
		if !slices.Contains(out, c) {
			out = append(out, c)
			added = append(added, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, added
}

// ExpandServicesControl reads a capability list a client wrote for a
// release before 1.6.0 (D412-15): one that names services.control and
// neither operations.run nor upgrades.run meant backups and upgrades
// too, so it gets both, and the answer says which it added. A list that
// names either knows the split and is taken as written. The reading is
// deprecated: 2.0 takes every list as written.
func ExpandServicesControl(list []Capability) ([]Capability, []Capability) {
	for _, c := range list {
		if c := Capability(strings.TrimSpace(string(c))); c == CapOperationsRun || c == CapUpgradesRun {
			return list, nil
		}
	}
	has := false
	for _, c := range list {
		if Capability(strings.TrimSpace(string(c))) == CapServicesControl {
			has = true
		}
	}
	if !has {
		return list, nil
	}
	return append(slices.Clone(list), splitCaps...), slices.Clone(splitCaps)
}

// ServicesControlNote is the deprecation note an answer carries when
// ExpandServicesControl added capabilities to a list; left are the
// ones it could not, because the caller or the token's owner lacks them.
func ServicesControlNote(added, left []Capability) string {
	if len(added) == 0 && len(left) == 0 {
		return ""
	}
	names := func(l []Capability) string {
		s := make([]string, len(l))
		for i, c := range l {
			s[i] = string(c)
		}
		return strings.Join(s, " and ")
	}
	msg := "services.control without operations.run or upgrades.run is read as before 1.6.0, when it also allowed backups and upgrades"
	if len(added) > 0 {
		msg += ": " + names(added) + " added"
	}
	if len(left) > 0 {
		msg += "; " + names(left) + " left out, since you do not hold it"
	}
	return msg + ". This reading is deprecated and goes in 2.0: name the capabilities you mean, or send exact_capabilities (--exact-caps) to take the list as written"
}

// literalDoc records the capability lists this release wrote that hold
// services.control without both capabilities split from it (narrowed),
// so MigrateCapabilities leaves exactly those alone. It is a document
// of its own because a release before 1.6.0 rewrites roles.json without
// its migrations; it never writes this one (D412-17).
const literalDoc = "capability-lists.json"

// maxLiteral bounds the record; the oldest go first.
const maxLiteral = 4096

type literalList struct {
	Kind         string       `json:"kind"` // "role" or "token"
	Name         string       `json:"name"` // the role's name, or the token's id
	Capabilities []Capability `json:"capabilities"`
}

type literalLists struct {
	Lists []literalList `json:"lists"`
}

func (l literalLists) has(kind, name string, caps []Capability) bool {
	for _, x := range l.Lists {
		if x.Kind == kind && x.Name == name && slices.Equal(x.Capabilities, caps) {
			return true
		}
	}
	return false
}

// noteLiteral records a narrowed list this release is about to write;
// anything else needs no record. Called with the lock held, before the
// list is saved: a list recorded and not saved is harmless, one saved
// and not recorded would be widened at the next start.
func (s *Store) noteLiteral(kind, name string, caps []Capability) error {
	if !narrowed(caps) {
		return nil
	}
	caps = slices.Clone(caps)
	sort.Slice(caps, func(i, j int) bool { return caps[i] < caps[j] })
	for try := 0; ; try++ {
		var rec literalLists
		v, err := state.ReadJSON(s.st, literalDoc, &rec)
		if err != nil {
			return err
		}
		if rec.has(kind, name, caps) {
			return nil
		}
		rec.Lists = append(rec.Lists, literalList{Kind: kind, Name: name, Capabilities: caps})
		if len(rec.Lists) > maxLiteral {
			rec.Lists = rec.Lists[len(rec.Lists)-maxLiteral:]
		}
		_, err = state.WriteJSON(s.st, literalDoc, rec, v)
		if errors.Is(err, state.ErrConflict) && try == 0 {
			continue // another engine recorded one meanwhile
		}
		return err
	}
}

// MigrateCapabilities gives every custom role, and every token with a
// capability list, that holds services.control the two capabilities
// split from it (operations.run and upgrades.run), so nobody loses
// what they could do before the upgrade. The built-in roles'
// capabilities are the release's own and need nothing. It returns what
// changed, for the audit line.
//
// It runs at every start, and leaves alone every list this release
// wrote (D412-17): capability-lists.json records the narrowed ones as
// they are written, so a capability an administrator takes away stays
// away, through a rollback to 1.5 and the upgrade back too (1.5 drops
// roles.json's migrations when it writes the file). What it widens is
// a list a release before 1.6.0 wrote: on the first upgrade, every one;
// after a rollback, the roles and tokens made or changed meanwhile. A
// host whose roles.json records the migration but that has no record
// yet (a build of 1.6.0 before the record) takes its lists as they
// stand and records the narrowed ones.
func (s *Store) MigrateCapabilities(by string) ([]Migrated, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	var rec literalLists
	recV, err := state.ReadJSON(s.st, literalDoc, &rec)
	if err != nil {
		return nil, err
	}
	// A host with no roles.json yet may still have tokens a release
	// before 1.6.0 made: only a file that records it counts.
	migrated := slices.Contains(s.roles.Migrations, migrationServicesSplit) && s.versions[rolesDoc] != state.Absent
	if migrated && recV == state.Absent {
		for _, t := range s.tokens {
			if err := s.noteLiteral("token", t.ID, t.Capabilities); err != nil {
				return nil, err
			}
		}
		for _, r := range s.roles.Roles {
			if !builtinName(r.Name) {
				if err := s.noteLiteral("role", string(r.Name), r.Capabilities); err != nil {
					return nil, err
				}
			}
		}
		return nil, nil
	}
	literal := func(kind, name string, caps []Capability) bool {
		c := slices.Clone(caps)
		sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
		return rec.has(kind, name, c)
	}
	var done []Migrated
	tokens := slices.Clone(s.tokens)
	for i := range tokens {
		if len(tokens[i].Capabilities) == 0 || !narrowed(tokens[i].Capabilities) || literal("token", tokens[i].ID, tokens[i].Capabilities) {
			continue
		}
		caps, added := widen(tokens[i].Capabilities)
		if len(added) > 0 {
			tokens[i].Capabilities = caps
			done = append(done, Migrated{Kind: "token", Name: tokens[i].ID, User: tokens[i].User, Added: added})
		}
	}
	if len(done) > 0 {
		prev := s.tokens
		s.tokens = tokens
		if err := s.saveTokens(); err != nil {
			s.tokens = prev
			return nil, err
		}
	}
	roles := slices.Clone(s.roles.Roles)
	widened := false
	for i := range roles {
		if builtinName(roles[i].Name) || !narrowed(roles[i].Capabilities) || literal("role", string(roles[i].Name), roles[i].Capabilities) {
			continue
		}
		caps, added := widen(roles[i].Capabilities)
		if len(added) > 0 {
			roles[i].Capabilities = caps
			done = append(done, Migrated{Kind: "role", Name: string(roles[i].Name), Added: added})
			widened = true
		}
	}
	if recV == state.Absent {
		// The record exists from the first upgrade on, so only a host that
		// ran a build before it meets the branch above.
		if _, err := state.WriteJSON(s.st, literalDoc, literalLists{Lists: []literalList{}}, state.Absent); err != nil && !errors.Is(err, state.ErrConflict) {
			return nil, err
		}
	}
	if !widened && migrated {
		return done, nil
	}
	prev := s.roles
	s.roles.Roles = roles
	if !slices.Contains(s.roles.Migrations, migrationServicesSplit) {
		s.roles.Migrations = append(slices.Clone(s.roles.Migrations), migrationServicesSplit)
	}
	if err := s.saveRoles(); err != nil {
		s.roles = prev
		return nil, err
	}
	return done, nil
}

// Errors of the role store.
var (
	ErrBuiltinRole = errors.New("the admin role and the capabilities of the built-in roles cannot be changed")
	ErrRoleInUse   = errors.New("role is assigned to accounts; move them to another role first")
	ErrUnmapped    = errors.New("none of the account's groups maps to a role")
)

var (
	roleNameRe     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	indexPatternRe = regexp.MustCompile(`^[a-z0-9_*][a-z0-9_*-]{0,62}$`)
)

// CleanIndexes validates and normalizes an index list: lower case, no
// duplicates, sorted. nil stays nil (no list of its own); an empty list
// means no index at all.
func CleanIndexes(list []string) ([]string, error) {
	if list == nil {
		return nil, nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, p := range list {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !indexPatternRe.MatchString(p) {
			return nil, fmt.Errorf("index pattern %q: use a-z, 0-9, underscore, dash and * as a wildcard", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func cleanCaps(list []Capability) ([]Capability, error) {
	out := []Capability{}
	seen := map[Capability]bool{}
	for _, c := range list {
		c = Capability(strings.TrimSpace(string(c)))
		if !ValidCapability(c) {
			return nil, fmt.Errorf("unknown capability %q", c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// IndexAllowed reports whether an index name matches the patterns. A
// pattern that does not itself start with an underscore never matches
// one of the platform's own indexes, so "*" and "*-prod" stay out of
// _internal and _audit; "_*" or "_audit" reach them.
func IndexAllowed(patterns []string, index string) bool {
	index = strings.ToLower(index)
	for _, p := range patterns {
		if strings.HasPrefix(index, "_") && !strings.HasPrefix(p, "_") {
			continue
		}
		if globMatch(p, index) {
			return true
		}
	}
	return false
}

// globMatch matches s against p where * is any run of characters.
func globMatch(p, s string) bool {
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// AllIndexes reports whether the patterns reach every index, ordinary and
// internal, so a search needs no index condition at all.
func AllIndexes(patterns []string) bool {
	return slices.Contains(patterns, IndexesOrdinary) && slices.Contains(patterns, IndexesInternal)
}

// IndexesCover reports whether every index the patterns in theirs can
// reach is reachable through mine. It is conservative: a pattern counts
// as covered when mine has it verbatim or a catch-all for its kind.
func IndexesCover(mine, theirs []string) bool {
	if AllIndexes(mine) {
		return true
	}
	for _, p := range theirs {
		switch {
		case slices.Contains(mine, p):
		case strings.HasPrefix(p, "_") && slices.Contains(mine, IndexesInternal):
		case !strings.HasPrefix(p, "_") && slices.Contains(mine, IndexesOrdinary):
		default:
			return false
		}
	}
	return true
}

// Access is what one account may do and search, resolved from its role
// and its own index list at the time of the request.
type Access struct {
	Role         Role         `json:"role"`
	Capabilities []Capability `json:"capabilities"`
	// Indexes are the patterns the account may search; see IndexAllowed.
	Indexes []string `json:"indexes"`
	// OwnIndexes says Indexes is the account's own list, not its role's.
	OwnIndexes bool `json:"own_indexes,omitempty"`
	// SearchLimits are the account's own search caps from its roles (the
	// most generous of each); zero fields take the engine's defaults.
	SearchLimits SearchLimits `json:"search_limits,omitzero"`
}

// Can reports whether the access holds a capability.
func (a Access) Can(c Capability) bool { return slices.Contains(a.Capabilities, c) }

// Covers reports whether a holds everything b holds: every capability
// and every index. An account may only grant, or manage an account with,
// access it covers, so nobody can hand out more than they have.
// tokens.write is left out of the comparison: it makes only the
// holder's own tokens, which act within the holder's access, so it
// hands nobody anything they do not already hold, and an account that
// may grant readonly need not hold it (D364-1).
func (a Access) Covers(b Access) bool {
	for _, c := range b.Capabilities {
		if c == CapTokensWrite {
			continue
		}
		if !a.Can(c) {
			return false
		}
	}
	return IndexesCover(a.Indexes, b.Indexes)
}

// Access is the role as an Access, for Covers.
func (d RoleDef) Access() Access {
	return Access{Role: d.Name, Capabilities: d.Capabilities, Indexes: d.Indexes, SearchLimits: d.limits()}
}

// ---- the role store ---------------------------------------------------------

func (s *Store) saveRoles() error { return s.save(rolesDoc, s.roles) }

// loadRoles reads roles.json; called from Open and refresh with the lock
// held (or before the store is shared). A role whose entry has no index
// list, or no capability list, gets an empty one: a key missing from the
// file never means "everything".
func (s *Store) loadRoles() error {
	var f rolesFile
	if err := s.load(rolesDoc, &f); err != nil {
		return err
	}
	for i := range f.Roles {
		f.Roles[i].Indexes = indexList(f.Roles[i].Indexes)
		if f.Roles[i].Capabilities == nil {
			f.Roles[i].Capabilities = []Capability{}
		}
	}
	// No roles file yet is no custom role to migrate: the file this
	// release writes first records every migration as made.
	if s.versions[rolesDoc] == state.Absent {
		f.Migrations = slices.Clone(roleMigrations)
	}
	s.roles = f
	return nil
}

// indexList copies an index list for a role or an access, with no list
// at all becoming the empty list (no index), so that JSON shows [] and
// the planner sees a restriction; see EveryIndex.
func indexList(l []string) []string {
	if l == nil {
		return []string{}
	}
	return slices.Clone(l)
}

// roleDefs merges the built-ins with roles.json: built-ins first in
// descending capability, then custom roles by name. Lock held.
func (s *Store) roleDefs() []RoleDef {
	out := builtinRoles()
	for i := range out {
		if out[i].Name == RoleAdmin {
			continue
		}
		for _, r := range s.roles.Roles {
			if r.Name == out[i].Name {
				out[i].Description = r.Description
				out[i].Indexes = indexList(r.Indexes)
				out[i].SearchLimits = r.SearchLimits
				out[i].UpdatedAt, out[i].UpdatedBy = r.UpdatedAt, r.UpdatedBy
			}
		}
	}
	var custom []RoleDef
	for _, r := range s.roles.Roles {
		if !builtinName(r.Name) {
			r.Builtin = false
			r.Indexes = indexList(r.Indexes)
			custom = append(custom, r)
		}
	}
	sort.Slice(custom, func(i, j int) bool { return custom[i].Name < custom[j].Name })
	return append(out, custom...)
}

func builtinName(r Role) bool {
	for _, x := range Roles {
		if x == r {
			return true
		}
	}
	return false
}

func (s *Store) roleDef(name Role) (RoleDef, bool) {
	for _, d := range s.roleDefs() {
		if d.Name == name {
			return d, true
		}
	}
	return RoleDef{}, false
}

// Roles lists every role, built-in and custom.
func (s *Store) Roles() []RoleDef {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return s.roleDefs()
}

// RoleDef returns one role.
func (s *Store) RoleDef(name Role) (RoleDef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	d, ok := s.roleDef(name)
	if !ok {
		return RoleDef{}, ErrNotFound
	}
	return d, nil
}

// RoleExists reports whether a role is defined.
func (s *Store) RoleExists(name Role) bool {
	_, err := s.RoleDef(name)
	return err == nil
}

// CreateRole adds a custom role.
func (s *Store) CreateRole(d RoleDef, by string) (RoleDef, error) {
	d.Name = Role(strings.ToLower(strings.TrimSpace(string(d.Name))))
	if !roleNameRe.MatchString(string(d.Name)) {
		return RoleDef{}, errors.New("role name must be 1-32 characters of a-z, 0-9, underscore or dash, starting with a letter")
	}
	caps, err := cleanCaps(d.Capabilities)
	if err != nil {
		return RoleDef{}, err
	}
	if d.Indexes == nil {
		d.Indexes = []string{}
	}
	idx, err := CleanIndexes(d.Indexes)
	if err != nil {
		return RoleDef{}, err
	}
	lim, err := cleanLimits(d.SearchLimits)
	if err != nil {
		return RoleDef{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if _, ok := s.roleDef(d.Name); ok {
		return RoleDef{}, ErrExists
	}
	nd := RoleDef{Name: d.Name, Description: strings.TrimSpace(d.Description), Capabilities: caps, Indexes: idx, SearchLimits: lim, UpdatedAt: s.Now(), UpdatedBy: by}
	if err := s.noteLiteral("role", string(nd.Name), nd.Capabilities); err != nil {
		return RoleDef{}, err
	}
	prev := s.roles.Roles
	s.roles.Roles = append(slices.Clone(prev), nd)
	if err := s.saveRoles(); err != nil {
		s.roles.Roles = prev
		return RoleDef{}, err
	}
	return nd, nil
}

// RoleUpdate is a change to a role; nil fields are left alone.
// SearchLimits replaces the whole set; an all-zero one clears it.
type RoleUpdate struct {
	Description  *string
	Capabilities *[]Capability
	Indexes      *[]string
	SearchLimits *SearchLimits
}

// UpdateRole changes a role. The admin role cannot be changed, and the
// other built-ins only in their description and indexes.
func (s *Store) UpdateRole(name Role, up RoleUpdate, by string) (RoleDef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	cur, ok := s.roleDef(name)
	if !ok {
		return RoleDef{}, ErrNotFound
	}
	if cur.Name == RoleAdmin || (cur.Builtin && up.Capabilities != nil) {
		return RoleDef{}, ErrBuiltinRole
	}
	if up.Description != nil {
		cur.Description = strings.TrimSpace(*up.Description)
	}
	if up.Capabilities != nil {
		caps, err := cleanCaps(*up.Capabilities)
		if err != nil {
			return RoleDef{}, err
		}
		cur.Capabilities = caps
	}
	if up.Indexes != nil {
		list := *up.Indexes
		if list == nil {
			list = []string{}
		}
		idx, err := CleanIndexes(list)
		if err != nil {
			return RoleDef{}, err
		}
		cur.Indexes = idx
	}
	if up.SearchLimits != nil {
		lim, err := cleanLimits(up.SearchLimits)
		if err != nil {
			return RoleDef{}, err
		}
		cur.SearchLimits = lim
	}
	cur.UpdatedAt, cur.UpdatedBy = s.Now(), by
	stored := cur
	if stored.Builtin {
		// Only what may change is stored; the capabilities come from the
		// code so they move with the engine.
		stored = RoleDef{Name: cur.Name, Description: cur.Description, Indexes: cur.Indexes, SearchLimits: cur.SearchLimits, UpdatedAt: cur.UpdatedAt, UpdatedBy: by}
	} else if err := s.noteLiteral("role", string(stored.Name), stored.Capabilities); err != nil {
		return RoleDef{}, err
	}
	prev := s.roles.Roles
	next := []RoleDef{}
	for _, r := range prev {
		if r.Name != name {
			next = append(next, r)
		}
	}
	s.roles.Roles = append(next, stored)
	if err := s.saveRoles(); err != nil {
		s.roles.Roles = prev
		return RoleDef{}, err
	}
	return cur, nil
}

// DeleteRole removes a custom role no account holds, and drops it from
// the SSO mapping.
func (s *Store) DeleteRole(name Role) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	cur, ok := s.roleDef(name)
	if !ok {
		return ErrNotFound
	}
	if cur.Builtin {
		return errors.New("built-in roles cannot be deleted")
	}
	for _, u := range s.users {
		if u.Holds(name) {
			return ErrRoleInUse
		}
	}
	if s.roles.SSO.DefaultRole == name {
		return errors.New("role is the SSO default role; change that first")
	}
	prev := s.roles
	next := rolesFile{SSO: prev.SSO}
	for _, r := range prev.Roles {
		if r.Name != name {
			next.Roles = append(next.Roles, r)
		}
	}
	next.SSO.Groups = map[string][]Role{}
	for g, roles := range prev.SSO.Groups {
		kept := slices.DeleteFunc(slices.Clone(roles), func(r Role) bool { return r == name })
		if len(kept) > 0 {
			next.SSO.Groups[g] = kept
		}
	}
	s.roles = next
	if err := s.saveRoles(); err != nil {
		s.roles = prev
		return err
	}
	return nil
}

// ---- access -----------------------------------------------------------------

// accessOf resolves an account's access. Lock held. An account whose role
// no longer exists gets nothing. An SSO account holds the union of the
// roles its groups mapped to.
func (s *Store) accessOf(u User) Access {
	var a Access
	if len(u.Roles) > 0 {
		a = s.unionAccess(u.Roles)
		a.Role = u.Role
	} else {
		d, ok := s.roleDef(u.Role)
		if !ok {
			return Access{Role: u.Role, Capabilities: []Capability{}, Indexes: []string{}}
		}
		a = Access{Role: u.Role, Capabilities: slices.Clone(d.Capabilities), Indexes: indexList(d.Indexes), SearchLimits: d.limits()}
	}
	if u.Indexes != nil {
		a.Indexes, a.OwnIndexes = slices.Clone(u.Indexes), true
	}
	if u.SearchLimits != nil {
		a.SearchLimits = a.SearchLimits.Over(*u.SearchLimits)
	}
	return a
}

// Access resolves what an account may do now: its role's capabilities
// and its index list. Called on every request, so a role change applies
// to sessions and tokens at once.
func (s *Store) Access(user string) (Access, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(user)
	if u == nil {
		return Access{}, ErrNotFound
	}
	return s.accessOf(*u), nil
}

// AccessOf resolves the access of a role and an optional index list of
// the account's own (nil for the role's), for checks on a change before
// it is made.
func (s *Store) AccessOf(role Role, indexes []string) (Access, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if _, ok := s.roleDef(role); !ok {
		return Access{}, fmt.Errorf("unknown role %q", role)
	}
	return s.accessOf(User{Role: role, Indexes: indexes}), nil
}

// SetUserIndexes gives an account an index list of its own, used instead
// of its role's; nil goes back to the role's.
func (s *Store) SetUserIndexes(name string, indexes []string) (User, error) {
	return s.Update(name, UserUpdate{Indexes: &indexes})
}

// ---- SSO mapping ------------------------------------------------------------

// SSO returns the group mapping.
func (s *Store) SSO() SSOMapping {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	m := s.roles.SSO
	if m.Groups == nil {
		m.Groups = map[string][]Role{}
	}
	return m
}

// SetSSO replaces the group mapping; every role it names must exist.
func (s *Store) SetSSO(m SSOMapping, by string) (SSOMapping, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	clean := SSOMapping{Groups: map[string][]Role{}, DefaultRole: m.DefaultRole, DenyUnmapped: m.DenyUnmapped, UpdatedAt: s.Now(), UpdatedBy: by}
	for g, roles := range m.Groups {
		g = strings.TrimSpace(g)
		if g == "" {
			return SSOMapping{}, errors.New("a group name is empty")
		}
		var kept []Role
		for _, r := range roles {
			if _, ok := s.roleDef(r); !ok {
				return SSOMapping{}, fmt.Errorf("group %q: unknown role %q", g, r)
			}
			if !slices.Contains(kept, r) {
				kept = append(kept, r)
			}
		}
		if len(kept) > 0 {
			clean.Groups[g] = kept
		}
	}
	if clean.DefaultRole != "" {
		if _, ok := s.roleDef(clean.DefaultRole); !ok {
			return SSOMapping{}, fmt.Errorf("unknown default role %q", clean.DefaultRole)
		}
	}
	if !clean.DenyUnmapped && clean.DefaultRole == "" {
		clean.DefaultRole = RoleReadOnly
	}
	prev := s.roles.SSO
	s.roles.SSO = clean
	if err := s.saveRoles(); err != nil {
		s.roles.SSO = prev
		return SSOMapping{}, err
	}
	return clean, nil
}

// MapGroups resolves an SSO account's directory groups to its roles:
// every role a group maps to (group names match without regard to case),
// or the default role when none does. With DenyUnmapped and no match it
// returns ErrUnmapped and the sign-in must be refused.
func (m SSOMapping) MapGroups(groups []string) ([]Role, error) {
	var out []Role
	for g, roles := range m.Groups {
		for _, have := range groups {
			if strings.EqualFold(strings.TrimSpace(have), g) {
				for _, r := range roles {
					if !slices.Contains(out, r) {
						out = append(out, r)
					}
				}
			}
		}
	}
	if len(out) > 0 {
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out, nil
	}
	if m.DenyUnmapped || m.DefaultRole == "" {
		return nil, ErrUnmapped
	}
	return []Role{m.DefaultRole}, nil
}

// AccessOfRoles is the union of several roles' access, for an SSO
// account that maps to more than one.
func (s *Store) AccessOfRoles(roles []Role) Access {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return s.unionAccess(roles)
}

// unionAccess is AccessOfRoles with the lock held. A role that no longer
// exists adds nothing.
func (s *Store) unionAccess(roles []Role) Access {
	a := Access{Capabilities: []Capability{}, Indexes: []string{}}
	first := true
	for _, r := range roles {
		d, ok := s.roleDef(r)
		if !ok {
			continue
		}
		if a.Role == "" {
			a.Role = r
		}
		for _, c := range d.Capabilities {
			if !a.Can(c) {
				a.Capabilities = append(a.Capabilities, c)
			}
		}
		for _, p := range d.Indexes {
			if !slices.Contains(a.Indexes, p) {
				a.Indexes = append(a.Indexes, p)
			}
		}
		if first {
			a.SearchLimits, first = d.limits(), false
		} else {
			a.SearchLimits = a.SearchLimits.Most(d.limits())
		}
	}
	sort.Slice(a.Capabilities, func(i, j int) bool { return a.Capabilities[i] < a.Capabilities[j] })
	sort.Strings(a.Indexes)
	return a
}
