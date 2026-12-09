// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package saved is the saved searches (docs/ALERTS.md): a search kept
// by name and run by hand or on a schedule, and, as an alert, firing
// actions when its result meets a condition or a health check is not
// ok. The store keeps them in searches.json under the data directory
// like the dashboards; the scheduler runs them.
package saved

import (
	"errors"
	"fmt"
	"math"
	"net/mail"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// Files under the data directory.
const (
	FileName   = "searches.json"
	StateFile  = "saved-state.json"
	SeededFile = "searches-seeded.json"
)

// Index is where the index action writes: the platform's own alert
// index, reached by index=_alerts (and index=_*), which the built-in
// roles below admin do not hold unless a role lists it.
const (
	Index      = "_alerts"
	Sourcetype = "logline:alert"
)

// SystemOwner owns the built-in alerts. It is no account: a built-in's
// search runs with every index, and only searches.admin may change it.
const SystemOwner = "logline"

// Limits.
const (
	MaxTitle       = 200
	MaxDescription = 2000
	MaxQuery       = 20000
	MaxTags        = 10
	MaxActions     = 10
	MaxRecipients  = 20
	MaxSubject     = 200
	MaxThrottle    = 30 * 24 * 3600
	MaxRunsKept    = 20
	// MaxThrottleFields, MaxGroupsPerRun and MaxGroupsKept bound
	// throttling per field value (D130-2).
	MaxThrottleFields = 5
	// MaxAttack bounds a detection's ATT&CK tags.
	MaxAttack       = 30
	MaxGroupsPerRun = 20
	MaxGroupsKept   = 1000
	// MaxCSVRows and MaxCSVBytes bound an email's CSV attachment.
	MaxCSVRows  = 10000
	MaxCSVBytes = 5 << 20
)

// Conditions an alert fires on.
const (
	CondResults   = "results"    // the search returned something
	CondNoResults = "no_results" // it returned nothing
	CondCount     = "count"      // the number of results compared with Value
	CondHealth    = "health"     // the named health check is warn or fail
	CondAlways    = "always"     // every run: a report (D130-3)
)

// Conditions lists them in the order the editor shows them.
var Conditions = []string{CondResults, CondNoResults, CondCount, CondAlways, CondHealth}

// Ops compare the count.
var Ops = []string{">", ">=", "<", "<=", "=", "!="}

// Severities, lowest first.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// Action types.
const (
	ActionIndex   = "index"   // an event in index=_alerts
	ActionWebhook = "webhook" // a POST with the alert as JSON
	ActionEmail   = "email"   // a message through the Email settings
	// The chat and paging actions send to a destination defined once
	// under Settings, Chat and paging (internal/destinations, D333-1):
	// the action names it and says how the message reads.
	ActionSlack     = "slack"     // a Block Kit message
	ActionTeams     = "teams"     // an Adaptive Card through a Teams workflow
	ActionPagerDuty = "pagerduty" // an Events API v2 trigger, resolved with the item
	ActionChat      = "chat"      // a Slack-compatible or text webhook (Mattermost, Rocket.Chat, Google Chat)
)

// ActionTypes lists them.
var ActionTypes = []string{ActionIndex, ActionWebhook, ActionEmail, ActionSlack, ActionTeams, ActionPagerDuty, ActionChat}

// DestinationAction says the action type sends to a destination.
func DestinationAction(t string) bool {
	return t == ActionSlack || t == ActionTeams || t == ActionPagerDuty || t == ActionChat
}

// How a PagerDuty action resolves its incidents (D333-3).
const (
	ResolveInbox = "inbox" // when the inbox item closes (the default)
	ResolveClear = "clear" // when a run finds the condition no longer holding
	ResolveNever = "never" // never: someone resolves it in PagerDuty
)

// Limits of the chat and paging actions.
const (
	MaxMention      = 200
	MaxActionFields = 10
	MaxActionRows   = 20
)

// Search is one saved search.
type Search struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	// Tags group searches on the list: lower-case words, at most MaxTags.
	Tags []string `json:"tags,omitempty"`
	// Owner is the account that made it. The owner and searches.admin
	// see, run, change and delete it; Shared lets everyone who may search
	// see and run it.
	Owner  string `json:"owner"`
	Shared bool   `json:"shared"`
	// Query, Earliest and Latest are the search; Health names a health
	// check instead (docs/HEALTH.md), for an alert on the platform
	// itself. One or the other.
	Query    string `json:"query,omitempty"`
	Earliest string `json:"earliest,omitempty"`
	Latest   string `json:"latest,omitempty"`
	Health   string `json:"health,omitempty"`
	// Schedule runs it on the engine; Alert makes a scheduled search fire
	// actions. An alert needs a schedule.
	Schedule *Schedule `json:"schedule,omitempty"`
	Alert    *Alert    `json:"alert,omitempty"`
	// Builtin marks one the engine seeded (builtin.go): it is owned by
	// SystemOwner, runs with every index, and comes back on request when
	// deleted.
	Builtin bool `json:"builtin,omitempty"`
	// Detection is the Sigma rule on the Detections page this search
	// runs (docs/DETECTIONS.md), which keeps its query, schedule and
	// alert; Attack is that rule's MITRE ATT&CK tags, which every firing
	// carries. Only the Detections page sets them.
	Detection string   `json:"detection,omitempty"`
	Attack    []string `json:"attack,omitempty"`
	// Correlation says the search is a Sigma correlation rule's: each
	// row is a group whose count over a time window crossed the
	// threshold, and a firing says the group, the count and the window
	// and links to the events. Only the Detections page sets it.
	Correlation *Correlation `json:"correlation,omitempty"`
	// Baseline is the Unusual activity alert this search runs
	// (docs/BASELINES.md), which keeps its query, schedule, severity and
	// throttle. Only the Unusual activity page sets it.
	Baseline  string    `json:"baseline,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt doubles as the version: an update that names the version
	// it was built on is refused when the search changed since.
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Correlation is what a correlation rule's search rows mean
// (docs/DETECTIONS.md, "Correlation rules").
type Correlation struct {
	// Type is event_count, value_count or temporal.
	Type string `json:"type"`
	// GroupBy are the fields each row's group is; Metric the field with
	// the count that crossed the threshold; Timespan the window as
	// written (5m).
	GroupBy  []string `json:"group_by,omitempty"`
	Metric   string   `json:"metric"`
	Timespan string   `json:"timespan"`
	// Events is the search for the events the correlated rules match,
	// which a group narrows and its window bounds.
	Events string `json:"events"`
}

func (c *Correlation) validate() error {
	c.Events = strings.TrimSpace(c.Events)
	if c.Events == "" || len(c.Events) > MaxQuery {
		return invalid("correlation: the events search is empty or longer than %d characters", MaxQuery)
	}
	if _, err := spl.Parse(c.Events); err != nil {
		return invalid("correlation: events: %v", err)
	}
	if !fieldRe.MatchString(c.Metric) {
		return invalid("correlation: metric %q: not a field name", c.Metric)
	}
	if len(c.GroupBy) > MaxThrottleFields {
		return invalid("correlation: at most %d group-by fields", MaxThrottleFields)
	}
	for _, f := range c.GroupBy {
		if !fieldRe.MatchString(f) {
			return invalid("correlation: group-by field %q: not a field name", f)
		}
	}
	if len(c.Type) > 32 || len(c.Timespan) > 32 {
		return invalid("correlation: the type or the timespan is too long")
	}
	return nil
}

// Schedule is when the engine runs the search.
type Schedule struct {
	// Cron is five fields (ParseCron); TZ the zone it is read in, UTC
	// when empty.
	Cron    string `json:"cron"`
	TZ      string `json:"tz,omitempty"`
	Enabled bool   `json:"enabled"`
}

// Alert is what a scheduled search fires on, and what it does then.
type Alert struct {
	Condition string `json:"condition"`
	// Op and Value are CondCount's comparison.
	Op    string  `json:"op,omitempty"`
	Value float64 `json:"value,omitempty"`
	// Status is CondHealth's floor: "warn" (the default) fires on warn
	// or fail, "fail" on fail only.
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity"`
	// ThrottleS keeps the alert from firing again for this long after it
	// fired; 0 fires on every run that meets the condition.
	ThrottleS int `json:"throttle_s,omitempty"`
	// ThrottleFields makes the alert act once per combination of these
	// fields' values in the results, with that combination's rows, each
	// combination throttled on its own (D130-2).
	ThrottleFields []string `json:"throttle_fields,omitempty"`
	Actions        []Action `json:"actions"`
	// Inbox says how the alert's firings become items in the alert
	// inbox (docs/INBOX.md); nil is the defaults: an alert's firings do,
	// grouped by the CIM fields the rows carry, and a report's do not.
	Inbox *InboxOptions `json:"inbox,omitempty"`
}

// InboxOptions are an alert's choices for the alert inbox (D332-2).
type InboxOptions struct {
	// Off keeps the alert's firings out of the inbox; On puts a report's
	// in.
	Off bool `json:"off,omitempty"`
	On  bool `json:"on,omitempty"`
	// Whole makes one item of the alert whatever its rows; GroupBy names
	// the fields repeats group by. Neither is the CIM defaults.
	Whole   bool     `json:"whole,omitempty"`
	GroupBy []string `json:"group_by,omitempty"`
}

// MaxInboxFields bounds an alert's inbox grouping fields.
const MaxInboxFields = 5

// InboxFields says whether the alert's firings go to the inbox and the
// fields they group by: nil is the defaults, an empty list the alert as
// a whole.
func (a *Alert) InboxFields() (bool, []string) {
	if a == nil {
		return false, nil
	}
	o := a.Inbox
	if o == nil {
		return a.Condition != CondAlways, nil
	}
	if o.Off || (a.Condition == CondAlways && !o.On) {
		return false, nil
	}
	if o.Whole {
		return true, []string{}
	}
	if len(o.GroupBy) > 0 {
		return true, slices.Clone(o.GroupBy)
	}
	return true, nil
}

// Action is one thing an alert does when it fires.
type Action struct {
	Type string `json:"type"`
	// URL is a webhook's; it often carries the secret, so it is sealed
	// with the master key at rest, redacted in the runs, and left out of
	// the configuration history.
	URL string `json:"url,omitempty"`
	// URLSet is what the API says instead of the URL: whether one is
	// stored. It is never read from a request.
	URLSet bool `json:"url_set,omitempty"`
	// To and Subject are an email's; the subject has a default.
	To      []string `json:"to,omitempty"`
	Subject string   `json:"subject,omitempty"`
	// AttachCSV attaches every row to an email as a CSV file, up to
	// MaxCSVRows and MaxCSVBytes (D130-3).
	AttachCSV bool `json:"attach_csv,omitempty"`
	// Destination is a chat or paging action's destination, by id; its
	// type must be the action's.
	Destination string `json:"destination,omitempty"`
	// Mention is who the message calls out: @here, @channel, a Slack
	// member or user group id, a Teams user's address.
	Mention string `json:"mention,omitempty"`
	// Fields are shown with their commonest values over the rows.
	Fields []string `json:"fields,omitempty"`
	// Rows is how many of the first rows the message carries, 0 to
	// MaxActionRows.
	Rows int `json:"rows,omitempty"`
	// Severities route the action: it sends only at these severities;
	// none is every severity.
	Severities []string `json:"severities,omitempty"`
	// Resolve is how a PagerDuty action resolves its incidents:
	// ResolveInbox ("" too), ResolveClear or ResolveNever.
	Resolve string `json:"resolve,omitempty"`
	// Mode is how often the action sends in a firing: once (ModeOnce,
	// stored as ""), its tokens reading the first row (of the
	// combination, under throttle fields), or once for each result row
	// (ModeEachRow), its tokens reading that row (D390-3).
	Mode string `json:"mode,omitempty"`
	// Cc are an email's copies. To and Cc take tokens: $result.email$
	// is the address in that field of the row (D390-4).
	Cc []string `json:"cc,omitempty"`
	// Message is text of the action's own, with tokens: an email's body
	// (in place of the alert's description of itself) or a chat or
	// paging message's line.
	Message string `json:"message,omitempty"`
	// BodyFields are added to a webhook's JSON body, each value a
	// template; a value that is one token keeps the field's type.
	BodyFields map[string]string `json:"body_fields,omitempty"`
	// Limits bound how many sends the action makes (D390-6).
	Limits *Limits `json:"limits,omitempty"`
}

// Action modes (D390-3).
const (
	ModeOnce    = "once"
	ModeEachRow = "each_row"
)

// Modes lists them.
var Modes = []string{ModeOnce, ModeEachRow}

// EachRow says the action sends once for each result row.
func (a Action) EachRow() bool { return a.Mode == ModeEachRow }

// Limits bound an action's sends: per run, per hour and per day, and
// the domains an address taken from the results may be in. Zero is no
// limit of that kind, except per run: an action for each result row
// stops at DefaultEachRowMax unless it says otherwise, and no action
// passes SendCeiling in a run.
type Limits struct {
	MaxPerRun      int      `json:"max_per_run,omitempty"`
	MaxPerHour     int      `json:"max_per_hour,omitempty"`
	MaxPerDay      int      `json:"max_per_day,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
}

// The limits' bounds (D390-6).
const (
	// DefaultEachRowMax is the sends per run of an action for each result
	// row that sets no maximum.
	DefaultEachRowMax = 25
	// SendCeiling is the most sends any action makes in one run,
	// whatever it says.
	SendCeiling = 1000
	// MaxWindowLimit bounds a per-hour or per-day maximum.
	MaxWindowLimit = 100000
	// MaxAllowedDomains bounds the allowed recipient domains.
	MaxAllowedDomains = 20
	// MaxMessage bounds an action's own message; MaxBodyFields and
	// MaxBodyField a webhook's added fields.
	MaxMessage    = 4000
	MaxBodyFields = 20
	MaxBodyField  = 2000
)

// RunLimit is the most sends the action makes in one run.
func (a Action) RunLimit() int {
	if a.Limits != nil && a.Limits.MaxPerRun > 0 {
		return min(a.Limits.MaxPerRun, SendCeiling)
	}
	if a.EachRow() {
		return DefaultEachRowMax
	}
	return SendCeiling
}

// counted says the action's sends are counted across runs, for its
// hourly and daily limits and the preview: an action for each row, or
// one with limits.
func (a Action) counted() bool {
	return a.Type != ActionIndex && (a.EachRow() || a.Limits != nil)
}

// domainRe is an allowed recipient domain; it allows its subdomains too.
var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$`)

func (l *Limits) validate() error {
	if l.MaxPerRun < 0 || l.MaxPerRun > SendCeiling {
		return fmt.Errorf("the most sends in a run is 1 to %d (0 is the default)", SendCeiling)
	}
	if l.MaxPerHour < 0 || l.MaxPerHour > MaxWindowLimit || l.MaxPerDay < 0 || l.MaxPerDay > MaxWindowLimit {
		return fmt.Errorf("the most sends an hour or a day is 1 to %d (0 is none)", MaxWindowLimit)
	}
	var doms []string
	for _, d := range l.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
		if d == "" || slices.Contains(doms, d) {
			continue
		}
		if !domainRe.MatchString(d) {
			return fmt.Errorf("allowed domain %q: a domain name such as example.com", d)
		}
		doms = append(doms, d)
	}
	if len(doms) > MaxAllowedDomains {
		return fmt.Errorf("at most %d allowed domains", MaxAllowedDomains)
	}
	sort.Strings(doms)
	l.AllowedDomains = doms
	return nil
}

// empty says the limits set nothing.
func (l *Limits) empty() bool {
	return l == nil || (l.MaxPerRun == 0 && l.MaxPerHour == 0 && l.MaxPerDay == 0 && len(l.AllowedDomains) == 0)
}

// Errors.
var (
	ErrNotFound = errors.New("no such saved search")
	ErrExists   = errors.New("a saved search with that id exists")
	ErrConflict = errors.New("the saved search changed since it was loaded; reload and try again")
)

// ValidationError is a search the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	fieldRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:@-]{0,63}$`)
	tagRe    = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	healthRe = regexp.MustCompile(`^[a-z][a-z0-9 _.-]{0,39}$`)
	attackRe = regexp.MustCompile(`^attack\.[a-z0-9_.-]{1,64}$`)
)

// IsAlert says the search fires actions.
func (s *Search) IsAlert() bool { return s.Alert != nil }

// Scheduled says the engine runs it.
func (s *Search) Scheduled() bool { return s.Schedule != nil && s.Schedule.Enabled }

// Kind is what the list calls it: report, alert, scheduled or saved.
func (s *Search) Kind() string {
	switch {
	case s.IsAlert() && s.Alert.Condition == CondAlways:
		return "report"
	case s.IsAlert():
		return "alert"
	case s.Schedule != nil:
		return "scheduled"
	default:
		return "saved"
	}
}

// Validate normalizes and checks a search.
func (s *Search) Validate() error {
	s.Title = strings.TrimSpace(s.Title)
	s.Description = strings.TrimSpace(s.Description)
	s.Query = strings.TrimSpace(s.Query)
	s.Health = strings.ToLower(strings.TrimSpace(s.Health))
	s.Earliest = strings.TrimSpace(s.Earliest)
	s.Latest = strings.TrimSpace(s.Latest)
	s.Owner = strings.TrimSpace(s.Owner)
	if s.ID != "" && !idRe.MatchString(s.ID) {
		return invalid("id %q: lower-case letters, digits and dashes, up to 63", s.ID)
	}
	if s.Title == "" {
		return invalid("a title is required")
	}
	if len(s.Title) > MaxTitle {
		return invalid("the title is longer than %d characters", MaxTitle)
	}
	if len(s.Description) > MaxDescription {
		return invalid("the description is longer than %d characters", MaxDescription)
	}
	if s.Owner == "" {
		return invalid("an owner is required")
	}
	if len(s.Tags) > MaxTags {
		return invalid("at most %d tags", MaxTags)
	}
	tags := make([]string, 0, len(s.Tags))
	for _, t := range s.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if !tagRe.MatchString(t) {
			return invalid("tag %q: lower-case letters, digits, dashes and underscores, up to 32", t)
		}
		if !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	sort.Strings(tags)
	s.Tags = tags
	if len(s.Tags) == 0 {
		s.Tags = nil
	}
	if s.Detection != "" && !idRe.MatchString(s.Detection) {
		return invalid("detection %q: not a detection id", s.Detection)
	}
	if s.Baseline != "" && !idRe.MatchString(s.Baseline) {
		return invalid("baseline %q: not an Unusual activity alert's id", s.Baseline)
	}
	if len(s.Attack) > MaxAttack {
		return invalid("at most %d ATT&CK tags", MaxAttack)
	}
	for _, t := range s.Attack {
		if !attackRe.MatchString(t) {
			return invalid("ATT&CK tag %q: attack. and lower-case letters, digits, dots, dashes and underscores", t)
		}
	}
	if len(s.Attack) == 0 {
		s.Attack = nil
	}
	if s.Correlation != nil {
		if s.Detection == "" {
			return invalid("correlation: only a detection's search is a correlation")
		}
		if err := s.Correlation.validate(); err != nil {
			return err
		}
	}
	switch {
	case s.Query == "" && s.Health == "":
		return invalid("a query or a health check is required")
	case s.Query != "" && s.Health != "":
		return invalid("a query and a health check cannot both be set")
	case s.Health != "":
		if !healthRe.MatchString(s.Health) {
			return invalid("health check %q: not a check name", s.Health)
		}
		s.Earliest, s.Latest = "", ""
		if s.Alert == nil {
			return invalid("a health check is an alert: add the alert and its schedule")
		}
		if s.Alert.Condition == "" {
			s.Alert.Condition = CondHealth
		}
		if s.Alert.Condition != CondHealth {
			return invalid("a health check's condition is %q", CondHealth)
		}
	default:
		if len(s.Query) > MaxQuery {
			return invalid("the query is longer than %d characters", MaxQuery)
		}
		if _, err := spl.Parse(s.Query); err != nil {
			return invalid("query: %v", err)
		}
		if s.Earliest == "" {
			s.Earliest = "-24h"
		}
		if s.Latest == "" {
			s.Latest = "now"
		}
		now := time.Now()
		if _, err := spl.ParseTime(s.Earliest, now); err != nil {
			return invalid("earliest %q: %v", s.Earliest, err)
		}
		if _, err := spl.ParseTime(s.Latest, now); err != nil {
			return invalid("latest %q: %v", s.Latest, err)
		}
		if s.Alert != nil && s.Alert.Condition == CondHealth {
			return invalid("the %q condition goes with a health check, not a query", CondHealth)
		}
	}
	if s.Schedule != nil {
		if err := s.Schedule.validate(); err != nil {
			return err
		}
	}
	if s.Alert != nil {
		if s.Schedule == nil {
			return invalid("an alert needs a schedule")
		}
		if err := s.Alert.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (sc *Schedule) validate() error {
	sc.Cron = strings.TrimSpace(sc.Cron)
	sc.TZ = strings.TrimSpace(sc.TZ)
	c, err := ParseCron(sc.Cron)
	if err != nil {
		return invalid("schedule: %v", err)
	}
	sc.Cron = c.Text
	if sc.TZ != "" {
		if _, err := time.LoadLocation(sc.TZ); err != nil || sc.TZ == "Local" {
			return invalid("schedule: unknown time zone %q; use an IANA name such as Europe/Berlin", sc.TZ)
		}
	}
	return nil
}

// Location is the zone the schedule is read in.
func (sc *Schedule) Location() *time.Location {
	if sc == nil || sc.TZ == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(sc.TZ)
	if err != nil {
		return time.UTC // validated on write; a zone the host lost reads as UTC
	}
	return loc
}

// Describe says the schedule in words.
func (sc *Schedule) Describe() string {
	if sc == nil {
		return ""
	}
	c, err := ParseCron(sc.Cron)
	if err != nil {
		return sc.Cron
	}
	text := c.Describe()
	if sc.TZ != "" {
		text += " (" + sc.TZ + ")"
	}
	return text
}

func (a *Alert) validate() error {
	a.Condition = strings.ToLower(strings.TrimSpace(a.Condition))
	a.Op = strings.TrimSpace(a.Op)
	a.Status = strings.ToLower(strings.TrimSpace(a.Status))
	a.Severity = strings.ToLower(strings.TrimSpace(a.Severity))
	if a.Condition == "" {
		a.Condition = CondResults
	}
	if !slices.Contains(Conditions, a.Condition) {
		return invalid("condition %q: one of %s", a.Condition, strings.Join(Conditions, ", "))
	}
	switch a.Condition {
	case CondCount:
		if !slices.Contains(Ops, a.Op) {
			return invalid("count: the comparison is one of %s", strings.Join(Ops, ", "))
		}
		if math.IsNaN(a.Value) || math.IsInf(a.Value, 0) {
			return invalid("count: the value is not a number")
		}
	case CondHealth:
		if a.Status == "" {
			a.Status = "warn"
		}
		if a.Status != "warn" && a.Status != "fail" {
			return invalid("health: the status to fire on is warn or fail")
		}
		a.Op, a.Value = "", 0
	default:
		a.Op, a.Value = "", 0
	}
	if a.Condition != CondHealth {
		a.Status = ""
	}
	if a.Condition == CondAlways {
		// A report acts on every run; there is nothing to throttle.
		a.ThrottleS, a.ThrottleFields = 0, nil
	}
	if a.Severity == "" {
		a.Severity = "medium"
	}
	if !slices.Contains(Severities, a.Severity) {
		return invalid("severity %q: one of %s", a.Severity, strings.Join(Severities, ", "))
	}
	if a.ThrottleS < 0 || a.ThrottleS > MaxThrottle {
		return invalid("the throttle is 0 to %d seconds", MaxThrottle)
	}
	fields := make([]string, 0, len(a.ThrottleFields))
	for _, f := range a.ThrottleFields {
		f = strings.TrimSpace(f)
		if f == "" || slices.Contains(fields, f) {
			continue
		}
		if !fieldRe.MatchString(f) {
			return invalid("throttle field %q: not a field name", f)
		}
		fields = append(fields, f)
	}
	if len(fields) > MaxThrottleFields {
		return invalid("at most %d throttle fields", MaxThrottleFields)
	}
	a.ThrottleFields = nil
	if len(fields) > 0 {
		if a.Condition == CondHealth {
			return invalid("a health alert has no rows to throttle by field")
		}
		a.ThrottleFields = fields
	}
	if o := a.Inbox; o != nil {
		if o.Off && o.On {
			return invalid("inbox: off and on at once")
		}
		var keep []string
		for _, f := range o.GroupBy {
			f = strings.TrimSpace(f)
			if f == "" || slices.Contains(keep, f) {
				continue
			}
			if !fieldRe.MatchString(f) {
				return invalid("inbox group field %q: not a field name", f)
			}
			keep = append(keep, f)
		}
		if len(keep) > MaxInboxFields {
			return invalid("inbox: at most %d fields to group by", MaxInboxFields)
		}
		if o.Whole && len(keep) > 0 {
			return invalid("inbox: one item for the alert as a whole, or fields to group by, not both")
		}
		o.GroupBy = keep
		if !o.Off && !o.On && !o.Whole && len(o.GroupBy) == 0 {
			a.Inbox = nil
		}
	}
	if len(a.Actions) > MaxActions {
		return invalid("at most %d actions", MaxActions)
	}
	for i := range a.Actions {
		if err := a.Actions[i].validate(); err != nil {
			return invalid("action %d: %v", i+1, err)
		}
	}
	if a.Actions == nil {
		a.Actions = []Action{}
	}
	return nil
}

func (a *Action) validate() error {
	a.Type = strings.ToLower(strings.TrimSpace(a.Type))
	a.URL = strings.TrimSpace(a.URL)
	a.URLSet = false
	a.Subject = strings.TrimSpace(a.Subject)
	a.Message = strings.TrimSpace(a.Message)
	a.Mode = strings.ToLower(strings.TrimSpace(a.Mode))
	switch a.Mode {
	case "", ModeOnce:
		a.Mode = ""
	case ModeEachRow:
	default:
		return fmt.Errorf("mode %q: one of %s", a.Mode, strings.Join(Modes, ", "))
	}
	if a.Limits != nil {
		if err := a.Limits.validate(); err != nil {
			return err
		}
	}
	if len(a.Message) > MaxMessage {
		return fmt.Errorf("the message is longer than %d characters", MaxMessage)
	}
	if _, err := checkTemplate(a.Message, "the message"); err != nil {
		return err
	}
	switch a.Type {
	case ActionIndex:
		if a.EachRow() {
			return errors.New("the index action writes one event per firing, with its rows; it has no mode for each row")
		}
		a.URL, a.To, a.Cc, a.Subject, a.AttachCSV, a.Message, a.BodyFields, a.Limits = "", nil, nil, "", false, "", nil, nil
	case ActionWebhook:
		if a.URL == "" {
			return errors.New("a webhook needs a url")
		}
		if err := notify.ValidateURL(a.URL); err != nil {
			return err
		}
		if err := checkURLTemplate(a.URL); err != nil {
			return err
		}
		if err := a.checkBodyFields(); err != nil {
			return err
		}
		a.To, a.Cc, a.Subject, a.AttachCSV, a.Message = nil, nil, "", false, ""
	case ActionEmail:
		to, err := checkRecipients(a.To, "recipient")
		if err != nil {
			return err
		}
		cc, err := checkRecipients(a.Cc, "copy")
		if err != nil {
			return err
		}
		if len(to) == 0 {
			return errors.New("an email needs a recipient")
		}
		if len(to)+len(cc) > MaxRecipients {
			return fmt.Errorf("at most %d recipients, copies included", MaxRecipients)
		}
		if len(a.Subject) > MaxSubject {
			return fmt.Errorf("the subject is longer than %d characters", MaxSubject)
		}
		if _, err := checkTemplate(a.Subject, "the subject"); err != nil {
			return err
		}
		a.To, a.Cc, a.URL, a.BodyFields = to, cc, "", nil
		if len(a.Cc) == 0 {
			a.Cc = nil
		}
	case ActionSlack, ActionTeams, ActionPagerDuty, ActionChat:
		if a.Type == ActionPagerDuty && a.EachRow() {
			return errors.New("a PagerDuty action pages once per inbox item, which its dedup key follows; group the inbox by the fields you want paged on instead of sending for each row")
		}
		a.Cc, a.BodyFields = nil, nil
		if err := a.validateDestination(); err != nil {
			return err
		}
		a.tidyLimits()
		return nil
	default:
		return fmt.Errorf("type %q: one of %s", a.Type, strings.Join(ActionTypes, ", "))
	}
	a.Destination, a.Mention, a.Fields, a.Rows, a.Severities, a.Resolve = "", "", nil, 0, nil, ""
	a.tidyLimits()
	return nil
}

// tidyLimits drops what the action's type does not use: allowed
// domains are for addresses, and limits that set nothing are none.
func (a *Action) tidyLimits() {
	if a.Limits != nil && a.Type != ActionEmail {
		a.Limits.AllowedDomains = nil
	}
	if a.Limits.empty() {
		a.Limits = nil
	}
}

// checkRecipients normalizes a list of recipient templates: a plain
// address is checked as an address; one with tokens is checked when it
// is sent, since its address comes from the results (D390-4).
func checkRecipients(list []string, what string) ([]string, error) {
	out := make([]string, 0, len(list))
	for _, t := range list {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		tm, err := checkTemplate(t, fmt.Sprintf("%s %q", what, t))
		if err != nil {
			return nil, err
		}
		if !tm.hasTokens() {
			if _, err := mail.ParseAddress(t); err != nil {
				return nil, fmt.Errorf("%s %q: %v", what, t, err)
			}
		} else if strings.ContainsAny(tm.literal(), ",;\r\n") {
			return nil, fmt.Errorf("%s %q: one address in each entry; put each in its own", what, t)
		}
		out = append(out, t)
	}
	return out, nil
}

// checkBodyFields checks a webhook's added fields: names that are not
// the body's own, values that are templates.
func (a *Action) checkBodyFields() error {
	if len(a.BodyFields) == 0 {
		a.BodyFields = nil
		return nil
	}
	if len(a.BodyFields) > MaxBodyFields {
		return fmt.Errorf("at most %d added body fields", MaxBodyFields)
	}
	for k, v := range a.BodyFields {
		if !fieldRe.MatchString(k) {
			return fmt.Errorf("body field %q: not a field name", k)
		}
		if slices.Contains(payloadKeys, k) {
			return fmt.Errorf("body field %q: the body has a field of that name already", k)
		}
		if len(v) > MaxBodyField {
			return fmt.Errorf("body field %q: longer than %d characters", k, MaxBodyField)
		}
		if _, err := checkTemplate(v, "body field "+k); err != nil {
			return err
		}
	}
	return nil
}

// validateDestination checks a chat or paging action's options; that
// the destination exists, and is of the action's type, is the server's
// to check (it holds them).
func (a *Action) validateDestination() error {
	a.URL, a.To, a.Subject, a.AttachCSV = "", nil, "", false
	a.Destination = strings.TrimSpace(a.Destination)
	a.Mention = strings.TrimSpace(a.Mention)
	a.Resolve = strings.ToLower(strings.TrimSpace(a.Resolve))
	if a.Destination == "" {
		return fmt.Errorf("a %s action needs a destination: one of those under Settings, Chat and paging", a.Type)
	}
	if !idRe.MatchString(a.Destination) {
		return fmt.Errorf("destination %q: not a destination id", a.Destination)
	}
	if len(a.Mention) > MaxMention {
		return fmt.Errorf("the mention is longer than %d characters", MaxMention)
	}
	if a.Type == ActionPagerDuty {
		a.Mention = "" // a page goes to whoever is on call
	}
	var fields []string
	for _, f := range a.Fields {
		f = strings.TrimSpace(f)
		if f == "" || slices.Contains(fields, f) {
			continue
		}
		if !fieldRe.MatchString(f) {
			return fmt.Errorf("field %q: not a field name", f)
		}
		fields = append(fields, f)
	}
	if len(fields) > MaxActionFields {
		return fmt.Errorf("at most %d fields", MaxActionFields)
	}
	a.Fields = fields
	if a.Rows < 0 || a.Rows > MaxActionRows {
		return fmt.Errorf("the rows are 0 to %d", MaxActionRows)
	}
	var sevs []string
	for _, v := range a.Severities {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || slices.Contains(sevs, v) {
			continue
		}
		if !slices.Contains(Severities, v) {
			return fmt.Errorf("severity %q: one of %s", v, strings.Join(Severities, ", "))
		}
		sevs = append(sevs, v)
	}
	// Every severity is the same as none: no routing.
	if len(sevs) == len(Severities) {
		sevs = nil
	}
	slices.SortFunc(sevs, func(x, y string) int { return slices.Index(Severities, x) - slices.Index(Severities, y) })
	a.Severities = sevs
	switch a.Resolve {
	case "", ResolveInbox, ResolveClear, ResolveNever:
	default:
		return fmt.Errorf("resolve %q: one of %s, %s, %s", a.Resolve, ResolveInbox, ResolveClear, ResolveNever)
	}
	if a.Type != ActionPagerDuty || a.Resolve == ResolveInbox {
		a.Resolve = ""
	}
	return nil
}

// ValidateActions checks and normalizes a list of actions on its own,
// as the Detections page's panel sends a rule's chat and paging ones.
func ValidateActions(list []Action) ([]Action, error) {
	if len(list) > MaxActions {
		return nil, invalid("at most %d actions", MaxActions)
	}
	out := make([]Action, len(list))
	for i, a := range list {
		if err := a.validate(); err != nil {
			return nil, invalid("action %d: %v", i+1, err)
		}
		out[i] = a
	}
	return out, nil
}

// Routes says the action sends at severity sev.
func (a Action) Routes(sev string) bool {
	return len(a.Severities) == 0 || slices.Contains(a.Severities, sev)
}

// Slug makes an id from a title: lower-case letters and digits with
// dashes between words.
func Slug(title string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(title)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	s := strings.TrimRight(b.String(), "-")
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	if s == "" {
		s = "search"
	}
	return s
}

// ---- store --------------------------------------------------------------------

// Store keeps the searches in searches.json under the data directory.
// Every call reads the file, so a change from another process (a
// restore) is seen at once. Webhook URLs are sealed with the master key
// in the file; a nil key keeps them in the clear and refuses a file
// holding sealed ones.
type Store struct {
	st  state.Store
	key secrets.Key
	mu  sync.Mutex
	// Now is the clock, replaceable in tests.
	Now func() time.Time
}

// Open opens or creates the data directory and seeds the built-in
// alerts once (the first time this engine sees the directory).
func Open(dir string, key secrets.Key) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, fmt.Errorf("creating data dir: %w", err)
	}
	return OpenStore(st, key)
}

// OpenStore is Open on the documents in st.
func OpenStore(st state.Store, key secrets.Key) (*Store, error) {
	s := &Store{st: st, key: key, Now: time.Now}
	all, inClear, err := s.read()
	if err != nil {
		return nil, err
	}
	if inClear && key != nil {
		if err := s.save(all); err != nil {
			return nil, fmt.Errorf("%s: encrypting the webhook urls: %w", FileName, err)
		}
	}
	if _, err := s.Seed(false); err != nil {
		return nil, err
	}
	return s, nil
}

// ReadSearches reads the searches as they are stored, webhook URLs
// sealed, for a reader without the key (doctor, the health check); no
// document is none.
func ReadSearches(st state.Store) ([]Search, error) {
	var all []Search
	if err := state.Get(st, FileName, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	return all, nil
}

// read loads the file and unseals the webhook URLs, saying whether any
// was stored in the clear.
func (s *Store) read() (all []Search, inClear bool, err error) {
	if err := state.Get(s.st, FileName, &all); err != nil {
		return nil, false, fmt.Errorf("%s: %w", FileName, err)
	}
	for i := range all {
		if all[i].Alert == nil {
			continue
		}
		for j := range all[i].Alert.Actions {
			a := &all[i].Alert.Actions[j]
			if a.Type != ActionWebhook || a.URL == "" {
				continue
			}
			if !secrets.IsSealed(a.URL) {
				inClear = true
				continue
			}
			plain, err := s.key.Open(secrets.PurposeWebhook, a.URL)
			if err != nil {
				return nil, false, fmt.Errorf("%s: %s: the webhook url: %w", FileName, all[i].ID, err)
			}
			a.URL = plain
		}
	}
	return all, inClear, nil
}

func (s *Store) load() ([]Search, error) {
	all, _, err := s.read()
	return all, err
}

func (s *Store) save(all []Search) error {
	out := make([]Search, len(all))
	for i, sv := range all {
		if sv.Alert != nil {
			al := *sv.Alert
			al.Actions = slices.Clone(sv.Alert.Actions)
			for j := range al.Actions {
				a := &al.Actions[j]
				if a.Type == ActionWebhook && a.URL != "" && s.key != nil {
					sealed, err := s.key.Seal(secrets.PurposeWebhook, a.URL)
					if err != nil {
						return err
					}
					a.URL = sealed
				}
			}
			sv.Alert = &al
		}
		out[i] = sv
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return state.Put(s.st, FileName, out)
}

// List returns every search by title then id.
func (s *Store) List() ([]Search, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Title != all[j].Title {
			return all[i].Title < all[j].Title
		}
		return all[i].ID < all[j].ID
	})
	if all == nil {
		all = []Search{}
	}
	return all, nil
}

// Get finds one search by id.
func (s *Store) Get(id string) (Search, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Search{}, err
	}
	for _, sv := range all {
		if sv.ID == id {
			return sv, nil
		}
	}
	return Search{}, ErrNotFound
}

// Create validates and saves a new search. An empty id is made from the
// title, with a number appended when that id is taken; an id given must
// be free. Nobody creates a built-in.
func (s *Store) Create(sv Search) (Search, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Search{}, err
	}
	taken := map[string]bool{}
	for _, x := range all {
		taken[x.ID] = true
	}
	sv.Builtin = false
	if err := sv.Validate(); err != nil {
		return Search{}, err
	}
	if sv.ID == "" {
		base := Slug(sv.Title)
		sv.ID = base
		for n := 2; taken[sv.ID]; n++ {
			sv.ID = fmt.Sprintf("%s-%d", base, n)
		}
	} else if taken[sv.ID] {
		return Search{}, ErrExists
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	sv.CreatedAt, sv.UpdatedAt = now, now
	if sv.UpdatedBy == "" {
		sv.UpdatedBy = sv.Owner
	}
	if err := s.save(append(all, sv)); err != nil {
		return Search{}, err
	}
	return sv, nil
}

// Update replaces a search. The owner, the creation time and the
// built-in mark are kept from the stored copy. With a non-zero version
// (the UpdatedAt the caller loaded), a search that changed since is
// refused with ErrConflict. A webhook action with an empty URL keeps
// the stored URL of the action at the same place, so an editor that
// never sees the URL can save without it.
func (s *Store) Update(sv Search, version time.Time) (Search, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Search{}, err
	}
	for i, x := range all {
		if x.ID != sv.ID {
			continue
		}
		if !version.IsZero() && !x.UpdatedAt.Equal(version) {
			return Search{}, ErrConflict
		}
		sv.Owner, sv.CreatedAt, sv.Builtin = x.Owner, x.CreatedAt, x.Builtin
		keepURLs(&sv, x)
		if err := sv.Validate(); err != nil {
			return Search{}, err
		}
		sv.UpdatedAt = s.Now().UTC().Truncate(time.Millisecond)
		if sv.UpdatedAt.Equal(x.UpdatedAt) {
			sv.UpdatedAt = sv.UpdatedAt.Add(time.Millisecond) // the version must move
		}
		all[i] = sv
		if err := s.save(all); err != nil {
			return Search{}, err
		}
		return sv, nil
	}
	return Search{}, ErrNotFound
}

// KeepURLs fills a draft's empty webhook URLs from the stored search,
// as an update does: for the preview of an edited alert.
func KeepURLs(sv *Search, stored Search) { keepURLs(sv, stored) }

// keepURLs fills a webhook action's empty URL from the stored search's
// action at the same index when that one is a webhook too.
func keepURLs(sv *Search, stored Search) {
	if sv.Alert == nil || stored.Alert == nil {
		return
	}
	for i := range sv.Alert.Actions {
		a := &sv.Alert.Actions[i]
		if strings.ToLower(strings.TrimSpace(a.Type)) == ActionWebhook && strings.TrimSpace(a.URL) == "" && i < len(stored.Alert.Actions) && stored.Alert.Actions[i].Type == ActionWebhook {
			a.URL = stored.Alert.Actions[i].URL
		}
	}
}

// Delete removes a search.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, x := range all {
		if x.ID == id {
			found = true
			continue
		}
		kept = append(kept, x)
	}
	if !found {
		return ErrNotFound
	}
	return s.save(kept)
}

// Replace writes the whole list, for a restore from the configuration
// history: each validated, the owner, creation time and built-in mark
// kept from the stored copy where there is one, the version moved. The
// history never holds webhook URLs: an action without one takes the
// stored search's URL at the same place, and one still without is
// dropped, its search named in the result so the operator can set the
// URL again.
func (s *Store) Replace(all []Search, by string) (withoutURL []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.load()
	if err != nil {
		return nil, err
	}
	have := map[string]Search{}
	for _, x := range cur {
		have[x.ID] = x
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	seen := map[string]bool{}
	for i := range all {
		sv := &all[i]
		if seen[sv.ID] {
			return nil, fmt.Errorf("saved search %q twice", sv.ID)
		}
		seen[sv.ID] = true
		x, known := have[sv.ID]
		if known {
			sv.Owner, sv.CreatedAt, sv.Builtin = x.Owner, x.CreatedAt, x.Builtin
			keepURLs(sv, x)
		} else {
			sv.Builtin = sv.Builtin && sv.Owner == SystemOwner && isSeed(sv.ID)
			if sv.CreatedAt.IsZero() {
				sv.CreatedAt = now
			}
		}
		if sv.Owner == "" {
			sv.Owner = by
		}
		if sv.Alert != nil {
			kept := sv.Alert.Actions[:0:0]
			for _, a := range sv.Alert.Actions {
				if strings.ToLower(strings.TrimSpace(a.Type)) == ActionWebhook && strings.TrimSpace(a.URL) == "" {
					if !slices.Contains(withoutURL, sv.ID) {
						withoutURL = append(withoutURL, sv.ID)
					}
					continue
				}
				kept = append(kept, a)
			}
			sv.Alert.Actions = kept
		}
		if err := sv.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", sv.ID, err)
		}
		sv.UpdatedAt, sv.UpdatedBy = now, by
	}
	return withoutURL, s.save(all)
}

// Seed adds the built-in alerts that are missing: once per data
// directory on its own (a marker file remembers), or whenever force is
// set (the API's "restore the built-in alerts"). It returns the ids
// added.
func (s *Store) Seed(force bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var seeded struct {
		Version int `json:"version"`
	}
	if err := state.Get(s.st, SeededFile, &seeded); err != nil {
		return nil, err
	}
	if !force && seeded.Version >= seedVersion {
		return nil, nil
	}
	all, err := s.load()
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, x := range all {
		have[x.ID] = true
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	var added []string
	for _, b := range Builtins() {
		if have[b.ID] {
			continue
		}
		// An upgraded directory gets only the built-ins newer than its
		// seed; the older ones it lacks were deleted on purpose.
		if !force && seeded.Version > 0 && max(seedSince[b.ID], 1) <= seeded.Version {
			continue
		}
		b.CreatedAt, b.UpdatedAt, b.UpdatedBy = now, now, SystemOwner
		if err := b.Validate(); err != nil {
			return nil, fmt.Errorf("built-in %s: %w", b.ID, err)
		}
		all = append(all, b)
		added = append(added, b.ID)
	}
	if len(added) > 0 {
		if err := s.save(all); err != nil {
			return nil, err
		}
	}
	seeded.Version = seedVersion
	if err := state.Put(s.st, SeededFile, seeded); err != nil {
		return nil, err
	}
	return added, nil
}
