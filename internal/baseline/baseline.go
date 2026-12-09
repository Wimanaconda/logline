// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package baseline keeps the Unusual activity alerts (docs/BASELINES.md):
// each is a rule that learns what is usual for every entity a search
// names (a user, a host, an address) and fires when one leaves it, by a
// spike or a drop in a metric, a value it never had, or a value few
// entities have. The baselines are computed in ClickHouse on a schedule
// by the baseline command's summary form and kept compactly in two
// tables; the alert itself is a saved search, baseline-<id>, that
// compares the last buckets with the kept baseline (`baseline model=`),
// so its firings reach the alert inbox and the actions as any alert's.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Where the rules live in the state store.
const Prefix = "baselines/"

// SearchPrefix starts the id of the saved search a rule runs as.
const SearchPrefix = "baseline-"

// The tables, in the events database.
const (
	ModelTable  = "baseline_model"
	ValuesTable = "baseline_values"
)

// Limits.
const (
	MaxRules       = 100
	MaxTitle       = 200
	MaxDescription = 2000
	MaxQuery       = 10000
	MaxSuppressed  = 500
	MaxResets      = 200
	MaxBuildsKept  = 30
	MaxLookbackDay = 90
)

// Rule is one Unusual activity alert.
type Rule struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	// Owner is the account the rule's searches run as, with its index
	// access; whoever made it.
	Owner string `json:"owner"`
	// Query is what to watch: search terms and streaming commands
	// (`index=auth action=failure`, `index=vpn | iplocation src_ip`).
	Query string `json:"query"`
	// Mode is band, new or rare (spl.BaselineBand...).
	Mode string `json:"mode"`
	// Metric and MetricField are band mode's: count, dc, sum or avg.
	Metric      string `json:"metric,omitempty"`
	MetricField string `json:"metric_field,omitempty"`
	// Field is new and rare mode's value field.
	Field string `json:"field,omitempty"`
	// By are the fields that name an entity.
	By []string `json:"by"`
	// Span, Season and Weeks shape band mode's baseline.
	Span   string `json:"span,omitempty"`
	Season string `json:"season,omitempty"`
	Weeks  int    `json:"weeks,omitempty"`
	// LookbackDays is how far back new and rare mode remember.
	LookbackDays int `json:"lookback_days,omitempty"`
	// Sensitivity names a preset; the fields after it override its
	// values, zero (nil for MinVolume) meaning the preset's.
	Sensitivity string   `json:"sensitivity,omitempty"`
	Threshold   float64  `json:"threshold,omitempty"`
	Factor      float64  `json:"factor,omitempty"`
	Direction   string   `json:"direction,omitempty"`
	MinVolume   *float64 `json:"min_volume,omitempty"`
	Warmup      string   `json:"warmup,omitempty"`
	MaxEntities int      `json:"max_entities,omitempty"`
	Entities    int      `json:"entities,omitempty"`
	// Severity and ThrottleS are the alert's.
	Severity  string `json:"severity"`
	ThrottleS int    `json:"throttle_s"`
	Enabled   bool   `json:"enabled"`
	// Template is the template the rule started from, for the page.
	Template string `json:"template,omitempty"`
	// Suppressed entities never fire; Resets forget an entity's history
	// up to a time.
	Suppressed []Suppression `json:"suppressed,omitempty"`
	Resets     []Reset       `json:"resets,omitempty"`
	CreatedAt  time.Time     `json:"created_at"`
	CreatedBy  string        `json:"created_by,omitempty"`
	UpdatedAt  time.Time     `json:"updated_at"`
	UpdatedBy  string        `json:"updated_by,omitempty"`
	// Status is the engine's: the builds. A change through the API never
	// sets it.
	Status Status `json:"status"`
}

// Suppression keeps an entity from firing, for good or until a time.
type Suppression struct {
	Entity string    `json:"entity"`
	Label  string    `json:"label"`
	Note   string    `json:"note,omitempty"`
	By     string    `json:"by,omitempty"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until,omitzero"`
}

// Active says the suppression holds at t.
func (s Suppression) Active(t time.Time) bool { return s.Until.IsZero() || t.Before(s.Until) }

// Reset forgets an entity's history before At: it warms up again.
type Reset struct {
	Entity string    `json:"entity"`
	Label  string    `json:"label"`
	By     string    `json:"by,omitempty"`
	At     time.Time `json:"at"`
}

// Status is what the engine knows of a rule's baseline.
type Status struct {
	// Build is the build searches read, 0 before the first; Prev the
	// one before it, kept until the next build so a search planned
	// against it still finds it; Next the number the next build takes.
	Build int `json:"build"`
	Prev  int `json:"prev,omitempty"`
	Next  int `json:"next,omitempty"`
	// Shape is the hash of what the build was made from; a rule whose
	// shape changed is built again at once.
	Shape        string    `json:"shape,omitempty"`
	BuiltAt      time.Time `json:"built_at,omitzero"`
	BuiltBy      string    `json:"built_by,omitempty"`
	HistoryStart time.Time `json:"history_start,omitzero"`
	BuildEnd     time.Time `json:"build_end,omitzero"`
	// Rows are the build's rows; Entities the entities it tracks and
	// Seen the ones the search held, of which the busiest are tracked.
	Rows     int64   `json:"rows"`
	Entities int64   `json:"entities"`
	Seen     int64   `json:"seen"`
	Bytes    int64   `json:"bytes,omitempty"`
	TookMS   float64 `json:"took_ms,omitempty"`
	Error    string  `json:"error,omitempty"`
	// ErrorAt is when the last build failed; a failed build is tried
	// again after BuildRetry.
	ErrorAt time.Time `json:"error_at,omitzero"`
	// Builds are the last MaxBuildsKept builds, newest first.
	Builds []BuildRecord `json:"builds,omitempty"`
}

// BuildRecord is one build, done or failed.
type BuildRecord struct {
	Build        int       `json:"build"`
	At           time.Time `json:"at"`
	By           string    `json:"by,omitempty"`
	HistoryStart time.Time `json:"history_start"`
	BuildEnd     time.Time `json:"build_end"`
	Rows         int64     `json:"rows"`
	Entities     int64     `json:"entities"`
	Seen         int64     `json:"seen"`
	TookMS       float64   `json:"took_ms"`
	Error        string    `json:"error,omitempty"`
}

// Capped says the cap left entities out.
func (s Status) Capped() bool { return s.Seen > s.Entities && s.Entities > 0 }

// Errors.
var (
	ErrNotFound = errors.New("no such Unusual activity alert")
	ErrExists   = errors.New("an Unusual activity alert with that id exists")
	ErrConflict = errors.New("the alert changed since it was loaded; reload and try again")
	ErrBusy     = errors.New("a build of this alert is running")
	ErrNoBuild  = errors.New("the baseline is not built yet")
)

// ValidationError is a rule the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,52}$`)
	fieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:@-]{0,63}$`)
)

// ValidID says id is a rule's id.
func ValidID(id string) bool { return idRe.MatchString(id) }

// SearchID is the id of the saved search a rule runs as.
func SearchID(id string) string { return SearchPrefix + id }

// Defaults fills what a new rule leaves out.
func (r *Rule) Defaults() {
	if r.Mode == "" {
		r.Mode = spl.BaselineBand
	}
	if r.Mode == spl.BaselineBand {
		if r.Metric == "" {
			r.Metric = "count"
		}
		if r.Span == "" {
			r.Span = "1h"
		}
		if r.Season == "" {
			r.Season = spl.SeasonAuto
		}
		if r.Weeks == 0 {
			r.Weeks = 4
		}
	} else if r.LookbackDays == 0 {
		r.LookbackDays = 30
	}
	if r.Sensitivity == "" {
		r.Sensitivity = "medium"
	}
	if r.Severity == "" {
		r.Severity = "medium"
	}
}

// Validate normalizes and checks a rule.
func (r *Rule) Validate() error {
	r.Title = strings.TrimSpace(r.Title)
	r.Description = strings.TrimSpace(r.Description)
	r.Query = strings.TrimSpace(r.Query)
	r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	r.Metric = strings.ToLower(strings.TrimSpace(r.Metric))
	r.MetricField = strings.TrimSpace(r.MetricField)
	r.Field = strings.TrimSpace(r.Field)
	r.Sensitivity = strings.ToLower(r.Sensitivity)
	r.Direction = strings.ToLower(r.Direction)
	r.Defaults()
	if r.ID != "" && !idRe.MatchString(r.ID) {
		return invalid("id %q: lower-case letters, digits and dashes, up to 53", r.ID)
	}
	switch {
	case r.Title == "":
		return invalid("a title is required")
	case len(r.Title) > MaxTitle:
		return invalid("the title is longer than %d characters", MaxTitle)
	case len(r.Description) > MaxDescription:
		return invalid("the description is longer than %d characters", MaxDescription)
	case r.Query == "":
		return invalid("what to watch is required: search terms such as index=auth action=failure")
	case len(r.Query) > MaxQuery:
		return invalid("the search is longer than %d characters", MaxQuery)
	}
	if len(r.By) == 0 {
		return invalid("name the field (or up to three) an entity is: user, host, src_ip")
	}
	var by []string
	for _, f := range r.By {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !fieldRe.MatchString(f) {
			return invalid("entity field %q: a field name", f)
		}
		if slices.Contains(by, f) {
			return invalid("the entity field %s is named twice", f)
		}
		by = append(by, f)
	}
	r.By = by
	if len(r.By) == 0 || len(r.By) > spl.MaxBaselineBy {
		return invalid("an entity is one to %d fields", spl.MaxBaselineBy)
	}
	switch r.Mode {
	case spl.BaselineBand:
		fn, ok := spl.BaselineMetrics[r.Metric]
		if !ok {
			return invalid("the metric is count, dc, sum or avg, not %q", r.Metric)
		}
		r.Metric = fn
		if fn == "count" {
			r.MetricField = ""
		} else if !fieldRe.MatchString(r.MetricField) {
			return invalid("%s needs the field it measures", fn)
		}
		r.Field, r.LookbackDays, r.Entities = "", 0, 0
		if _, err := spl.BucketSpan(r.Span); err != nil {
			return invalid("%v", err)
		}
		if r.Weeks < 1 || r.Weeks > spl.MaxBaselineWeeks {
			return invalid("the history is 1 to %d weeks", spl.MaxBaselineWeeks)
		}
	case spl.BaselineNew, spl.BaselineRare:
		if !fieldRe.MatchString(r.Field) {
			return invalid("name the field whose values to watch: country, process, src_ip")
		}
		if slices.Contains(r.By, r.Field) {
			return invalid("%s is the entity and the value; pick another", r.Field)
		}
		if r.LookbackDays < 1 || r.LookbackDays > MaxLookbackDay {
			return invalid("the look-back is 1 to %d days", MaxLookbackDay)
		}
		r.Metric, r.MetricField, r.Span, r.Season, r.Weeks = "", "", "", "", 0
		r.Threshold, r.Factor, r.Direction, r.MinVolume = 0, 0, "", nil
		if r.Mode == spl.BaselineNew {
			r.Entities = 0
		}
	default:
		return invalid("the kind is band, new or rare, not %q", r.Mode)
	}
	if _, ok := spl.PresetOf(r.Sensitivity); !ok {
		return invalid("the sensitivity is low, medium or high, not %q", r.Sensitivity)
	}
	if !slices.Contains(saved.Severities, r.Severity) {
		return invalid("severity %q: one of %s", r.Severity, strings.Join(saved.Severities, ", "))
	}
	if r.ThrottleS < 0 || r.ThrottleS > saved.MaxThrottle {
		return invalid("the hold is 0 to 30 days")
	}
	// The command checks the rest (the sensitivity, the thresholds, the
	// spans) as it parses.
	if _, err := spl.Parse(r.SummaryQuery()); err != nil {
		return invalid("%v", err)
	}
	if _, err := spl.Parse(r.PreviewQuery("", 0, nil)); err != nil {
		return invalid("%v", err)
	}
	return nil
}

func fnum(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }

// shape is the command's shape: the mode, the metric or field, the
// entity and the buckets.
func (r *Rule) shape() string {
	by := " by " + strings.Join(quoteFields(r.By), ", ")
	if r.Mode != spl.BaselineBand {
		return r.Mode + " " + quoteField(r.Field) + by
	}
	m := r.Metric
	if r.MetricField != "" {
		m += "(" + quoteField(r.MetricField) + ")"
	}
	return m + by + " span=" + r.Span + " season=" + r.Season + " weeks=" + strconv.Itoa(r.Weeks)
}

// thresholds are the rule's sensitivity and the options over it.
func (r *Rule) thresholds() string {
	parts := []string{"sensitivity=" + r.Sensitivity}
	if r.Threshold > 0 {
		parts = append(parts, "threshold="+fnum(r.Threshold))
	}
	if r.Factor > 0 {
		parts = append(parts, "factor="+fnum(r.Factor))
	}
	if r.Direction != "" && r.Direction != "both" {
		parts = append(parts, "direction="+r.Direction)
	}
	if r.MinVolume != nil {
		parts = append(parts, "min_volume="+fnum(*r.MinVolume))
	}
	if r.Warmup != "" {
		parts = append(parts, "warmup="+r.Warmup)
	}
	if r.Entities > 0 {
		parts = append(parts, "entities="+strconv.Itoa(r.Entities))
	}
	return strings.Join(parts, " ")
}

func quoteField(f string) string {
	if regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(f) {
		return f
	}
	return strconv.Quote(f)
}

func quoteFields(fs []string) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = quoteField(f)
	}
	return out
}

// Settings are the rule's thresholds resolved against its preset.
func (r *Rule) Settings() spl.BaselineSettings {
	c := r.Cmd()
	return c.Settings()
}

// Cmd is the rule's command with its thresholds, as the parser reads it.
func (r *Rule) Cmd() *spl.BaselineCmd {
	c := &spl.BaselineCmd{Mode: r.Mode, Agg: spl.Agg{Func: r.Metric, Field: r.MetricField}, Field: r.Field, By: slices.Clone(r.By), Span: r.Span, Season: r.Season, Weeks: r.Weeks,
		Sensitivity: r.Sensitivity, Threshold: r.Threshold, Factor: r.Factor, Direction: r.Direction, Warmup: r.Warmup, MaxEntities: r.MaxEntities, Entities: r.Entities}
	if r.MinVolume != nil {
		c.MinVolume, c.HasVolume = *r.MinVolume, true
	}
	return c
}

// MaxTracked is how many entities the rule tracks.
func (r *Rule) MaxTracked() int { return r.Settings().MaxEntities }

// resetClause is the search that leaves out each reset entity's events
// before its reset.
func (r *Rule) resetClause() string {
	var parts []string
	for _, rs := range r.Resets {
		vals := strings.Split(rs.Entity, chsql.BaselineEntitySep)
		if len(vals) != len(r.By) {
			continue
		}
		var conds []string
		for i, f := range r.By {
			conds = append(conds, quoteEvalField(f)+"=="+strconv.Quote(vals[i]))
		}
		conds = append(conds, fmt.Sprintf("_time<%d", rs.At.Unix()))
		parts = append(parts, "("+strings.Join(conds, " AND ")+")")
	}
	if len(parts) == 0 {
		return ""
	}
	return " | where NOT (" + strings.Join(parts, " OR ") + ")"
}

func quoteEvalField(f string) string {
	if regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(f) {
		return f
	}
	// SPL text, not SQL: Validate holds every entity field to fieldRe, which has no quote.
	// nosemgrep: logline-sql-hand-quoted
	return "'" + strings.ReplaceAll(f, "'", "\\'") + "'"
}

// SummaryQuery is the search a build runs: what the baseline keeps per
// entity, over the history before the build's end.
func (r *Rule) SummaryQuery() string {
	return r.Query + r.resetClause() + " | baseline " + r.shape() + " max_entities=" + strconv.Itoa(r.MaxTracked()) + " summary=true"
}

// AlertQuery is the search the alert runs: the last buckets (or values)
// against the kept baseline.
func (r *Rule) AlertQuery() string {
	q := r.Query + " | baseline model=" + r.ID + " only=true"
	if r.Mode != spl.BaselineBand {
		q += " recent=1h"
	}
	return q
}

// PreviewQuery is what the page's chart and backtest run: the
// baseline learned from the search's own range with the rule's
// thresholds, warming up for warmup (empty: the rule's own); with
// entity, narrowed to that entity's events; with recent, the unusual
// rows kept to the last part of the range; extra options after.
func (r *Rule) PreviewQuery(entity string, recent time.Duration, extra []string) string {
	q := r.Query
	if entity != "" {
		vals := strings.Split(entity, chsql.BaselineEntitySep)
		if len(vals) == len(r.By) {
			var conds []string
			for i, f := range r.By {
				conds = append(conds, quoteEvalField(f)+"=="+strconv.Quote(vals[i]))
			}
			q += " | where " + strings.Join(conds, " AND ")
		}
	}
	q += " | baseline " + r.shape() + " " + r.thresholds()
	if r.MaxEntities > 0 {
		q += " max_entities=" + strconv.Itoa(r.MaxEntities)
	}
	if recent > 0 {
		q += " recent=" + spanText(recent)
	}
	if len(extra) > 0 {
		q += " " + strings.Join(extra, " ")
	}
	return q
}

func spanText(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	case d%time.Hour == 0:
		return strconv.Itoa(int(d/time.Hour)) + "h"
	case d%time.Minute == 0:
		return strconv.Itoa(int(d/time.Minute)) + "m"
	}
	return strconv.Itoa(int(d/time.Second)) + "s"
}

// History is the build's history window ending at end.
func (r *Rule) History(end time.Time) time.Time {
	if r.Mode == spl.BaselineBand {
		return end.Add(-time.Duration(r.Weeks) * 7 * 24 * time.Hour)
	}
	return end.Add(-time.Duration(r.LookbackDays) * 24 * time.Hour)
}

// BuildEvery is how often the baseline is built again: a band's day by
// day (its seasons gain a bucket a day at most), the remembered values
// every six hours, which the alert's range must reach back past.
func (r *Rule) BuildEvery() time.Duration {
	if r.Mode == spl.BaselineBand {
		return 24 * time.Hour
	}
	return 6 * time.Hour
}

// BuildRetry is how long a failed build waits before it is tried again.
const BuildRetry = 15 * time.Minute

// Schedule is when the alert runs and the range it reads (D336-5): a
// few minutes after each bucket ends, over the bucket(s) that ended; new
// and rare values every hour over the hours since the build, of which
// the last is reported.
func (r *Rule) Schedule() (cron, earliest, latest string) {
	if r.Mode != spl.BaselineBand {
		return "5 * * * *", "-8h@h", "@h"
	}
	d, _ := spl.BucketSpan(r.Span) // cannot fail: Validate checked it
	switch {
	case d >= 24*time.Hour:
		return "10 0 * * *", "-1d@d", "@d"
	case d > time.Hour:
		h := int(d / time.Hour)
		return fmt.Sprintf("5 */%d * * *", h), fmt.Sprintf("-%dh@h", h), "@h"
	}
	return "5 * * * *", "-1h@h", "@h"
}

// ShapeHash is the hash of what a build is made from: a change to it
// builds the baseline again.
func (r *Rule) ShapeHash() string {
	b, _ := json.Marshal([]any{r.Query, r.Mode, r.Metric, r.MetricField, r.Field, r.By, r.Span, r.Season, r.Weeks, r.LookbackDays, r.MaxTracked(), r.resetClause()}) // cannot fail: strings and numbers
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// GroupFields are the fields a firing groups and holds by: the entity,
// and the value for new and rare.
func (r *Rule) GroupFields() []string {
	out := slices.Clone(r.By)
	if r.Mode != spl.BaselineBand {
		out = append(out, r.Field)
	}
	return out
}

// Label is an entity key as text: one value, or field=value pairs.
func Label(by []string, key string) string {
	vals := strings.Split(key, chsql.BaselineEntitySep)
	if len(by) <= 1 || len(vals) != len(by) {
		return strings.Join(vals, " ")
	}
	parts := make([]string, len(by))
	for i, f := range by {
		parts[i] = f + "=" + vals[i]
	}
	return strings.Join(parts, " ")
}

// Key is the entity key of the fields' values, as the tables keep it.
func Key(vals []string) string { return strings.Join(vals, chsql.BaselineEntitySep) }

// Search is the saved search the rule runs as, over the stored one when
// there is one: the actions added on the Saved searches page stay; the
// rest is the rule's.
func (r *Rule) Search(stored *saved.Search) saved.Search {
	sv := saved.Search{ID: SearchID(r.ID), Owner: r.Owner, Shared: true}
	actions := []saved.Action{{Type: saved.ActionIndex}}
	if stored != nil {
		sv = *stored
		if stored.Alert != nil && len(stored.Alert.Actions) > 0 {
			actions = stored.Alert.Actions
		}
	}
	sv.Title = r.Title
	desc := r.Description
	if desc == "" {
		desc = "Unusual activity: " + r.Describe()
	}
	if len(desc) > saved.MaxDescription {
		desc = desc[:saved.MaxDescription]
	}
	sv.Description = desc
	sv.Tags = []string{"unusual-activity"}
	cron, earliest, latest := r.Schedule()
	sv.Query, sv.Earliest, sv.Latest, sv.Health = r.AlertQuery(), earliest, latest, ""
	sv.Schedule = &saved.Schedule{Cron: cron, Enabled: r.Enabled && r.Status.Build > 0}
	group := r.GroupFields()
	if len(group) > saved.MaxThrottleFields {
		group = group[:saved.MaxThrottleFields]
	}
	sv.Alert = &saved.Alert{Condition: saved.CondResults, Severity: r.Severity, ThrottleS: r.ThrottleS, ThrottleFields: slices.Clone(group), Actions: actions,
		Inbox: &saved.InboxOptions{GroupBy: slices.Clone(group)}}
	if stored != nil && stored.Alert != nil && stored.Alert.Inbox != nil && stored.Alert.Inbox.Off {
		sv.Alert.Inbox = &saved.InboxOptions{Off: true}
	}
	sv.Baseline = r.ID
	sv.Detection, sv.Attack = "", nil
	return sv
}

// Describe says in words what the rule watches.
func (r *Rule) Describe() string {
	ent := strings.Join(r.By, " and ")
	switch r.Mode {
	case spl.BaselineNew:
		return fmt.Sprintf("a %s a %s has not had in %d days", r.Field, ent, r.LookbackDays)
	case spl.BaselineRare:
		return fmt.Sprintf("a %s few %s values have (%d days)", r.Field, ent, r.LookbackDays)
	}
	m := r.Metric
	if r.MetricField != "" {
		m += "(" + r.MetricField + ")"
	}
	dir := "a spike or drop"
	switch r.Direction {
	case "up":
		dir = "a spike"
	case "down":
		dir = "a drop"
	}
	return fmt.Sprintf("%s in %s per %s and %s, against the last %d weeks", dir, m, ent, r.Span, r.Weeks)
}

// Def is what the compiler reads for `baseline model=`: the rule's shape
// and thresholds, the build, and the entities suppressed, or reset since
// the build, at t.
func (r *Rule) Def(t time.Time) *chsql.BaselineDef {
	c := r.Cmd()
	def := &chsql.BaselineDef{Rule: r.ID, Build: r.Status.Build, Model: ModelTable, Values: ValuesTable, Mode: r.Mode, Agg: c.Agg, Field: r.Field, By: slices.Clone(r.By),
		Span: r.Span, Season: r.Season, BuildEnd: r.Status.BuildEnd, HistoryStart: r.Status.HistoryStart,
		Thresholds: spl.BaselineCmd{Sensitivity: c.Sensitivity, Threshold: c.Threshold, Factor: c.Factor, Direction: c.Direction, MinVolume: c.MinVolume, HasVolume: c.HasVolume, Warmup: c.Warmup, Entities: c.Entities}}
	for _, s := range r.Suppressed {
		if s.Active(t) {
			def.Suppressed = append(def.Suppressed, s.Entity)
		}
	}
	for _, rs := range r.Resets {
		if rs.At.After(r.Status.BuildEnd) {
			def.Reset = append(def.Reset, rs.Entity)
		}
	}
	return def
}
