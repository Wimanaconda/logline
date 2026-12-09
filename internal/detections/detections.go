// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package detections keeps the Sigma rules imported on the Detections
// page (docs/DETECTIONS.md): each rule's text as imported, its settings
// (schedule, severity, throttle, index scope, field renames), the
// operator's notes, and whether it is enabled. An enabled rule runs as a
// saved search with an alert, which the server keeps in step with it;
// this package says what that saved search is. The logsource table's
// own rows are kept here too. Each rule is a document of its own in the
// state store, detections/<id>.json, so a change writes one rule.
package detections

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sigma"
	"github.com/Wimanaconda/logline/internal/state"
)

// The documents.
const (
	Prefix     = "detections/"
	MappingDoc = "detections-mapping.json"
)

// Limits.
const (
	MaxRules     = 3000
	MaxRuleBytes = 64 << 10
	MaxNotes     = 4000
	// SearchPrefix starts the id of the saved search an enabled rule
	// runs as.
	SearchPrefix = "sigma-"
)

// Everies are the schedules a rule may run on, in minutes; each run
// reads the minutes since the last one, a minute behind now so events
// that arrive late are still in.
var Everies = []int{5, 10, 15, 30, 60, 240, 1440}

// Defaults: every 15 minutes, held for an hour per host once it fired.
const (
	DefaultEvery    = 15
	DefaultThrottle = 3600
)

// DefaultThrottleFields is what a fired rule is held per by default.
var DefaultThrottleFields = []string{"host"}

// Detection is one imported rule.
type Detection struct {
	ID string `json:"id"`
	// Kind is "" for a Sigma rule and a built-in's kind for a built-in
	// detection (Builtin), whose search the engine writes.
	Kind string `json:"kind,omitempty"`
	// The rule's own words, kept from the text so the list needs no
	// parse: its Sigma id, title, level, status, description, author,
	// tags (the ATT&CK ones apart), logsource, false positives and
	// references.
	RuleID string `json:"rule_id,omitempty"`
	// Name is the rule's Sigma name, by which (or by its Sigma id) a
	// correlation rule names it.
	Name           string          `json:"name,omitempty"`
	Title          string          `json:"title"`
	Level          string          `json:"level,omitempty"`
	Status         string          `json:"status,omitempty"`
	Description    string          `json:"description,omitempty"`
	Author         string          `json:"author,omitempty"`
	Tags           []string        `json:"tags,omitempty"`
	Attack         []string        `json:"attack,omitempty"`
	Logsource      sigma.Logsource `json:"logsource"`
	FalsePositives []string        `json:"falsepositives,omitempty"`
	References     []string        `json:"references,omitempty"`
	// Correlation is a correlation rule's section: the rules it names,
	// its type, window, threshold and grouping (docs/DETECTIONS.md,
	// "Correlation rules"); nil for a rule with a detection.
	Correlation *sigma.Correlation `json:"correlation,omitempty"`
	// YAML is the rule as imported.
	YAML string `json:"yaml,omitempty"`
	// Source says where it came from: "file <name>", "pasted", "url
	// <url>", "app <name>".
	Source string `json:"source,omitempty"`
	// App is the app that installed it, when one did.
	App      string   `json:"app,omitempty"`
	Enabled  bool     `json:"enabled"`
	Settings Settings `json:"settings"`
	// Notes are the operator's, on false positives seen and tuning done.
	Notes string `json:"notes,omitempty"`
	// Actions are the rule's chat and paging actions (D333-5): set in
	// its panel, they replace those of its saved search; a rule that
	// has none yet gets them when it is first turned on.
	Actions   []saved.Action `json:"actions,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	CreatedBy string         `json:"created_by,omitempty"`
	// UpdatedAt doubles as the version, as on a saved search.
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Settings are the operator's choices for one rule; an unset one is the
// default.
type Settings struct {
	// Every is the schedule in minutes, one of Everies; 0 is 15.
	Every int `json:"every,omitempty"`
	// Severity of the alert; "" is the one the rule's level maps to.
	Severity string `json:"severity,omitempty"`
	// ThrottleS holds the alert after it fired; nil is an hour.
	ThrottleS *int `json:"throttle_s,omitempty"`
	// ThrottleFields holds it per value of these fields; nil is host,
	// an empty list is the rule as a whole.
	ThrottleFields *[]string `json:"throttle_fields,omitempty"`
	// Index is the index scope: names or patterns separated by commas;
	// "" is every ordinary index.
	Index string `json:"index,omitempty"`
	// Fields renames the rule's field names for this rule alone, over
	// the logsource table's renames.
	Fields map[string]string `json:"fields,omitempty"`
	// InboxGroupBy names the fields the rule's firings group by in the
	// alert inbox (docs/INBOX.md); nil is the CIM defaults, an empty
	// list one item for the rule.
	InboxGroupBy *[]string `json:"inbox_group_by,omitempty"`
}

// Effective is a rule's settings with the defaults filled in, and the
// schedule as a cron and a time range.
type Effective struct {
	Every          int               `json:"every"`
	Cron           string            `json:"cron"`
	Earliest       string            `json:"earliest"`
	Latest         string            `json:"latest"`
	Severity       string            `json:"severity"`
	ThrottleS      int               `json:"throttle_s"`
	ThrottleFields []string          `json:"throttle_fields"`
	Index          string            `json:"index"`
	Fields         map[string]string `json:"fields"`
	// InboxGroupBy is nil for the CIM defaults.
	InboxGroupBy []string `json:"inbox_group_by"`
}

// Effective fills in the defaults.
func (d *Detection) Effective() Effective {
	s := d.Settings
	e := Effective{Every: s.Every, Severity: s.Severity, Index: s.Index, Fields: s.Fields}
	b, builtin := BuiltinOf(d.ID)
	if e.Every == 0 {
		e.Every = DefaultEvery
		if builtin && b.Every > 0 {
			e.Every = b.Every
		}
	}
	e.Cron = cronFor(e.Every)
	e.Earliest = fmt.Sprintf("-%dm@m", e.Every+1)
	e.Latest = "-1m@m"
	corr := d.Correlation
	if corr != nil {
		// A correlation reads its window again before the minutes it
		// reports, so a window that began in the last run's minutes is
		// whole (D382-1).
		e.Earliest = fmt.Sprintf("-%dm@m", e.Every+1+(corr.Seconds+59)/60)
	}
	if e.Severity == "" {
		e.Severity = sigma.Severity(d.Level)
	}
	e.ThrottleS = DefaultThrottle
	if s.ThrottleS != nil {
		e.ThrottleS = *s.ThrottleS
	}
	e.ThrottleFields = DefaultThrottleFields
	if builtin && b.ThrottleFields != nil {
		e.ThrottleFields = slices.Clone(b.ThrottleFields)
	}
	if corr != nil {
		// A correlation is held per its own group (none: as a whole).
		e.ThrottleFields = slices.Clone(corr.GroupBy)
	}
	if s.ThrottleFields != nil {
		e.ThrottleFields = *s.ThrottleFields
	}
	if e.ThrottleFields == nil {
		e.ThrottleFields = []string{}
	}
	if e.Fields == nil {
		e.Fields = map[string]string{}
	}
	switch {
	case s.InboxGroupBy != nil:
		e.InboxGroupBy = slices.Clone(*s.InboxGroupBy)
	case corr != nil:
		// Its firings group in the inbox by its own group too.
		e.InboxGroupBy = slices.Clone(corr.GroupBy)
		if len(e.InboxGroupBy) > saved.MaxInboxFields {
			e.InboxGroupBy = e.InboxGroupBy[:saved.MaxInboxFields]
		}
	}
	if (s.InboxGroupBy != nil || corr != nil) && e.InboxGroupBy == nil {
		e.InboxGroupBy = []string{}
	}
	return e
}

func cronFor(every int) string {
	switch {
	case every < 60:
		return fmt.Sprintf("*/%d * * * *", every)
	case every == 60:
		return "0 * * * *"
	case every < 1440:
		return fmt.Sprintf("0 */%d * * *", every/60)
	}
	return "0 0 * * *"
}

var throttleFieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:@-]{0,63}$`)

// Check validates settings.
func (s *Settings) Check() error {
	if s.Every != 0 && !slices.Contains(Everies, s.Every) {
		return invalid("the schedule is every 5, 10, 15, 30 or 60 minutes, 4 hours or a day")
	}
	s.Severity = strings.ToLower(strings.TrimSpace(s.Severity))
	if s.Severity != "" && !slices.Contains(saved.Severities, s.Severity) {
		return invalid("severity %q: one of %s", s.Severity, strings.Join(saved.Severities, ", "))
	}
	if s.ThrottleS != nil && (*s.ThrottleS < 0 || *s.ThrottleS > saved.MaxThrottle) {
		return invalid("the throttle is 0 to %d seconds", saved.MaxThrottle)
	}
	if s.ThrottleFields != nil {
		var keep []string
		for _, f := range *s.ThrottleFields {
			f = strings.TrimSpace(f)
			if f == "" || slices.Contains(keep, f) {
				continue
			}
			if !throttleFieldRe.MatchString(f) {
				return invalid("throttle field %q: not a field name", f)
			}
			keep = append(keep, f)
		}
		if len(keep) > saved.MaxThrottleFields {
			return invalid("at most %d throttle fields", saved.MaxThrottleFields)
		}
		if keep == nil {
			keep = []string{}
		}
		s.ThrottleFields = &keep
	}
	if s.InboxGroupBy != nil {
		var keep []string
		for _, f := range *s.InboxGroupBy {
			f = strings.TrimSpace(f)
			if f == "" || slices.Contains(keep, f) {
				continue
			}
			if !throttleFieldRe.MatchString(f) {
				return invalid("inbox group field %q: not a field name", f)
			}
			keep = append(keep, f)
		}
		if len(keep) > saved.MaxInboxFields {
			return invalid("at most %d inbox group fields", saved.MaxInboxFields)
		}
		if keep == nil {
			keep = []string{}
		}
		s.InboxGroupBy = &keep
	}
	s.Index = strings.TrimSpace(s.Index)
	if _, err := sigma.IndexClause(s.Index); err != nil {
		return invalid("%v", err)
	}
	if len(s.Fields) > 100 {
		return invalid("at most 100 field renames on one rule")
	}
	for k, v := range s.Fields {
		if strings.TrimSpace(v) == "" {
			delete(s.Fields, k)
			continue
		}
		if !sigma.FieldNameRe.MatchString(k) || !sigma.FieldNameRe.MatchString(v) {
			return invalid("field %q to %q: a field name is letters, digits and _ . : @ -", k, v)
		}
	}
	if len(s.Fields) == 0 {
		s.Fields = nil
	}
	return nil
}

// ---- built-in detections ----------------------------------------------------------

// Builtin is a detection the engine provides rather than a Sigma rule
// (the threat intelligence match, docs/INTEL.md): it is on the page from
// the start, off; it is turned on, tuned, given actions and turned off
// like any rule, but not replaced or deleted; Query writes its search.
type Builtin struct {
	ID          string
	Kind        string
	Title       string
	Description string
	Level       string
	Tags        []string
	// SearchID is the saved search it runs as.
	SearchID string
	// Every and ThrottleFields are its defaults, over the rules'.
	Every          int
	ThrottleFields []string
	// Query is its search with its settings, or why it cannot run.
	Query func(Detection) (query string, problems []string)
}

var (
	builtinMu sync.RWMutex
	builtins  = map[string]Builtin{}
)

// RegisterBuiltin makes a built-in detection known; the engine
// registers its own at start.
func RegisterBuiltin(b Builtin) {
	builtinMu.Lock()
	defer builtinMu.Unlock()
	builtins[b.ID] = b
}

// BuiltinOf is the built-in detection with an id.
func BuiltinOf(id string) (Builtin, bool) {
	builtinMu.RLock()
	defer builtinMu.RUnlock()
	b, ok := builtins[id]
	return b, ok
}

// IsBuiltin says a detection is a built-in one.
func (d *Detection) IsBuiltin() bool { return d.Kind != "" }

// EnsureBuiltins puts each registered built-in detection on the page,
// off, when it is not there yet; one that is keeps its settings and
// state and takes the built-in's title and description.
func (s *Store) EnsureBuiltins(by string) error {
	builtinMu.RLock()
	list := make([]Builtin, 0, len(builtins))
	for _, b := range builtins {
		list = append(list, b)
	}
	builtinMu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range list {
		var d Detection
		ver, err := state.ReadJSON(s.st, docName(b.ID), &d)
		if err != nil {
			return err
		}
		if d.ID != "" {
			if d.Title == b.Title && d.Description == b.Description && d.Kind == b.Kind && d.Level == b.Level {
				continue
			}
			d.Title, d.Description, d.Kind, d.Level, d.Tags = b.Title, b.Description, b.Kind, b.Level, slices.Clone(b.Tags)
			if _, err := state.WriteJSON(s.st, docName(b.ID), d, ver); err != nil && !errors.Is(err, state.ErrConflict) {
				return err
			}
			continue
		}
		now := s.now()
		d = Detection{ID: b.ID, Kind: b.Kind, Title: b.Title, Description: b.Description, Level: b.Level, Tags: slices.Clone(b.Tags),
			Source: "built in", CreatedAt: now, CreatedBy: by, UpdatedAt: now, UpdatedBy: by}
		if _, err := state.WriteJSON(s.st, docName(b.ID), d, state.Absent); err != nil && !errors.Is(err, state.ErrConflict) {
			return err
		}
	}
	return nil
}

// ResyncOne puts one detection's saved search in step with it, as after
// what its search is made from changed; an enabled detection that no
// longer converts is turned off and the reason returned.
func (s *Store) ResyncOne(id, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.get(id)
	if err != nil {
		return err
	}
	t, err := s.Table()
	if err != nil {
		return err
	}
	res, err := s.convert(d, t)
	if err != nil {
		return err
	}
	if d.Enabled && len(res.Problems) > 0 {
		d.Enabled = false
		d.UpdatedAt, d.UpdatedBy = s.now(), by
		if err := s.put(d); err != nil {
			return err
		}
		if err := s.sync(d, res, by); err != nil {
			return err
		}
		return &RefusedError{Title: d.Title, Problems: res.Problems}
	}
	return s.sync(d, res, by)
}

// convert converts a detection, reading the others when it is a
// correlation rule that names them.
func (s *Store) convert(d Detection, t sigma.Table) (sigma.Result, error) {
	var all []Detection
	if d.Correlation != nil {
		var err error
		if all, err = s.list(); err != nil {
			return sigma.Result{}, err
		}
	}
	return Convert(d, t, all), nil
}

// resyncDependents puts the correlation rules that name any of changed
// in step with them, as resync does: one that is on and no longer
// converts is turned off, and its title returned.
func (s *Store) resyncDependents(changed []Detection, by string) ([]string, error) {
	if len(changed) == 0 {
		return nil, nil
	}
	all, err := s.list()
	if err != nil {
		return nil, err
	}
	t, err := s.Table()
	if err != nil {
		return nil, err
	}
	var disabled []string
	for _, c := range all {
		if c.Correlation == nil || !slices.ContainsFunc(changed, func(d Detection) bool { return c.Names(d) }) {
			continue
		}
		res := Convert(c, t, all)
		if c.Enabled && len(res.Problems) > 0 {
			c.Enabled = false
			c.UpdatedAt, c.UpdatedBy = s.now(), by
			if err := s.put(c); err != nil {
				return disabled, err
			}
			disabled = append(disabled, c.Title)
		}
		if err := s.sync(c, res, by); err != nil {
			return disabled, fmt.Errorf("%s: %w", c.ID, err)
		}
	}
	return disabled, nil
}

// Errors.
var (
	ErrNotFound = errors.New("no such detection")
	ErrConflict = errors.New("the detection changed since it was loaded; reload and try again")
)

// ValidationError is a change the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Store keeps the detections and the logsource table's own rows, and
// the saved searches the enabled ones run as.
type Store struct {
	st    state.Store
	saved *saved.Store
	mu    sync.Mutex
	Now   func() time.Time
}

// Open opens the store on the state documents; sv is the saved searches
// the enabled rules run as (nil for a reader that changes nothing).
func Open(st state.Store, sv *saved.Store) *Store { return &Store{st: st, saved: sv, Now: time.Now} }

func (s *Store) now() time.Time { return s.Now().UTC().Truncate(time.Millisecond) }

// State is the state store the detections are kept in.
func (s *Store) State() state.Store { return s.st }

func docName(id string) string { return Prefix + id + ".json" }

// List is every detection, by title.
func (s *Store) List() ([]Detection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list()
}

func (s *Store) list() ([]Detection, error) {
	names, err := s.st.List(Prefix)
	if err != nil {
		return nil, err
	}
	out := make([]Detection, 0, len(names))
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		var d Detection
		if err := state.Get(s.st, n, &d); err != nil {
			if errors.Is(err, state.ErrNotFound) {
				continue // removed between the list and the read
			}
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if d.ID == "" {
			continue
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Title, out[j].Title) {
			return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Get is one detection.
func (s *Store) Get(id string) (Detection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(id)
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,56}$`)

func (s *Store) get(id string) (Detection, error) {
	if !idRe.MatchString(id) {
		return Detection{}, ErrNotFound
	}
	var d Detection
	_, err := state.ReadJSON(s.st, docName(id), &d)
	if err != nil {
		return Detection{}, err
	}
	if d.ID == "" {
		return Detection{}, ErrNotFound
	}
	return d, nil
}

func (s *Store) put(d Detection) error {
	return state.Put(s.st, docName(d.ID), d)
}

// Rule is a rule to import: its text and where it came from.
type Rule struct {
	YAML   string `json:"yaml"`
	Source string `json:"source,omitempty"`
}

// Imported says what an import did with one rule.
type Imported struct {
	ID      string `json:"id,omitempty"`
	Title   string `json:"title,omitempty"`
	Action  string `json:"action"` // created, replaced, unchanged, failed
	Error   string `json:"error,omitempty"`
	Enabled bool   `json:"enabled"`
}

// Parse reads one rule's text: exactly one document that is a rule.
func Parse(text string) (*sigma.Rule, string, error) {
	if len(text) > MaxRuleBytes {
		return nil, "", fmt.Errorf("the rule is larger than %d KiB", MaxRuleBytes>>10)
	}
	docs := sigma.ReadFile(text)
	if len(docs) != 1 {
		return nil, "", fmt.Errorf("one rule at a time: this text holds %d documents", len(docs))
	}
	if docs[0].Err != "" {
		return nil, "", errors.New(docs[0].Err)
	}
	return docs[0].Rule, docs[0].Text, nil
}

// Find is the detection that already holds a rule: the one with its
// Sigma id, or without an id the one with its title.
func Find(all []Detection, r *sigma.Rule) (Detection, bool) {
	for _, d := range all {
		if d.IsBuiltin() {
			continue
		}
		if r.ID != "" && d.RuleID == r.ID {
			return d, true
		}
	}
	if r.ID == "" {
		for _, d := range all {
			if !d.IsBuiltin() && d.RuleID == "" && strings.EqualFold(d.Title, r.Title) {
				return d, true
			}
		}
	}
	return Detection{}, false
}

func fill(d *Detection, r *sigma.Rule, text string) {
	d.RuleID, d.Title, d.Level, d.Status, d.Description, d.Author = r.ID, r.Title, r.Level, r.Status, r.Description, r.Author
	d.Tags, d.Attack, d.Logsource, d.FalsePositives, d.References = r.Tags, r.Attack(), r.Logsource, r.FalsePositives, r.References
	d.Name, d.Correlation = r.Name, r.Correlation
	d.YAML = text
}

// Import stores rules: a rule already here (by its Sigma id, or by its
// title when it has none) takes the new text and keeps its settings,
// notes and state; a new one starts disabled with the defaults.
func (s *Store) Import(rules []Rule, by, app string) ([]Imported, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.list()
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for _, d := range all {
		taken[d.ID] = true
	}
	var changed []Detection
	out := make([]Imported, 0, len(rules))
	for _, in := range rules {
		r, text, err := Parse(in.YAML)
		if err != nil {
			out = append(out, Imported{Action: "failed", Error: err.Error()})
			continue
		}
		now := s.now()
		if d, ok := Find(all, r); ok {
			if d.YAML == text {
				out = append(out, Imported{ID: d.ID, Title: d.Title, Action: "unchanged", Enabled: d.Enabled})
				continue
			}
			fill(&d, r, text)
			d.Source, d.UpdatedAt, d.UpdatedBy = clip(in.Source, 300), now, by
			if app != "" {
				d.App = app
			}
			note := ""
			all = replaced(all, d)
			if d.Enabled {
				t, err := s.Table()
				if err != nil {
					return out, err
				}
				res := Convert(d, t, all)
				if len(res.Problems) > 0 {
					d.Enabled = false
					note = "disabled: the new text does not convert: " + strings.Join(res.Problems, "; ")
					all = replaced(all, d)
				}
				if err := s.put(d); err != nil {
					return out, err
				}
				if err := s.sync(d, res, by); err != nil {
					return out, err
				}
			} else if err := s.put(d); err != nil {
				return out, err
			}
			changed = append(changed, d)
			if note != "" {
				out = append(out, Imported{ID: d.ID, Title: d.Title, Action: "replaced", Error: note})
				continue
			}
			out = append(out, Imported{ID: d.ID, Title: d.Title, Action: "replaced", Enabled: d.Enabled})
			continue
		}
		if len(all) >= MaxRules {
			out = append(out, Imported{Title: r.Title, Action: "failed", Error: fmt.Sprintf("this engine holds at most %d detections", MaxRules)})
			continue
		}
		d := Detection{ID: newID(r.Title, taken), Source: clip(in.Source, 300), App: app, CreatedAt: now, CreatedBy: by, UpdatedAt: now, UpdatedBy: by}
		fill(&d, r, text)
		if err := s.put(d); err != nil {
			return out, err
		}
		taken[d.ID] = true
		all = append(all, d)
		changed = append(changed, d)
		out = append(out, Imported{ID: d.ID, Title: d.Title, Action: "created"})
	}
	// The correlation rules that name what changed take its new search.
	off, err := s.resyncDependents(changed, by)
	for _, title := range off {
		out = append(out, Imported{Title: title, Action: "disabled", Error: "turned off: a rule this correlation names changed, and it no longer converts"})
	}
	return out, err
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// newID is a free id made from a title, short enough that the saved
// search's id (sigma-<id>) stays within a saved search's 63.
func newID(title string, taken map[string]bool) string {
	base := saved.Slug(title)
	if len(base) > 50 {
		base = strings.TrimRight(base[:50], "-")
	}
	id := base
	for n := 2; taken[id]; n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

// Change is what an edit may change.
type Change struct {
	Settings *Settings `json:"settings,omitempty"`
	Notes    *string   `json:"notes,omitempty"`
	Enabled  *bool     `json:"enabled,omitempty"`
	// YAML replaces the rule's text; it must stay the same rule.
	YAML *string `json:"yaml,omitempty"`
	// Actions replaces the rule's chat and paging actions.
	Actions *[]saved.Action `json:"actions,omitempty"`
	// UpdatedAt is the version the change was made on; zero skips the
	// check.
	UpdatedAt time.Time `json:"updated_at"`
}

// Update applies a change.
func (s *Store) Update(id string, c Change, by string) (Detection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.get(id)
	if err != nil {
		return Detection{}, err
	}
	if !c.UpdatedAt.IsZero() && !c.UpdatedAt.Equal(d.UpdatedAt) {
		return Detection{}, ErrConflict
	}
	if c.Settings != nil {
		st := *c.Settings
		if err := st.Check(); err != nil {
			return Detection{}, err
		}
		d.Settings = st
	}
	if c.Notes != nil {
		n := strings.TrimSpace(*c.Notes)
		if len(n) > MaxNotes {
			return Detection{}, invalid("the notes are longer than %d characters", MaxNotes)
		}
		d.Notes = n
	}
	if c.YAML != nil && d.IsBuiltin() {
		return Detection{}, invalid("%s is built in; its search comes from its settings", d.Title)
	}
	if c.YAML != nil {
		r, text, err := Parse(*c.YAML)
		if err != nil {
			return Detection{}, invalid("%v", err)
		}
		fill(&d, r, text)
	}
	if c.Enabled != nil {
		d.Enabled = *c.Enabled
	}
	if c.Actions != nil {
		acts, err := saved.ValidateActions(*c.Actions)
		if err != nil {
			return Detection{}, invalid("%v", err)
		}
		for _, a := range acts {
			if !saved.DestinationAction(a.Type) {
				return Detection{}, invalid("a rule's panel sets its chat and paging actions; a %s action is set on its saved search's page", a.Type)
			}
		}
		d.Actions = acts
		if len(d.Actions) == 0 {
			d.Actions = nil
		}
	}
	t, err := s.Table()
	if err != nil {
		return Detection{}, err
	}
	all, err := s.list()
	if err != nil {
		return Detection{}, err
	}
	old := slices.IndexFunc(all, func(x Detection) bool { return x.ID == d.ID })
	before := all[max(old, 0)]
	all = replaced(all, d)
	res := Convert(d, t, all)
	if d.Enabled && len(res.Problems) > 0 {
		return Detection{}, &RefusedError{Title: d.Title, Problems: res.Problems}
	}
	// A change that would leave a correlation rule that is on unable
	// to run is refused, as a logsource row's is.
	var broken []string
	for _, x := range all {
		if x.Enabled && (x.Names(d) || (old >= 0 && x.Names(before))) {
			if r := Convert(x, t, all); len(r.Problems) > 0 {
				broken = append(broken, x.Title+" ("+r.Problems[0]+")")
			}
		}
	}
	if len(broken) > 0 {
		return Detection{}, invalid("with this change these correlation rules that are on would not run: %s; change them or turn them off first", strings.Join(broken, "; "))
	}
	d.UpdatedAt, d.UpdatedBy = s.now(), by
	if !c.UpdatedAt.IsZero() && d.UpdatedAt.Equal(c.UpdatedAt) {
		d.UpdatedAt = d.UpdatedAt.Add(time.Millisecond)
	}
	if err := s.put(d); err != nil {
		return Detection{}, err
	}
	if err := s.sync(d, res, by); err != nil {
		return d, fmt.Errorf("the detection was saved, but its saved search was not: %w", err)
	}
	if _, err := s.resyncDependents([]Detection{before, d}, by); err != nil {
		return d, fmt.Errorf("the detection was saved, but the correlation rules that name it were not brought in step: %w", err)
	}
	if c.Actions != nil {
		if err := s.syncActions(d, by); err != nil {
			return d, fmt.Errorf("the detection was saved, but its saved search's actions were not: %w", err)
		}
	}
	return d, nil
}

// syncActions puts the rule's chat and paging actions on its saved
// search, when it has one, in place of the ones it had; its other
// actions stay.
func (s *Store) syncActions(d Detection, by string) error {
	if s.saved == nil {
		return nil
	}
	stored, err := s.saved.Get(SearchID(d.ID))
	if errors.Is(err, saved.ErrNotFound) {
		return nil
	}
	if err != nil || stored.Alert == nil {
		return err
	}
	stored.Alert.Actions = WithActions(stored.Alert.Actions, d.Actions)
	stored.UpdatedBy = by
	_, err = s.saved.Update(stored, time.Time{})
	return err
}

// WithActions is list with its chat and paging actions replaced by
// dest's.
func WithActions(list, dest []saved.Action) []saved.Action {
	out := make([]saved.Action, 0, len(list)+len(dest))
	for _, a := range list {
		if !saved.DestinationAction(a.Type) {
			out = append(out, a)
		}
	}
	return append(out, dest...)
}

// RefusedError is a rule that cannot be enabled, with the reasons.
type RefusedError struct {
	Title    string
	Problems []string
}

func (e *RefusedError) Error() string {
	return e.Title + " cannot run here: " + strings.Join(e.Problems, "; ")
}

// sync makes the detection's saved search match it: an enabled rule
// runs with its search; a disabled one keeps its saved search, and the
// runs it remembers, with the schedule off. A rule that never ran has
// none. by owns a saved search made now.
func (s *Store) sync(d Detection, res sigma.Result, by string) error {
	if s.saved == nil {
		return nil
	}
	stored, err := s.saved.Get(SearchID(d.ID))
	exists := err == nil
	if err != nil && !errors.Is(err, saved.ErrNotFound) {
		return err
	}
	if !d.Enabled {
		if !exists || stored.Schedule == nil || !stored.Schedule.Enabled {
			return nil
		}
		stored.Schedule.Enabled = false
		if res.Query != "" {
			stored = Search(d, res, &stored, stored.Owner)
		}
		stored.UpdatedBy = by
		_, err := s.saved.Update(stored, time.Time{})
		return err
	}
	if !exists {
		sv := Search(d, res, nil, by)
		sv.UpdatedBy = by
		_, err := s.saved.Create(sv)
		return err
	}
	sv := Search(d, res, &stored, stored.Owner)
	sv.UpdatedBy = by
	_, err = s.saved.Update(sv, time.Time{})
	return err
}

// Delete removes a detection and the saved search it ran as.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.get(id)
	if err != nil {
		return err
	}
	if d.IsBuiltin() {
		return invalid("%s is built in: turn it off rather than delete it", d.Title)
	}
	all, err := s.list()
	if err != nil {
		return err
	}
	var using []string
	for _, c := range dependents(all, d) {
		if c.Enabled {
			using = append(using, c.Title)
		}
	}
	if len(using) > 0 {
		return invalid("%s is named by correlation rules that are on: %s; turn them off first", d.Title, strings.Join(using, "; "))
	}
	if s.saved != nil {
		if err := s.saved.Delete(SearchID(id)); err != nil && !errors.Is(err, saved.ErrNotFound) {
			return err
		}
	}
	if err := s.st.Remove(docName(id)); err != nil {
		return err
	}
	// The correlation rules that named it, off, now say why they
	// cannot run.
	_, err = s.resyncDependents([]Detection{d}, "")
	return err
}

// Resync puts every detection's saved search in step with it, as after
// the logsource table changed; an enabled rule that no longer converts
// is disabled and named.
func (s *Store) Resync(by string) (disabled []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resync(by)
}

func (s *Store) resync(by string) ([]string, error) {
	all, err := s.list()
	if err != nil {
		return nil, err
	}
	t, err := s.Table()
	if err != nil {
		return nil, err
	}
	var disabled []string
	for _, d := range all {
		res := Convert(d, t, all)
		if d.Enabled && len(res.Problems) > 0 {
			d.Enabled = false
			d.UpdatedAt, d.UpdatedBy = s.now(), by
			if err := s.put(d); err != nil {
				return disabled, err
			}
			disabled = append(disabled, d.Title)
		}
		if err := s.sync(d, res, by); err != nil {
			return disabled, fmt.Errorf("%s: %w", d.ID, err)
		}
	}
	return disabled, nil
}

// ---- for the apps manager -----------------------------------------------------------

// AppID is the id an app's rule takes: its title made an id.
func AppID(title string) string { return newID(title, nil) }

// InstallFromApp writes an app's rule under id: a new one disabled with
// the defaults, an existing one with the app's text and its settings,
// notes and state kept (and its saved search in step).
func (s *Store) InstallFromApp(id, text, app, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, text, err := Parse(text)
	if err != nil {
		return err
	}
	now := s.now()
	d, err := s.get(id)
	if errors.Is(err, ErrNotFound) {
		d = Detection{ID: id, CreatedAt: now, CreatedBy: by}
	} else if err != nil {
		return err
	}
	fill(&d, r, text)
	d.App, d.Source, d.UpdatedAt, d.UpdatedBy = app, "app "+app, now, by
	t, err := s.Table()
	if err != nil {
		return err
	}
	all, err := s.list()
	if err != nil {
		return err
	}
	res := Convert(d, t, replaced(all, d))
	if d.Enabled && len(res.Problems) > 0 {
		d.Enabled = false
	}
	if err := s.put(d); err != nil {
		return err
	}
	if err := s.sync(d, res, by); err != nil {
		return err
	}
	_, err = s.resyncDependents([]Detection{d}, by)
	return err
}

// ---- the logsource table ----------------------------------------------------------

// OwnRows is the operator's rows of the logsource table.
func (s *Store) OwnRows() ([]sigma.Mapping, error) {
	var rows []sigma.Mapping
	if err := state.Get(s.st, MappingDoc, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// Table is the logsource table: the operator's rows over the built-in.
func (s *Store) Table() (sigma.Table, error) {
	rows, err := s.OwnRows()
	if err != nil {
		return sigma.Table{}, err
	}
	return sigma.NewTable(rows), nil
}

// SetOwnRows replaces the operator's rows, each checked; two rows for
// one logsource are refused, and so is a table under which an enabled
// rule would no longer convert. The enabled rules' saved searches then
// take the new searches.
func (s *Store) SetOwnRows(rows []sigma.Mapping, by string) error {
	if len(rows) > 500 {
		return invalid("at most 500 rows of your own")
	}
	seen := map[string]bool{}
	for i := range rows {
		if err := rows[i].Check(); err != nil {
			return invalid("%v", err)
		}
		if seen[rows[i].Key()] {
			return invalid("two rows for %s", rows[i].Describe())
		}
		seen[rows[i].Key()] = true
	}
	if rows == nil {
		rows = []sigma.Mapping{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.list()
	if err != nil {
		return err
	}
	t := sigma.NewTable(rows)
	var broken []string
	for _, d := range all {
		if !d.Enabled {
			continue
		}
		if res := Convert(d, t, all); len(res.Problems) > 0 {
			broken = append(broken, d.Title+" ("+res.Problems[0]+")")
		}
	}
	if len(broken) > 0 {
		return invalid("with these rows these enabled rules would not convert: %s; change the rows or disable the rules first", strings.Join(broken, "; "))
	}
	if err := state.Put(s.st, MappingDoc, rows); err != nil {
		return err
	}
	_, err = s.resync(by)
	return err
}

// Convert converts a detection's rule with its settings and the table;
// all are the detections a correlation rule may name (its own rules,
// each converted with its own settings).
func Convert(d Detection, t sigma.Table, all []Detection) sigma.Result {
	if d.IsBuiltin() {
		b, ok := BuiltinOf(d.ID)
		if !ok || b.Query == nil {
			return sigma.Result{Problems: []string{"this engine does not provide " + d.Title}}
		}
		q, problems := b.Query(d)
		return sigma.Result{Query: q, Problems: problems}
	}
	r, _, err := Parse(d.YAML)
	if err != nil {
		return sigma.Result{Problems: []string{err.Error()}}
	}
	e := d.Effective()
	if r.Correlation != nil {
		return sigma.ConvertCorrelation(r, Refs(r.Correlation.Rules, t, all, d.ID), e.Every)
	}
	return sigma.Convert(r, sigma.Options{Table: t, Fields: e.Fields, Index: e.Index})
}

// Refs finds the rules a correlation names among all, by Sigma name
// and then by Sigma id, each with the options its own settings give its
// search; a name no detection holds has no rule. self is the
// correlation's own detection, which it cannot name.
func Refs(names []string, t sigma.Table, all []Detection, self string) []sigma.Ref {
	out := make([]sigma.Ref, 0, len(names))
	for _, n := range names {
		ref := sigma.Ref{Name: n}
		if d, ok := named(all, n, self); ok {
			if r, _, err := Parse(d.YAML); err == nil {
				e := d.Effective()
				ref.Rule, ref.Title = r, d.Title
				ref.Options = sigma.Options{Table: t, Fields: e.Fields, Index: e.Index}
			}
		}
		out = append(out, ref)
	}
	return out
}

// named is the detection a correlation's name stands for: the one with
// that Sigma name, or else that Sigma id.
func named(all []Detection, n, self string) (Detection, bool) {
	for _, by := range []func(Detection) string{func(d Detection) string { return d.Name }, func(d Detection) string { return d.RuleID }} {
		for _, d := range all {
			if !d.IsBuiltin() && d.ID != self && by(d) == n {
				return d, true
			}
		}
	}
	return Detection{}, false
}

// Names says whether the correlation rule c names the detection d.
func (c *Detection) Names(d Detection) bool {
	if c.Correlation == nil || c.ID == d.ID {
		return false
	}
	for _, n := range c.Correlation.Rules {
		if (d.Name != "" && n == d.Name) || (d.RuleID != "" && n == d.RuleID) {
			return true
		}
	}
	return false
}

// dependents are the correlation rules among all that name d.
func dependents(all []Detection, d Detection) []Detection {
	var out []Detection
	for _, c := range all {
		if c.Names(d) {
			out = append(out, c)
		}
	}
	return out
}

// replaced is all with d in place of the detection of its id, or added.
func replaced(all []Detection, d Detection) []Detection {
	out := make([]Detection, 0, len(all)+1)
	found := false
	for _, x := range all {
		if x.ID == d.ID {
			x, found = d, true
		}
		out = append(out, x)
	}
	if !found {
		out = append(out, d)
	}
	return out
}

// SearchID is the id of the saved search a detection runs as: a
// built-in's own, sigma-<id> for a rule.
func SearchID(id string) string {
	if b, ok := BuiltinOf(id); ok && b.SearchID != "" {
		return b.SearchID
	}
	return SearchPrefix + id
}

// Search is the saved search an enabled detection runs as, over the
// stored one when there is one: the operator's actions on it (an email,
// a webhook added on the Saved searches page) are kept; the rest is the
// detection's. res is the detection's conversion.
func Search(d Detection, res sigma.Result, stored *saved.Search, owner string) saved.Search {
	query := res.Query
	e := d.Effective()
	sv := saved.Search{ID: SearchID(d.ID), Owner: owner, Shared: true}
	actions := append([]saved.Action{{Type: saved.ActionIndex}}, d.Actions...)
	if stored != nil {
		sv = *stored
		if stored.Alert != nil && len(stored.Alert.Actions) > 0 {
			actions = stored.Alert.Actions
		}
	}
	sv.Title = d.Title
	if len(sv.Title) > saved.MaxTitle {
		sv.Title = sv.Title[:saved.MaxTitle]
	}
	desc := d.Description
	if len(desc) > saved.MaxDescription {
		desc = desc[:saved.MaxDescription]
	}
	sv.Description = desc
	sv.Tags = []string{"sigma"}
	if d.IsBuiltin() {
		sv.Tags = []string{d.Kind}
	}
	sv.Query, sv.Earliest, sv.Latest, sv.Health = query, e.Earliest, e.Latest, ""
	sv.Schedule = &saved.Schedule{Cron: e.Cron, Enabled: d.Enabled}
	sv.Alert = &saved.Alert{Condition: saved.CondResults, Severity: e.Severity, ThrottleS: e.ThrottleS, ThrottleFields: slices.Clone(e.ThrottleFields), Actions: actions}
	switch {
	case e.InboxGroupBy == nil:
	case len(e.InboxGroupBy) == 0:
		sv.Alert.Inbox = &saved.InboxOptions{Whole: true}
	default:
		sv.Alert.Inbox = &saved.InboxOptions{GroupBy: slices.Clone(e.InboxGroupBy)}
	}
	sv.Detection = d.ID
	sv.Attack = slices.Clone(d.Attack)
	if len(sv.Attack) > saved.MaxAttack {
		sv.Attack = sv.Attack[:saved.MaxAttack]
	}
	sv.Correlation = nil
	if c := d.Correlation; c != nil && res.Events != "" {
		sv.Correlation = &saved.Correlation{Type: c.Type, GroupBy: slices.Clone(res.GroupBy), Metric: res.Metric, Timespan: c.Timespan, Events: res.Events}
	}
	return sv
}
