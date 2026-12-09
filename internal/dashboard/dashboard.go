// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package dashboard is the dashboard model and its store. A dashboard is a
// grid of panels, each showing one search as a chart, a table, a gauge or
// a number, over base searches the panels extend. The server validates and
// stores dashboards; the web UI runs the searches and draws the panels.
package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Dashboard is one saved dashboard.
type Dashboard struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	// Tags group dashboards on the list: lower-case words, at most
	// MaxTags.
	Tags []string `json:"tags,omitempty"`
	// Builtin marks a dashboard that ships with the engine (builtin.go):
	// read-only, updated with the engine, never stored with the tenant's.
	// Reads lists the indexes a built-in searches, for the list and for
	// index access.
	Builtin bool     `json:"builtin,omitempty"`
	Reads   []string `json:"reads,omitempty"`
	// Owner is the account that created it; the owner and admins may
	// change or delete it. Everyone who can view dashboards sees it
	// unless Private, when only the owner and dashboards.admin do; sharing
	// (a dashboard not private) takes dashboards.share.
	Owner   string `json:"owner"`
	Private bool   `json:"private,omitempty"`
	// SharedWith lets chosen accounts, and every account holding one of
	// the roles, view a private dashboard; it changes nothing on a shared
	// one. Setting or widening it takes dashboards.share.
	SharedWith *Share `json:"shared_with,omitempty"`
	// Folder files the dashboard on the list: up to MaxFolderDepth names
	// separated by "/", such as "Ops/Web". Empty is the top.
	Folder string `json:"folder,omitempty"`
	// Earliest and Latest are the dashboard's time range, Splunk time
	// modifiers; a base search or a panel may set its own.
	Earliest string `json:"earliest"`
	Latest   string `json:"latest"`
	// TZ is the IANA time zone every search of the dashboard runs in:
	// earliest and latest, snaps such as @d and buckets of a day or
	// longer follow it. Empty is UTC.
	TZ string `json:"tz,omitempty"`
	// RefreshS reruns every panel this many seconds after the last run; 0
	// is never.
	RefreshS int `json:"refresh_s,omitempty"`
	// Inputs are the dashboard's controls; each one's value replaces
	// $id$ in the searches.
	Inputs []Input `json:"inputs,omitempty"`
	// Searches are the base searches, defined once and extended by the
	// panels that reference them.
	Searches []BaseSearch `json:"searches"`
	Panels   []Panel      `json:"panels"`
	// Reports mail the dashboard drawn as PDF or SVG on a schedule, run
	// as its owner (D132-12).
	Reports   []Report  `json:"reports,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt doubles as the version: an update that names the version
	// it was built on is refused when the dashboard changed since.
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Share is who besides the owner and admins may view a private
// dashboard: accounts by name, and roles, whose every holder may.
type Share struct {
	Users []string `json:"users,omitempty"`
	Roles []string `json:"roles,omitempty"`
}

// Has reports whether user, holding roles, is among the share's.
func (s *Share) Has(user string, roles []string) bool {
	if s == nil {
		return false
	}
	if slices.Contains(s.Users, user) {
		return true
	}
	for _, r := range roles {
		if slices.Contains(s.Roles, r) {
			return true
		}
	}
	return false
}

// Widens reports whether s names an account or role that old does not:
// the change that takes dashboards.share.
func (s *Share) Widens(old *Share) bool {
	if s == nil {
		return false
	}
	var ou, or []string
	if old != nil {
		ou, or = old.Users, old.Roles
	}
	for _, u := range s.Users {
		if !slices.Contains(ou, u) {
			return true
		}
	}
	for _, r := range s.Roles {
		if !slices.Contains(or, r) {
			return true
		}
	}
	return false
}

// Input is a dashboard-wide control whose value replaces $id$ in every
// search that mentions it: a text box, a dropdown whose choices are
// listed here or come from a search of their own, a multi-select over
// the same choices, or a time range that base searches and panels follow.
type Input struct {
	ID      string `json:"id"`
	Label   string `json:"label,omitempty"`
	Type    string `json:"type"` // one of InputTypes
	Default string `json:"default,omitempty"`
	// Panel, when set, is the id of the one panel the input belongs to:
	// it is drawn in that panel's head, and only that panel's own
	// commands (or range) may mention it.
	Panel string `json:"panel,omitempty"`
	// Choices are a dropdown's or multi-select's fixed choices; Search,
	// when set, lists them from its rows instead, LabelField and
	// ValueField naming the columns (the first column when empty). All
	// adds an "All" choice whose value is *.
	Choices    []Choice `json:"choices,omitempty"`
	Search     string   `json:"search,omitempty"`
	LabelField string   `json:"label_field,omitempty"`
	ValueField string   `json:"value_field,omitempty"`
	All        bool     `json:"all,omitempty"`
	// Earliest and Latest are the choice search's range (the dashboard's
	// when empty), or a time input's default range.
	Earliest string `json:"earliest,omitempty"`
	Latest   string `json:"latest,omitempty"`
	// A multi-select's token is its chosen values, each between
	// ValuePrefix and ValueSuffix, joined by Delimiter (" OR " when
	// empty), the whole between Prefix and Suffix; nothing chosen is the
	// one value *. Its Default lists values separated by commas.
	Prefix      string `json:"prefix,omitempty"`
	Suffix      string `json:"suffix,omitempty"`
	ValuePrefix string `json:"value_prefix,omitempty"`
	ValueSuffix string `json:"value_suffix,omitempty"`
	Delimiter   string `json:"delimiter,omitempty"`
}

// Input types.
const (
	InputText        = "text"
	InputDropdown    = "dropdown"
	InputMultiselect = "multiselect"
	// InputTime is a time-range picker. Its value is a range, not text:
	// a base search or a panel follows it by naming $id$ as its earliest
	// and latest, and a search cannot mention it.
	InputTime = "time"
)

// MaxFix bounds a multi-select's prefix, suffix and delimiter strings.
const MaxFix = 200

// Defaults lists a multi-select's default values, from its
// comma-separated Default.
func (in Input) Defaults() []string {
	var out []string
	for _, v := range strings.Split(in.Default, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Join is a multi-select's token text for the chosen values: each between
// the value prefix and suffix, joined by the delimiter, the whole between
// the prefix and suffix. Nothing chosen is the one value *, so a blank
// control matches everything, as a blank text box does.
func (in Input) Join(values []string) string {
	if len(values) == 0 {
		values = []string{"*"}
	}
	delim := in.Delimiter
	if delim == "" {
		delim = " OR "
	}
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = in.ValuePrefix + v + in.ValueSuffix
	}
	return in.Prefix + strings.Join(parts, delim) + in.Suffix
}

// RangeToken is the time input a range names: "$id$" as the earliest
// (and the latest, or an empty latest) means both ends follow the input.
// It returns the id, or "" when the range is plain time modifiers.
func RangeToken(earliest string) string {
	if m := tokenRe.FindStringSubmatch(earliest); m != nil && m[0] == earliest {
		return m[1]
	}
	return ""
}

// Choice is one entry of a dropdown.
type Choice struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// InputTypes lists the input types the UI can show.
var InputTypes = []string{InputText, InputDropdown, InputMultiselect, InputTime}

// BaseSearch is a search the panels build on. Each panel that references
// it runs the base query with its own commands appended; the base search
// is the shared, editable part, not a shared result.
type BaseSearch struct {
	ID       string `json:"id"`
	Query    string `json:"query"`
	Earliest string `json:"earliest,omitempty"` // overrides the dashboard's range
	Latest   string `json:"latest,omitempty"`
	// ReuseS lets a run take a result of the same search up to this many
	// seconds old, the viewer's own from a refresh, another dashboard or
	// another tab, instead of searching again (D132-8); 0 is always fresh.
	ReuseS int `json:"reuse_s,omitempty"`
}

// Report is a scheduled report of the dashboard: drawn as its owner over
// its range with the inputs at their defaults, and mailed to To with the
// drawing attached.
type Report struct {
	ID string `json:"id"`
	// Cron is when, in the dashboard's time zone: five fields, as a
	// scheduled search's.
	Cron    string   `json:"cron"`
	To      []string `json:"to"`
	Format  string   `json:"format,omitempty"` // pdf (the default) or svg
	Subject string   `json:"subject,omitempty"`
	// Earliest and Latest replace the dashboard's range for the report.
	Earliest string `json:"earliest,omitempty"`
	Latest   string `json:"latest,omitempty"`
	Paused   bool   `json:"paused,omitempty"`
}

// Report formats.
const (
	FormatPDF = "pdf"
	FormatSVG = "svg"
)

// MaxReports and MaxRecipients bound a dashboard's reports.
const (
	MaxReports    = 5
	MaxRecipients = 20
)

// MaxReuseS bounds a base search's reuse age.
const MaxReuseS = 3600

// Panel is one tile of the grid.
type Panel struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Type is one of Types: how the result is drawn.
	Type string `json:"type"`
	// Base names a base search this panel extends; Query is then the
	// commands appended to it, starting with a pipe, or empty for the
	// base result as it is. Without Base, Query is the whole search.
	Base     string `json:"base,omitempty"`
	Query    string `json:"query"`
	Earliest string `json:"earliest,omitempty"` // overrides the base search's and the dashboard's range
	Latest   string `json:"latest,omitempty"`
	Layout   Layout `json:"layout"`
	// Options are per-type drawing settings the UI defines (orientation,
	// stacking, gauge bounds and thresholds, units); the server only
	// bounds their size.
	Options map[string]any `json:"options,omitempty"`
}

// Layout places a panel on the grid of Columns columns: X and W in
// columns, Y and H in rows.
type Layout struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

// Grid and content limits.
const (
	Columns     = 12
	MaxRows     = 200
	MaxPanels   = 60
	MaxSearches = 20
	MaxInputs   = 12
	MaxChoices  = 200
	MaxQuery    = 10000
	MaxOptions  = 8192 // bytes of a panel's options as JSON
	MinRefreshS = 10
	MaxRefreshS = 86400
	MaxTags     = 10
	// MaxShare bounds the accounts and the roles a dashboard is shared
	// with; MaxFolderDepth and MaxFolderName a folder path.
	MaxShare       = 100
	MaxFolderDepth = 3
	MaxFolderName  = 64
)

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Types lists the panel types the UI can draw.
var Types = []string{"pie", "bar", "line", "area", "table", "gauge", "single", "scatter", "heatmap", "map", "events"}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// inputIDRe is an input id: a token reads as one word, so no dashes.
var inputIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,63}$`)

// tokenRe matches $id$ in a search. Input ids use underscores, not
// dashes, so a token reads as one word.
var tokenRe = regexp.MustCompile(`\$([a-z0-9_]+)\$`)

// Tokens lists the $id$ tokens a search mentions, in order, once each.
func Tokens(query string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range tokenRe.FindAllStringSubmatch(query, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// Substitute replaces every input's token in a search with its value
// from values, or its default. An input with neither becomes *, so a
// blank text box matches everything, as the UI does. A multi-select's
// value is its chosen values separated by commas, joined as Join does;
// a time input's token is not a search value and stays as it is.
func (d *Dashboard) Substitute(query string, values map[string]string) string {
	return tokenRe.ReplaceAllStringFunc(query, func(tok string) string {
		id := tok[1 : len(tok)-1]
		for _, in := range d.Inputs {
			if in.ID != id {
				continue
			}
			if in.Type == InputTime {
				return tok
			}
			v, ok := values[id]
			if !ok {
				v = in.Default
			}
			if in.Type == InputMultiselect {
				return in.Join(Input{Default: v}.Defaults())
			}
			if v == "" {
				v = "*"
			}
			return v
		}
		return tok
	})
}

// CleanFolder checks and tidies a folder path: names separated by "/",
// each trimmed, at most MaxFolderDepth of them and MaxFolderName
// characters each; empty names (a doubled or trailing slash) are dropped.
func CleanFolder(folder string) (string, error) {
	var names []string
	for _, n := range strings.Split(folder, "/") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if len([]rune(n)) > MaxFolderName {
			return "", invalid("folder name %q is longer than %d characters", n, MaxFolderName)
		}
		for _, r := range n {
			if r < 0x20 || r == 0x7f {
				return "", invalid("folder name %q has a control character", n)
			}
		}
		names = append(names, n)
	}
	if len(names) > MaxFolderDepth {
		return "", invalid("folder %q is deeper than %d names", folder, MaxFolderDepth)
	}
	return strings.Join(names, "/"), nil
}

// Errors the store returns.
var (
	ErrNotFound = errors.New("no such dashboard")
	ErrExists   = errors.New("a dashboard with that id already exists")
	ErrConflict = errors.New("the dashboard changed since you loaded it; reload and apply your changes again")
)

// ValidationError is a dashboard the store refuses, with what is wrong.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Slug makes an id from a title: lower case, runs of anything but letters
// and digits become one dash. An empty result is "dashboard". A title in
// the built-ins' namespace ("Logline metrics", see Reserved) slugs to the
// owner's instead, ann-logline-metrics, so a built-in added later cannot
// take a tenant's id.
func Slug(title, owner string) string {
	s := slug(title)
	if Reserved(s) {
		s = slug(owner + " " + title)
		if Reserved(s) { // no owner, or the built-ins' own
			s = slug("dashboard " + title)
		}
	}
	return s
}

func slug(title string) string {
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
	if s == "" {
		s = "dashboard"
	}
	if len(s) > 64 {
		s = strings.TrimRight(s[:64], "-")
	}
	return s
}

// Search finds a base search by id.
func (d *Dashboard) Search(id string) (BaseSearch, bool) {
	for _, s := range d.Searches {
		if s.ID == id {
			return s, true
		}
	}
	return BaseSearch{}, false
}

// PanelQuery is the search a panel runs: its own query, or its base
// search's query with the panel's commands appended. The UI builds the
// same string.
func (d *Dashboard) PanelQuery(p Panel) string {
	if p.Base == "" {
		return strings.TrimSpace(p.Query)
	}
	base, _ := d.Search(p.Base)
	q := strings.TrimSpace(base.Query)
	if post := strings.TrimSpace(p.Query); post != "" {
		q += " " + post
	}
	return q
}

// Validate checks a dashboard: ids, sizes, the grid, that every panel's
// base search exists and that every query parses. Defaults are filled in
// first: the time range, panel ids and panel titles.
func (d *Dashboard) Validate() error {
	d.ID = strings.TrimSpace(d.ID)
	d.Title = strings.TrimSpace(d.Title)
	d.Description = strings.TrimSpace(d.Description)
	if !idRe.MatchString(d.ID) {
		return invalid("id %q must be lower-case letters, digits, dashes or underscores, starting with a letter or digit", d.ID)
	}
	if d.Title == "" {
		return invalid("title is empty")
	}
	if len(d.Title) > 200 {
		return invalid("title is longer than 200 characters")
	}
	if len(d.Description) > 2000 {
		return invalid("description is longer than 2000 characters")
	}
	tags := []string{}
	seenTag := map[string]bool{}
	for _, t := range d.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seenTag[t] {
			continue
		}
		if !tagRe.MatchString(t) {
			return invalid("tag %q must be 1-32 lower-case letters, digits, dashes or underscores", t)
		}
		seenTag[t] = true
		tags = append(tags, t)
	}
	if len(tags) > MaxTags {
		return invalid("more than %d tags", MaxTags)
	}
	sort.Strings(tags)
	d.Tags = tags
	if len(d.Tags) == 0 {
		d.Tags = nil
	}
	folder, err := CleanFolder(d.Folder)
	if err != nil {
		return err
	}
	d.Folder = folder
	if d.SharedWith != nil {
		clean := func(what string, names []string) ([]string, error) {
			var out []string
			for _, n := range names {
				if n = strings.TrimSpace(n); n == "" || slices.Contains(out, n) {
					continue
				}
				if len(n) > 128 || strings.ContainsAny(n, "\x00\n\r\t") {
					return nil, invalid("shared_with: %s %q is not a name", what, n)
				}
				out = append(out, n)
			}
			if len(out) > MaxShare {
				return nil, invalid("shared_with: more than %d %ss", MaxShare, what)
			}
			sort.Strings(out)
			return out, nil
		}
		var err error
		if d.SharedWith.Users, err = clean("account", d.SharedWith.Users); err != nil {
			return err
		}
		if d.SharedWith.Roles, err = clean("role", d.SharedWith.Roles); err != nil {
			return err
		}
		if len(d.SharedWith.Users) == 0 && len(d.SharedWith.Roles) == 0 {
			d.SharedWith = nil
		}
	}
	if d.Earliest == "" {
		d.Earliest = "-24h"
	}
	if d.Latest == "" {
		d.Latest = "now"
	}
	if err := checkRange("dashboard", d.Earliest, d.Latest); err != nil {
		return err
	}
	d.TZ = strings.TrimSpace(d.TZ)
	if strings.EqualFold(d.TZ, "UTC") {
		d.TZ = ""
	}
	if d.TZ != "" {
		if _, err := time.LoadLocation(d.TZ); err != nil || d.TZ == "Local" {
			return invalid("time zone %q is not an IANA zone name such as Europe/Berlin", d.TZ)
		}
	}
	if d.RefreshS != 0 && (d.RefreshS < MinRefreshS || d.RefreshS > MaxRefreshS) {
		return invalid("refresh_s must be 0 or between %d and %d", MinRefreshS, MaxRefreshS)
	}
	if len(d.Inputs) > MaxInputs {
		return invalid("more than %d inputs", MaxInputs)
	}
	if d.Inputs == nil {
		d.Inputs = []Input{}
	}
	inputs := map[string]bool{}
	timeInputs := map[string]bool{}
	// scoped is the panel each panel input belongs to.
	scoped := map[string]string{}
	panelIDs := map[string]bool{}
	for _, p := range d.Panels {
		panelIDs[strings.TrimSpace(p.ID)] = true
	}
	for i := range d.Inputs {
		in := &d.Inputs[i]
		in.ID, in.Label, in.Default, in.Search = strings.TrimSpace(in.ID), strings.TrimSpace(in.Label), strings.TrimSpace(in.Default), strings.TrimSpace(in.Search)
		if !inputIDRe.MatchString(in.ID) {
			return invalid("input %d: id %q must be lower-case letters, digits or underscores", i+1, in.ID)
		}
		if inputs[in.ID] {
			return invalid("input %q is defined twice", in.ID)
		}
		inputs[in.ID] = true
		if in.Type == "" {
			in.Type = InputText
		}
		if !slices.Contains(InputTypes, in.Type) {
			return invalid("input %q: type %q is not one of %s", in.ID, in.Type, strings.Join(InputTypes, ", "))
		}
		if in.Type == InputTime {
			timeInputs[in.ID] = true
		}
		if in.Panel = strings.TrimSpace(in.Panel); in.Panel != "" {
			if !panelIDs[in.Panel] {
				return invalid("input %q: panel %q does not exist", in.ID, in.Panel)
			}
			scoped[in.ID] = in.Panel
		}
		for _, fix := range []struct{ name, v string }{{"prefix", in.Prefix}, {"suffix", in.Suffix}, {"value_prefix", in.ValuePrefix}, {"value_suffix", in.ValueSuffix}, {"delimiter", in.Delimiter}} {
			if len(fix.v) > MaxFix {
				return invalid("input %q: %s is longer than %d characters", in.ID, fix.name, MaxFix)
			}
		}
		if len(in.Choices) > MaxChoices {
			return invalid("input %q: more than %d choices", in.ID, MaxChoices)
		}
		if in.Search != "" {
			if len(in.Search) > MaxQuery {
				return invalid("input %q: search is longer than %d characters", in.ID, MaxQuery)
			}
			if _, err := spl.Parse(in.Search); err != nil {
				return invalid("input %q: %v", in.ID, err)
			}
		}
		if err := checkRange("input "+in.ID, in.Earliest, in.Latest); err != nil {
			return err
		}
	}
	// A token in a search must be an input, and not a time input, whose
	// value is a range; the parse below sees the defaults in place of
	// the tokens.
	// panel is the panel whose own commands q is, "" for a base search
	// or a panel's base part: a panel input may only be mentioned by its
	// own panel.
	tokensOK := func(what, q, panel string) error {
		for _, tok := range Tokens(q) {
			if !inputs[tok] {
				return invalid("%s: $%s$ is not a dashboard input", what, tok)
			}
			if owner, ok := scoped[tok]; ok && owner != panel {
				if panel == "" {
					return invalid("%s: $%s$ belongs to panel %s; a base search is shared, so only that panel's own commands may mention it", what, tok, owner)
				}
				return invalid("%s: $%s$ belongs to panel %s", what, tok, owner)
			}
			if timeInputs[tok] {
				return invalid("%s: $%s$ is a time input; a base search or panel follows it as its time range, a search cannot mention it", what, tok)
			}
		}
		return nil
	}
	// A range may name a time input instead of time modifiers: $id$ as
	// the earliest, and as the latest or none, means both ends follow it.
	rangeOK := func(what string, earliest, latest *string, panel string) error {
		if id := RangeToken(*earliest); id != "" {
			if !timeInputs[id] {
				return invalid("%s: range $%s$ is not a time input", what, id)
			}
			if owner, ok := scoped[id]; ok && owner != panel {
				return invalid("%s: range $%s$ belongs to panel %s", what, id, owner)
			}
			if *latest != "" && *latest != *earliest {
				return invalid("%s: a range that follows the time input $%s$ names it as both earliest and latest", what, id)
			}
			*latest = *earliest
			return nil
		}
		if RangeToken(*latest) != "" {
			return invalid("%s: a range that follows a time input names it as earliest and latest both", what)
		}
		return checkRange(what, *earliest, *latest)
	}
	if len(d.Searches) > MaxSearches {
		return invalid("more than %d base searches", MaxSearches)
	}
	if d.Searches == nil {
		d.Searches = []BaseSearch{}
	}
	seen := map[string]bool{}
	for i := range d.Searches {
		s := &d.Searches[i]
		s.ID, s.Query = strings.TrimSpace(s.ID), strings.TrimSpace(s.Query)
		if !idRe.MatchString(s.ID) {
			return invalid("base search %d: id %q must be lower-case letters, digits, dashes or underscores", i+1, s.ID)
		}
		if seen[s.ID] {
			return invalid("base search %q is defined twice", s.ID)
		}
		seen[s.ID] = true
		if s.Query == "" {
			return invalid("base search %q: query is empty", s.ID)
		}
		if len(s.Query) > MaxQuery {
			return invalid("base search %q: query is longer than %d characters", s.ID, MaxQuery)
		}
		if err := tokensOK("base search "+s.ID, s.Query, ""); err != nil {
			return err
		}
		if _, err := spl.Parse(d.Substitute(s.Query, nil)); err != nil {
			return invalid("base search %q: %v", s.ID, err)
		}
		if err := rangeOK("base search "+s.ID, &s.Earliest, &s.Latest, ""); err != nil {
			return err
		}
		if s.ReuseS < 0 || s.ReuseS > MaxReuseS {
			return invalid("base search %q: reuse_s must be 0 to %d", s.ID, MaxReuseS)
		}
	}
	if err := d.validateReports(); err != nil {
		return err
	}
	if len(d.Panels) > MaxPanels {
		return invalid("more than %d panels", MaxPanels)
	}
	if d.Panels == nil {
		d.Panels = []Panel{}
	}
	ids := map[string]bool{}
	for i := range d.Panels {
		p := &d.Panels[i]
		p.ID, p.Title, p.Query, p.Base = strings.TrimSpace(p.ID), strings.TrimSpace(p.Title), strings.TrimSpace(p.Query), strings.TrimSpace(p.Base)
		if p.ID == "" {
			p.ID = fmt.Sprintf("p%d", i+1)
			for ids[p.ID] {
				p.ID += "x"
			}
		}
		if !idRe.MatchString(p.ID) {
			return invalid("panel %d: id %q must be lower-case letters, digits, dashes or underscores", i+1, p.ID)
		}
		if ids[p.ID] {
			return invalid("panel id %q is used twice", p.ID)
		}
		ids[p.ID] = true
		if len(p.Title) > 200 {
			return invalid("panel %q: title is longer than 200 characters", p.ID)
		}
		if !validType(p.Type) {
			return invalid("panel %q: type %q is not one of %s", p.ID, p.Type, strings.Join(Types, ", "))
		}
		if len(p.Query) > MaxQuery {
			return invalid("panel %q: query is longer than %d characters", p.ID, MaxQuery)
		}
		if p.Base != "" {
			if _, ok := d.Search(p.Base); !ok {
				return invalid("panel %q: base search %q does not exist", p.ID, p.Base)
			}
			if p.Query != "" && !strings.HasPrefix(p.Query, "|") {
				return invalid("panel %q: a search that extends a base search starts with a pipe", p.ID)
			}
		} else if p.Query == "" {
			return invalid("panel %q: query is empty", p.ID)
		}
		// The base part was checked as the base search; the panel's own
		// commands (or its whole search) may also mention its own inputs.
		if err := tokensOK("panel "+p.ID, p.Query, p.ID); err != nil {
			return err
		}
		if _, err := spl.Parse(d.Substitute(d.PanelQuery(*p), nil)); err != nil {
			return invalid("panel %q: %v", p.ID, err)
		}
		if err := rangeOK("panel "+p.ID, &p.Earliest, &p.Latest, p.ID); err != nil {
			return err
		}
		l := p.Layout
		if l.W < 1 || l.W > Columns || l.X < 0 || l.X+l.W > Columns {
			return invalid("panel %q: x %d and width %d do not fit %d columns", p.ID, l.X, l.W, Columns)
		}
		if l.H < 1 || l.Y < 0 || l.Y+l.H > MaxRows {
			return invalid("panel %q: y %d and height %d do not fit %d rows", p.ID, l.Y, l.H, MaxRows)
		}
		if p.Options != nil {
			b, err := json.Marshal(p.Options)
			if err != nil {
				return invalid("panel %q: options: %v", p.ID, err)
			}
			if len(b) > MaxOptions {
				return invalid("panel %q: options are larger than %d bytes", p.ID, MaxOptions)
			}
			if err := checkDrilldown(p.ID, p.Options); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateReports checks the reports: ids, the schedule, recipients that
// look like addresses, the format and the range.
func (d *Dashboard) validateReports() error {
	if len(d.Reports) > MaxReports {
		return invalid("more than %d reports", MaxReports)
	}
	seen := map[string]bool{}
	for i := range d.Reports {
		r := &d.Reports[i]
		r.ID, r.Cron, r.Subject = strings.TrimSpace(r.ID), strings.TrimSpace(r.Cron), strings.TrimSpace(r.Subject)
		if r.ID == "" {
			r.ID = fmt.Sprintf("r%d", i+1)
			for seen[r.ID] {
				r.ID += "x"
			}
		}
		if !idRe.MatchString(r.ID) {
			return invalid("report %d: id %q must be lower-case letters, digits, dashes or underscores", i+1, r.ID)
		}
		if seen[r.ID] {
			return invalid("report %q is defined twice", r.ID)
		}
		seen[r.ID] = true
		if _, err := saved.ParseCron(r.Cron); err != nil {
			return invalid("report %q: schedule: %v", r.ID, err)
		}
		var to []string
		for _, a := range r.To {
			if a = strings.TrimSpace(a); a == "" || slices.Contains(to, a) {
				continue
			}
			if at := strings.LastIndex(a, "@"); at < 1 || at == len(a)-1 || strings.ContainsAny(a, " \t\r\n,;<>") || len(a) > 254 {
				return invalid("report %q: %q is not an email address", r.ID, a)
			}
			to = append(to, a)
		}
		if len(to) == 0 {
			return invalid("report %q: no recipient", r.ID)
		}
		if len(to) > MaxRecipients {
			return invalid("report %q: more than %d recipients", r.ID, MaxRecipients)
		}
		r.To = to
		if r.Format == "" {
			r.Format = FormatPDF
		}
		if r.Format != FormatPDF && r.Format != FormatSVG {
			return invalid("report %q: format %q is not pdf or svg", r.ID, r.Format)
		}
		if len(r.Subject) > 200 {
			return invalid("report %q: subject is longer than 200 characters", r.ID)
		}
		if RangeToken(r.Earliest) != "" || RangeToken(r.Latest) != "" {
			return invalid("report %q: a report's range is time modifiers, not an input", r.ID)
		}
		if err := checkRange("report "+r.ID, r.Earliest, r.Latest); err != nil {
			return err
		}
	}
	return nil
}

// Drilldown kinds, a panel's options.drilldown.
var Drilldowns = []string{"search", "token", "dashboard", "none"}

// checkDrilldown checks a panel's drilldown: one of Drilldowns, and for
// dashboard a target id and, when named, the target's input as an input
// id. The target may not exist yet, or may be deleted later; opening it
// then answers as any missing dashboard does.
func checkDrilldown(panel string, o map[string]any) error {
	kind, _ := o["drilldown"].(string)
	if kind == "" {
		return nil
	}
	if !slices.Contains(Drilldowns, kind) {
		return invalid("panel %q: drilldown %q is not one of %s", panel, kind, strings.Join(Drilldowns, ", "))
	}
	if kind != "dashboard" {
		return nil
	}
	target, _ := o["drilldown_dashboard"].(string)
	if !idRe.MatchString(target) {
		return invalid("panel %q: drilldown_dashboard %q is not a dashboard id", panel, target)
	}
	if in, _ := o["drilldown_input"].(string); in != "" && !inputIDRe.MatchString(in) {
		return invalid("panel %q: drilldown_input %q is not an input id", panel, in)
	}
	return nil
}

func validType(t string) bool {
	for _, x := range Types {
		if x == t {
			return true
		}
	}
	return false
}

// checkRange parses a time range the way a search would. Empty values are
// fine where a narrower range is optional; the dashboard's own are filled
// in before the check.
func checkRange(what, earliest, latest string) error {
	now := time.Now()
	if earliest != "" {
		if _, err := spl.ParseTime(earliest, now); err != nil {
			return invalid("%s: earliest %q: %v", what, earliest, err)
		}
	}
	if latest != "" {
		if _, err := spl.ParseTime(latest, now); err != nil {
			return invalid("%s: latest %q: %v", what, latest, err)
		}
	}
	return nil
}
