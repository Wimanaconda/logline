// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package retention keeps events only as long as each index wants them
// (docs/RETENTION.md): a policy file in the data directory, a TTL on
// the events table built from it, and a reconciler that applies the
// one to the other when the engine starts, every fifteen minutes, and
// right after a change.
package retention

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wimanaconda/logline/internal/state"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

const (
	// FileName is the policy, in the data directory.
	FileName = "retention.json"
	// StateFile records what was last applied to the events table.
	StateFile = "retention-state.json"
	// MetricsDefaultDays is how long index=_metrics is kept when no
	// policy exists yet: the samples are a hundred thousand events a day
	// and nobody wants them forever.
	MetricsDefaultDays = 30
	// MaxDays is the longest retention that is not "forever": 50 years.
	// The table's TTL is toDateTime(_time) + toIntervalDay(N), and
	// ClickHouse's DateTime ends on 2106-02-07 and wraps rather than
	// saturates past it, so a sum that reaches past that date is in the
	// past and expires every row at once (#155). Fifty years from any
	// event time before 2056 stays short of it.
	MaxDays = 18250
	// Default names the default in the CLI and the API.
	Default = "default"
)

// Policy is the retention policy: days per index, and a default for
// the indexes not named. 0 is forever. HotDays and Hot are the hot
// window: how long events stay on the host's own disks before a cold
// tier takes them (docs/INSTALL.md, "A cold tier"), a default and
// per-index overrides, 0 for never. Without a tier they are kept but
// change nothing.
type Policy struct {
	DefaultDays int            `json:"default_days"`
	Indexes     map[string]int `json:"indexes"`
	HotDays     int            `json:"hot_days,omitempty"`
	Hot         map[string]int `json:"hot,omitempty"`
	// Rules keep some of an index's events for their own number of
	// days: those of a sourcetype, a host, or both (D133-1). They are
	// read in order and the first that matches an event decides.
	Rules []Rule `json:"rules,omitempty"`
	// Export names the indexes whose days are written to the backup
	// target as Parquet before they leave the table (D133-3); their TTL
	// is their retention plus ExportMarginDays, so the nightly run has
	// room.
	Export []string `json:"export,omitempty"`
}

// ExportMarginDays is how long an exported index's events stay past
// their retention, so a night the export did not run is caught up.
const ExportMarginDays = 3

// Exports reports whether an index is exported.
func (p Policy) Exports(index string) bool { return slices.Contains(p.Export, index) }

// keptDays is how long the table keeps an index's events: its
// retention, plus the margin when it is exported.
func (p Policy) keptDays(index string, days int) int {
	if days > 0 && p.Exports(index) {
		return days + ExportMarginDays
	}
	return days
}

// Rule is one rule: within Index, the events of Sourcetype and/or Host
// are kept Days (0 is forever). Values match exactly.
type Rule struct {
	Index      string `json:"index"`
	Sourcetype string `json:"sourcetype,omitempty"`
	Host       string `json:"host,omitempty"`
	Days       int    `json:"days"`
}

// MaxRules bounds the rules, which become clauses of the table's TTL.
const MaxRules = 100

// Describe is the rule in words: "web sourcetype nginx:access".
func (r Rule) Describe() string {
	s := r.Index
	if r.Sourcetype != "" {
		s += " sourcetype " + r.Sourcetype
	}
	if r.Host != "" {
		s += " host " + r.Host
	}
	return s
}

// cond is the rule's condition in SQL.
func (r Rule) cond() string {
	parts := []string{"`index` = " + quote(r.Index)}
	if r.Sourcetype != "" {
		parts = append(parts, "`sourcetype` = "+quote(r.Sourcetype))
	}
	if r.Host != "" {
		parts = append(parts, "`host` = "+quote(r.Host))
	}
	return "(" + strings.Join(parts, " AND ") + ")"
}

func (r Rule) same(o Rule) bool {
	return r.Index == o.Index && r.Sourcetype == o.Sourcetype && r.Host == o.Host
}

var indexRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,62}$`)

// Validate checks the names and the numbers.
func (p Policy) Validate() error {
	if p.DefaultDays < 0 || p.DefaultDays > MaxDays {
		return fmt.Errorf("default_days must be 0 (forever) to %d", MaxDays)
	}
	for name, days := range p.Indexes {
		if !indexRe.MatchString(name) {
			return fmt.Errorf("bad index name %q: lowercase letters, digits, _ and -, up to 63 characters", name)
		}
		if days < 0 || days > MaxDays {
			return fmt.Errorf("index %s: days must be 0 (forever) to %d", name, MaxDays)
		}
	}
	if p.HotDays < 0 || p.HotDays > MaxDays {
		return fmt.Errorf("hot_days must be 0 (never moves) to %d", MaxDays)
	}
	for name, days := range p.Hot {
		if !indexRe.MatchString(name) {
			return fmt.Errorf("bad index name %q: lowercase letters, digits, _ and -, up to 63 characters", name)
		}
		if days < 0 || days > MaxDays {
			return fmt.Errorf("index %s: hot days must be 0 (never moves) to %d", name, MaxDays)
		}
	}
	for i, name := range p.Export {
		if !indexRe.MatchString(name) {
			return fmt.Errorf("export: bad index name %q", name)
		}
		if slices.Contains(p.Export[:i], name) {
			return fmt.Errorf("export: %s is there twice", name)
		}
		for _, r := range p.Rules {
			if r.Index == name {
				return fmt.Errorf("export: %s has rules (%s); an exported index takes no rules yet, since a day is exported at the index's retention", name, r.Describe())
			}
		}
	}
	if len(p.Rules) > MaxRules {
		return fmt.Errorf("more than %d rules", MaxRules)
	}
	for i, r := range p.Rules {
		if !indexRe.MatchString(r.Index) {
			return fmt.Errorf("rule %d: bad index name %q", i+1, r.Index)
		}
		if r.Sourcetype == "" && r.Host == "" {
			return fmt.Errorf("rule %d (%s): name a sourcetype, a host or both", i+1, r.Index)
		}
		for _, v := range []string{r.Sourcetype, r.Host} {
			if len(v) > 200 || strings.ContainsAny(v, "\x00\n\r") || v != strings.TrimSpace(v) {
				return fmt.Errorf("rule %d (%s): %q is not a sourcetype or host name", i+1, r.Index, v)
			}
		}
		if r.Days < 0 || r.Days > MaxDays {
			return fmt.Errorf("rule %d (%s): days must be 0 (forever) to %d", i+1, r.Describe(), MaxDays)
		}
		for _, o := range p.Rules[:i] {
			if o.same(r) {
				return fmt.Errorf("rule %d (%s) is there twice", i+1, r.Describe())
			}
		}
	}
	return nil
}

// Days is how long an index is kept: its own setting, else the
// default. 0 is forever.
func (p Policy) Days(index string) int {
	if d, ok := p.Indexes[index]; ok {
		return d
	}
	return p.DefaultDays
}

// HotFor is how long an index's events stay on the host's own disks
// before the cold tier takes them: its own setting, else the default.
// 0 is never.
func (p Policy) HotFor(index string) int {
	if d, ok := p.Hot[index]; ok {
		return d
	}
	return p.HotDays
}

// Moves reports whether the policy moves anything to a cold tier: a
// hot window somewhere that is not "never".
func (p Policy) Moves() bool {
	if p.HotDays > 0 {
		return true
	}
	for _, d := range p.Hot {
		if d > 0 {
			return true
		}
	}
	return false
}

// EffectiveHot is the hot window the host's disks are sized by: the
// longest window among the default and the indexes with their own,
// since a part holds a day of every index and moves when the longest
// window among them has passed; 0 when the default or any index never
// moves, because every day such an index has events in then stays.
func (p Policy) EffectiveHot() int {
	if p.HotDays == 0 && len(p.Hot) == 0 {
		return 0
	}
	longest := p.HotDays
	for _, d := range p.Hot {
		if d == 0 {
			return 0
		}
		if d > longest {
			longest = d
		}
	}
	if p.HotDays == 0 {
		// Indexes without a window of their own never move.
		return 0
	}
	return longest
}

// DropsWholeParts reports whether every event the policy expires expires
// after the same number of days: a default and nothing of its own on any
// index or rule (or all of them the same). Then a day's parts expire
// whole, and the table drops them whole (ttl_only_drop_parts) instead of
// rewriting the day that is part expired again and again (D133-2). With
// different retentions a day's parts mix them, and dropping only whole
// parts would keep the shorter ones until the longest expires.
func (p Policy) DropsWholeParts() bool {
	if p.DefaultDays <= 0 || len(p.Export) > 0 {
		return false
	}
	for _, d := range p.Indexes {
		if d != p.DefaultDays {
			return false
		}
	}
	for _, r := range p.Rules {
		if r.Days != p.DefaultDays {
			return false
		}
	}
	return true
}

// Normalized has non-nil maps, so two policies that mean the same
// encode the same.
func (p Policy) Normalized() Policy {
	out := Policy{DefaultDays: p.DefaultDays, Indexes: map[string]int{}, HotDays: p.HotDays, Hot: map[string]int{}}
	if len(p.Rules) > 0 {
		out.Rules = append([]Rule(nil), p.Rules...)
	}
	if len(p.Export) > 0 {
		out.Export = append([]string(nil), p.Export...)
		sort.Strings(out.Export)
	}
	for k, v := range p.Indexes {
		out.Indexes[k] = v
	}
	for k, v := range p.Hot {
		out.Hot[k] = v
	}
	return out
}

// Hash identifies the policy's content; the state file records the
// hash that was applied.
func (p Policy) Hash() string {
	b, _ := json.Marshal(p.Normalized()) // cannot fail: ints and strings
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// hashFor is Hash with the cold volume the move clause names, so a
// tier added or removed re-applies a policy that moves events, and a
// policy that moves nothing is left alone.
func (p Policy) hashFor(coldVolume string) string {
	if coldVolume == "" || !p.Moves() {
		return p.Hash()
	}
	sum := sha256.Sum256([]byte(p.Hash() + " to " + coldVolume))
	return hex.EncodeToString(sum[:8])
}

// Clause is the events table's TTL for the policy, without the leading
// TTL keyword: one DELETE per distinct number of days, the default's
// over every index not named, then the move to the cold volume when
// there is one and a hot window says so, and nothing at all when
// everything is kept forever on the host (then the table's TTL is
// removed).
//
// Rules come first, in order: each rule's DELETE leaves out the events
// an earlier rule matched, so the first match decides; the indexes' and
// the default's DELETEs leave out every rule's events (D133-1).
func (p Policy) Clause(coldVolume string) string {
	byDays := map[int][]string{}
	var named []string
	for name, days := range p.Indexes {
		named = append(named, name)
		if days > 0 {
			byDays[p.keptDays(name, days)] = append(byDays[p.keptDays(name, days)], name)
		}
	}
	// An exported index under the default keeps the default plus the
	// margin, as a clause of its own.
	for _, name := range p.Export {
		if _, ok := p.Indexes[name]; ok {
			continue
		}
		named = append(named, name)
		if p.DefaultDays > 0 {
			d := p.keptDays(name, p.DefaultDays)
			byDays[d] = append(byDays[d], name)
		}
	}
	sort.Strings(named)
	var days []int
	for d := range byDays {
		days = append(days, d)
	}
	sort.Ints(days)
	var parts []string
	for i, r := range p.Rules {
		if r.Days <= 0 {
			continue
		}
		cond := r.cond()
		var earlier []string
		for _, o := range p.Rules[:i] {
			if o.Index == r.Index {
				earlier = append(earlier, o.cond())
			}
		}
		if len(earlier) > 0 {
			cond += " AND NOT (" + strings.Join(earlier, " OR ") + ")"
		}
		parts = append(parts, fmt.Sprintf("toDateTime(`_time`) + toIntervalDay(%d) DELETE WHERE %s", r.Days, cond))
	}
	// unruled leaves out the events of the rules for these indexes (or,
	// with none named, for the indexes not named: the default's).
	unruled := func(names []string, inNamed bool) string {
		var conds []string
		for _, r := range p.Rules {
			if slices.Contains(names, r.Index) == inNamed {
				conds = append(conds, r.cond())
			}
		}
		if len(conds) == 0 {
			return ""
		}
		return " AND NOT (" + strings.Join(conds, " OR ") + ")"
	}
	for _, d := range days {
		names := byDays[d]
		sort.Strings(names)
		cond := "`index` = " + quote(names[0])
		if len(names) > 1 {
			cond = "`index` IN (" + quoteList(names) + ")"
		}
		parts = append(parts, fmt.Sprintf("toDateTime(`_time`) + toIntervalDay(%d) DELETE WHERE %s%s", d, cond, unruled(names, true)))
	}
	if p.DefaultDays > 0 {
		expr := fmt.Sprintf("toDateTime(`_time`) + toIntervalDay(%d) DELETE", p.DefaultDays)
		var conds []string
		if len(named) > 0 {
			conds = append(conds, "`index` NOT IN ("+quoteList(named)+")")
		}
		if x := unruled(named, false); x != "" {
			conds = append(conds, strings.TrimPrefix(x, " AND "))
		}
		if len(conds) > 0 {
			expr += " WHERE " + strings.Join(conds, " AND ")
		}
		parts = append(parts, expr)
	}
	if m := p.moveClause(coldVolume); m != "" {
		parts = append(parts, m)
	}
	return strings.Join(parts, ", ")
}

// neverMoves is the move expression for an index that stays on the
// host's own disks: a DateTime far off but inside the type's range (it
// ends in 2106), so a part holding such an index is never past its move
// time.
const neverMoves = "toDateTime('2105-01-01 00:00:00', 'UTC')"

// moveClause is the TTL clause that moves events to the cold volume:
// toDateTime(_time) plus the hot window, chosen by index where indexes
// have windows of their own. ClickHouse moves a part once every row in
// it is past its time, and a part holds a day of every index, so a day
// moves when the longest window among the indexes in it has passed.
// "" when there is no cold volume or nothing moves.
func (p Policy) moveClause(coldVolume string) string {
	if coldVolume == "" || !p.Moves() {
		return ""
	}
	expr := func(days int) string {
		if days <= 0 {
			return neverMoves
		}
		return fmt.Sprintf("toDateTime(`_time`) + toIntervalDay(%d)", days)
	}
	byDays := map[int][]string{}
	for name, days := range p.Hot {
		byDays[days] = append(byDays[days], name)
	}
	if len(byDays) == 0 {
		return expr(p.HotDays) + " TO VOLUME " + quote(coldVolume)
	}
	var days []int
	for d := range byDays {
		days = append(days, d)
	}
	sort.Ints(days)
	var branches []string
	for _, d := range days {
		names := byDays[d]
		sort.Strings(names)
		cond := "`index` = " + quote(names[0])
		if len(names) > 1 {
			cond = "`index` IN (" + quoteList(names) + ")"
		}
		branches = append(branches, cond+", "+expr(d))
	}
	return "multiIf(" + strings.Join(branches, ", ") + ", " + expr(p.HotDays) + ") TO VOLUME " + quote(coldVolume)
}

// Describe is the policy in a sentence: "default 90 days; _metrics 30
// days, debug forever".
func (p Policy) Describe() string {
	s := "default " + DaysText(p.DefaultDays)
	var names []string
	for name := range p.Indexes {
		names = append(names, name)
	}
	sort.Strings(names)
	var items []string
	for _, n := range names {
		items = append(items, n+" "+DaysText(p.Indexes[n]))
	}
	if len(items) > 0 {
		s += "; " + strings.Join(items, ", ")
	}
	var rules []string
	for _, r := range p.Rules {
		rules = append(rules, r.Describe()+" "+DaysText(r.Days))
	}
	if len(rules) > 0 {
		s += "; rules: " + strings.Join(rules, ", ")
	}
	if len(p.Export) > 0 {
		s += "; exported: " + strings.Join(p.Normalized().Export, ", ")
	}
	return s
}

// SetExport turns an index's export on or off.
func (s *Store) SetExport(index string, on bool) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	p.Export = slices.DeleteFunc(p.Export, func(x string) bool { return x == index })
	if on {
		p.Export = append(p.Export, index)
	}
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// SetRule adds a rule, or changes the days of the rule for the same
// index, sourcetype and host where it stands.
func (s *Store) SetRule(r Rule) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	found := false
	for i := range p.Rules {
		if p.Rules[i].same(r) {
			p.Rules[i].Days, found = r.Days, true
		}
	}
	if !found {
		p.Rules = append(p.Rules, r)
	}
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// UnsetRule removes the rule for an index, sourcetype and host.
func (s *Store) UnsetRule(r Rule) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	n := len(p.Rules)
	p.Rules = slices.DeleteFunc(p.Rules, func(o Rule) bool { return o.same(r) })
	if len(p.Rules) == n {
		return p, fmt.Errorf("no rule for %s", r.Describe())
	}
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// DescribeHot is the hot window in a sentence, "" when the policy has
// none: "hot window 7 days (audit never moves)".
func (p Policy) DescribeHot() string {
	if p.HotDays == 0 && len(p.Hot) == 0 {
		return ""
	}
	s := "hot window " + HotText(p.HotDays)
	var names []string
	for name := range p.Hot {
		names = append(names, name)
	}
	if len(names) == 0 {
		return s
	}
	sort.Strings(names)
	var items []string
	for _, n := range names {
		items = append(items, n+" "+HotText(p.Hot[n]))
	}
	return s + " (" + strings.Join(items, ", ") + ")"
}

// HotText says a hot window the way people do; 0 is "never moves".
func HotText(days int) string {
	if days <= 0 {
		return "never moves"
	}
	return DaysText(days)
}

// DaysText says a number of days the way people do.
func DaysText(days int) string {
	switch {
	case days <= 0:
		return "forever"
	case days == 1:
		return "1 day"
	default:
		return fmt.Sprintf("%d days", days)
	}
}

// ParseDays reads "30", "30d", "forever" or "0".
func ParseDays(s string) (int, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "forever" || s == "never" || s == "0" {
		return 0, nil
	}
	s = strings.TrimSuffix(s, "d")
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 0 || fmt.Sprint(n) != s {
		return 0, fmt.Errorf("%q is not a number of days (30, 30d, or forever)", s)
	}
	if n > MaxDays {
		return 0, fmt.Errorf("%d days is over the most, %d", n, MaxDays)
	}
	return n, nil
}

func quote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func quoteList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = quote(n)
	}
	return strings.Join(q, ", ")
}

// Store is the policy file.
type Store struct {
	st state.Store
	mu sync.Mutex
}

// Open opens the policy in the data directory dir (the files backend),
// seeding index=_metrics with MetricsDefaultDays when no policy exists
// yet.
func Open(dir string) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, err
	}
	return OpenStore(st)
}

// OpenStore is Open on the documents in st.
func OpenStore(st state.Store) (*Store, error) {
	s := &Store{st: st}
	_, exists, err := Read(st)
	if err != nil {
		return nil, err
	}
	if !exists {
		if err := s.write(Policy{Indexes: map[string]int{"_metrics": MetricsDefaultDays}}); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Version is the policy document's version, "" when there is none,
// so a change from outside the engine is noticed without reading it.
func (s *Store) Version() string {
	v, err := s.st.Stat(FileName)
	if err != nil {
		return ""
	}
	return v
}

// Bounded is p with every retention past MaxDays read as 0, forever,
// and the names of what was (Default for the default, an index's name
// otherwise). Releases before 1.2.0 stored up to 36500 days; such a
// number in the table's TTL can reach past 2106 and expire the index at
// once (#155), and it fails Validate, so every later change to the
// policy would be refused. Whoever wrote a hundred years meant "keep
// it", and forever deletes nothing. The hot window and the rules are
// newer than the bound and cannot be stored past it.
func (p Policy) Bounded() (Policy, []string) {
	out := p.Normalized()
	var over []string
	if out.DefaultDays > MaxDays {
		out.DefaultDays = 0
		over = append(over, Default)
	}
	for name, days := range out.Indexes {
		if days > MaxDays {
			out.Indexes[name] = 0
			over = append(over, name)
		}
	}
	sort.Strings(over)
	return out, over
}

// Read reads the policy in st without changing anything; exists says
// whether a policy document is there. A retention stored past MaxDays
// is read as forever (Bounded); the document keeps its number until the
// policy is next saved.
func Read(st state.Store) (p Policy, exists bool, err error) {
	p, _, exists, err = readStored(st)
	return p, exists, err
}

// OverMax names what the stored policy sets past MaxDays, which Read
// reads as forever: for doctor and `upgrade --check` to say so.
func OverMax(st state.Store) []string {
	_, over, _, _ := readStored(st) // best effort: a policy that cannot be read names nothing; Read reports why
	return over
}

// OverMaxDir is OverMax on the data directory dir.
func OverMaxDir(dir string) []string {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil
	}
	return OverMax(st)
}

func readStored(st state.Store) (p Policy, over []string, exists bool, err error) {
	data, _, err := st.Read(FileName)
	if errors.Is(err, state.ErrNotFound) {
		return Policy{}.Normalized(), nil, false, nil
	}
	if err != nil {
		return Policy{}, nil, false, err
	}
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &p); err != nil {
			return Policy{}, nil, true, fmt.Errorf("%s is not valid JSON: %w", FileName, err)
		}
	}
	p, over = p.Bounded()
	return p, over, true, nil
}

// ReadDir is Read on the data directory dir: the files backend, for
// doctor and the installer on the host.
func ReadDir(dir string) (Policy, bool, error) {
	// Read only, inside an os.Root of dir: root reads it (doctor, the
	// storage commands), and the engine's user writes dir (F-417-8).
	return Read(state.OpenFilesReadOnly(dir))
}

// Policy returns the policy.
func (s *Store) Policy() (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	return p, err
}

func (s *Store) write(p Policy) error {
	p = p.Normalized()
	if err := p.Validate(); err != nil {
		return err
	}
	return state.Put(s.st, FileName, p)
}

// Set keeps an index (or Default) for days; 0 is forever.
func (s *Store) Set(index string, days int) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	if index == Default || index == "" {
		p.DefaultDays = days
	} else {
		p.Indexes[index] = days
	}
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// Unset takes an index back to the default.
func (s *Store) Unset(index string) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	if _, ok := p.Indexes[index]; !ok {
		return p, fmt.Errorf("index %s has no retention of its own", index)
	}
	delete(p.Indexes, index)
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// SetHot keeps an index's (or Default's) events on the host's own disks
// for days before the cold tier takes them; 0 is never.
func (s *Store) SetHot(index string, days int) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	if index == Default || index == "" {
		p.HotDays = days
	} else {
		p.Hot[index] = days
	}
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// UnsetHot takes an index's hot window back to the default.
func (s *Store) UnsetHot(index string) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := Read(s.st)
	if err != nil {
		return p, err
	}
	if _, ok := p.Hot[index]; !ok {
		return p, fmt.Errorf("index %s has no hot window of its own", index)
	}
	delete(p.Hot, index)
	if err := s.write(p); err != nil {
		return p, err
	}
	return p, nil
}

// Replace writes a whole policy (the API and a restore).
func (s *Store) Replace(p Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(p)
}
