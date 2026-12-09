// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package macro is search macros (docs/SEARCH.md, "Macros"; D131-6): a
// named piece of search text used in a query as `name` or `name(a, b)`,
// defined with $arg$ placeholders for its arguments, and expanded before
// the query is parsed. Macros are shared by the tenant, kept in
// macros.json on the engine's state, and written by macros.write.
package macro

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// File is the store's document.
const File = "macros.json"

// Limits.
const (
	MaxDepth       = 10
	MaxArgs        = 10
	MaxDefinition  = 20000
	MaxDescription = 2000
	MaxMacros      = 1000
)

// MaxExpanded bounds an expanded query, so a macro that doubles itself
// ten deep cannot make a query of gigabytes: the length a search may be
// once its macros are expanded (spl.MaxQueryBytes, 64 KiB unless the
// host sets LOGLINE_SEARCH_MAX_QUERY_BYTES). Expansion stops as soon as
// it would pass it, before it builds the text.
func MaxExpanded() int { return int(spl.MaxQueryBytes()) }

var (
	nameRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,63}$`)
	argRe  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)
	callRe = regexp.MustCompile(`(?s)^\s*([A-Za-z0-9_][A-Za-z0-9_.-]*)\s*(?:\((.*)\))?\s*$`)
)

// Macro is one definition.
type Macro struct {
	Name string `json:"name"`
	// Args are the argument names, in the order a call gives them; a
	// macro is known by its name and how many arguments it takes, so
	// web_errors and web_errors(1) are two macros.
	Args        []string  `json:"args,omitempty"`
	Definition  string    `json:"definition"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
}

// ID is how a macro is known: its name, or name(n) when it takes n
// arguments.
func (m Macro) ID() string { return id(m.Name, len(m.Args)) }

func id(name string, n int) string {
	if n == 0 {
		return name
	}
	return fmt.Sprintf("%s(%d)", name, n)
}

// Errors.
var (
	ErrNotFound = errors.New("no such macro")
	ErrConflict = errors.New("the macro changed since it was loaded; reload and try again")
)

// ValidationError is a macro the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &ValidationError{Msg: fmt.Sprintf(format, a...)} }

// Validate normalizes and checks a macro.
func (m *Macro) Validate() error {
	m.Name = strings.ToLower(strings.TrimSpace(m.Name))
	m.Definition = strings.TrimSpace(m.Definition)
	m.Description = strings.TrimSpace(m.Description)
	if !nameRe.MatchString(m.Name) {
		return invalid("name %q: lower-case letters, digits, dots, dashes and underscores, up to 64", m.Name)
	}
	if len(m.Args) > MaxArgs {
		return invalid("at most %d arguments", MaxArgs)
	}
	args := make([]string, 0, len(m.Args))
	for _, a := range m.Args {
		a = strings.ToLower(strings.TrimSpace(a))
		if !argRe.MatchString(a) {
			return invalid("argument %q: a lower-case letter or underscore, then letters, digits and underscores, up to 32", a)
		}
		if slices.Contains(args, a) {
			return invalid("argument %q twice", a)
		}
		args = append(args, a)
	}
	m.Args = args
	if len(m.Args) == 0 {
		m.Args = nil
	}
	if m.Definition == "" {
		return invalid("a definition is required")
	}
	if len(m.Definition) > MaxDefinition {
		return invalid("the definition is longer than %d characters", MaxDefinition)
	}
	if len(m.Description) > MaxDescription {
		return invalid("the description is longer than %d characters", MaxDescription)
	}
	for _, a := range m.Args {
		if !strings.Contains(m.Definition, "$"+a+"$") {
			return invalid("the definition does not use the argument %s (as $%s$)", a, a)
		}
	}
	if _, err := segments(m.Definition); err != nil {
		return invalid("definition: %v", err)
	}
	return nil
}

// ---- the store -----------------------------------------------------------------

// Store keeps the macros in File on the engine's state.
type Store struct {
	st  state.Store
	mu  sync.Mutex
	Now func() time.Time
}

// OpenStore opens the store on st.
func OpenStore(st state.Store) *Store { return &Store{st: st, Now: time.Now} }

func (s *Store) load() ([]Macro, error) {
	var all []Macro
	if err := state.Get(s.st, File, &all); err != nil {
		return nil, err
	}
	return all, nil
}

// List returns every macro, by id.
func (s *Store) List() ([]Macro, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID() < all[j].ID() })
	if all == nil {
		all = []Macro{}
	}
	return all, nil
}

// Get returns one macro by id.
func (s *Store) Get(mid string) (Macro, error) {
	all, err := s.List()
	if err != nil {
		return Macro{}, err
	}
	for _, m := range all {
		if m.ID() == mid {
			return m, nil
		}
	}
	return Macro{}, ErrNotFound
}

// Put creates or replaces the macro with m's id. updatedAt, when not
// zero, must be the stored one's, so two people editing do not overwrite
// each other unseen.
func (s *Store) Put(m Macro, by string, updatedAt time.Time) (Macro, bool, error) {
	if err := m.Validate(); err != nil {
		return Macro{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Macro{}, false, err
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	m.UpdatedAt, m.UpdatedBy = now, by
	for i, old := range all {
		if old.ID() != m.ID() {
			continue
		}
		if !updatedAt.IsZero() && !updatedAt.Equal(old.UpdatedAt) {
			return Macro{}, false, ErrConflict
		}
		m.CreatedAt = old.CreatedAt
		all[i] = m
		return m, false, state.Put(s.st, File, all)
	}
	if len(all) >= MaxMacros {
		return Macro{}, false, invalid("at most %d macros", MaxMacros)
	}
	m.CreatedAt = now
	all = append(all, m)
	return m, true, state.Put(s.st, File, all)
}

// Delete removes a macro by id.
func (s *Store) Delete(mid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return err
	}
	for i, m := range all {
		if m.ID() == mid {
			return state.Put(s.st, File, slices.Delete(all, i, i+1))
		}
	}
	return ErrNotFound
}

// Replace sets every macro at once, for a restore of the configuration
// history; each is validated and the times are kept as given.
func (s *Store) Replace(all []Macro, by string) error {
	seen := map[string]bool{}
	now := s.Now().UTC().Truncate(time.Millisecond)
	for i := range all {
		if err := all[i].Validate(); err != nil {
			return fmt.Errorf("%s: %w", all[i].Name, err)
		}
		if seen[all[i].ID()] {
			return fmt.Errorf("macro %s twice", all[i].ID())
		}
		seen[all[i].ID()] = true
		if all[i].CreatedAt.IsZero() {
			all[i].CreatedAt = now
		}
		all[i].UpdatedAt, all[i].UpdatedBy = now, by
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if all == nil {
		all = []Macro{}
	}
	return state.Put(s.st, File, all)
}

// Expand replaces every macro call in q with its definition, using the
// store's macros as they are now.
func (s *Store) Expand(q string) (string, error) {
	if !strings.ContainsRune(q, '`') {
		return q, nil
	}
	all, err := s.List()
	if err != nil {
		return "", err
	}
	return Expand(q, all)
}

// ---- expansion -------------------------------------------------------------------

// segment is a piece of a query: text, or a macro call (the text between
// two backticks outside a double-quoted string).
type segment struct {
	text string
	call bool
}

// segments splits q at its macro calls. A backtick inside a double-quoted
// string is the string's; one with no partner is an error.
func segments(q string) ([]segment, error) {
	var out []segment
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case inQuote && c == '\\' && i+1 < len(q):
			b.WriteByte(c)
			b.WriteByte(q[i+1])
			i++
		case c == '"':
			inQuote = !inQuote
			b.WriteByte(c)
		case c == '`' && !inQuote:
			end := strings.IndexByte(q[i+1:], '`')
			if end < 0 {
				return nil, errors.New("a backtick with no closing backtick: a macro is written `name` or `name(a, b)`")
			}
			if b.Len() > 0 {
				out = append(out, segment{text: b.String()})
				b.Reset()
			}
			out = append(out, segment{text: q[i+1 : i+1+end], call: true})
			i += end + 1
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 {
		out = append(out, segment{text: b.String()})
	}
	return out, nil
}

// parseCall reads `name` or `name(a, b)` into the name and the
// arguments, split at commas outside quotes and brackets.
func parseCall(text string) (string, []string, error) {
	m := callRe.FindStringSubmatch(text)
	if m == nil {
		return "", nil, fmt.Errorf("`%s` is not a macro call: write `name` or `name(a, b)`", strings.TrimSpace(text))
	}
	name := strings.ToLower(m[1])
	if !strings.Contains(text, "(") {
		return name, nil, nil
	}
	inner := m[2]
	if strings.TrimSpace(inner) == "" {
		return name, nil, nil
	}
	var args []string
	depth, quote := 0, false
	start := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case quote && c == '\\' && i+1 < len(inner):
			i++
		case c == '"':
			quote = !quote
		case quote:
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case c == ',' && depth == 0:
			args = append(args, strings.TrimSpace(inner[start:i]))
			start = i + 1
		}
	}
	args = append(args, strings.TrimSpace(inner[start:]))
	return name, args, nil
}

// Expand replaces every macro call in q with its definition from defs,
// the arguments put in for $arg$, the result expanded again, up to
// MaxDepth deep. An unknown macro, a macro that uses itself and too deep
// a chain are errors that name the macro.
func Expand(q string, defs []Macro) (string, error) {
	if !strings.ContainsRune(q, '`') {
		return q, nil
	}
	byID := make(map[string]Macro, len(defs))
	for _, m := range defs {
		byID[m.ID()] = m
	}
	out, err := expand(q, byID, nil, 0)
	if err != nil {
		return "", err
	}
	return out, nil
}

// tooLong is the error for an expansion past MaxExpanded.
func tooLong() error {
	return fmt.Errorf("the query is longer than %d bytes once its macros are expanded", MaxExpanded())
}

// substitutedLen is the length of def once $name$ is replaced by arg,
// computed without building it.
func substitutedLen(def, name, arg string) int {
	return len(def) + strings.Count(def, "$"+name+"$")*(len(arg)-len(name)-2)
}

// expand expands the macro calls in q. before is how much of the whole
// expanded query is written already, outside q, so every level checks
// the running total against MaxExpanded before it builds more.
func expand(q string, byID map[string]Macro, chain []string, before int) (string, error) {
	segs, err := segments(q)
	if err != nil {
		return "", err
	}
	limit := MaxExpanded()
	var b strings.Builder
	for _, s := range segs {
		if !s.call {
			if before+b.Len()+len(s.text) > limit {
				return "", tooLong()
			}
			b.WriteString(s.text)
			continue
		}
		name, args, err := parseCall(s.text)
		if err != nil {
			return "", err
		}
		mid := id(name, len(args))
		m, ok := byID[mid]
		if !ok {
			return "", fmt.Errorf("unknown macro `%s`%s", mid, others(name, byID))
		}
		if slices.Contains(chain, mid) {
			return "", fmt.Errorf("macro %s uses itself (%s)", mid, strings.Join(append(chain, mid), " -> "))
		}
		if len(chain) >= MaxDepth {
			return "", fmt.Errorf("macros nested more than %d deep (%s)", MaxDepth, strings.Join(append(chain, mid), " -> "))
		}
		// Each argument put in is checked before the text is built, and
		// the definition is expanded with what is written so far counted.
		def := m.Definition
		for i, a := range m.Args {
			if before+b.Len()+substitutedLen(def, a, args[i]) > limit {
				return "", tooLong()
			}
			def = strings.ReplaceAll(def, "$"+a+"$", args[i])
		}
		inner, err := expand(def, byID, append(slices.Clone(chain), mid), before+b.Len())
		if err != nil {
			return "", err
		}
		if before+b.Len()+len(inner) > limit {
			return "", tooLong()
		}
		b.WriteString(inner)
	}
	return b.String(), nil
}

// others names the macros with the same name and other arities, for an
// unknown-macro error.
func others(name string, byID map[string]Macro) string {
	var ids []string
	for k, m := range byID {
		if m.Name == name {
			ids = append(ids, k)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	return " (there is " + strings.Join(ids, ", ") + ")"
}

// References are the ids of the macros q calls directly, for the check
// that a macro in use is not deleted; a query that does not split is
// taken to call none.
func References(q string) []string {
	segs, err := segments(q)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range segs {
		if !s.call {
			continue
		}
		if name, args, err := parseCall(s.text); err == nil {
			if mid := id(name, len(args)); !slices.Contains(out, mid) {
				out = append(out, mid)
			}
		}
	}
	return out
}
