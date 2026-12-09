// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- lookups, subsearches (docs/LOOKUPS.md) ----------------------------------

// Lookups resolves the lookup tables a search names.
type Lookups interface {
	// Resolve finds a lookup by name, or returns an error that says it
	// does not exist.
	Resolve(name string) (*LookupRef, error)
}

// LookupRef is one lookup as the planner sees it: its fields, the
// ClickHouse table that holds its rows (unqualified, in the search's
// database; empty when there is none, which keeps `lookup` in the
// engine) and a way to read the rows for the engine.
type LookupRef struct {
	Name   string
	Fields []string
	Table  string
	Read   func() (*lookup.Table, error)
	// Def is the lookup's definition (lookup.Definition); nil for the
	// plain lookup.
	Def *lookup.Definition
}

// ErrNoSubsearch is why Build fails when the pipeline has a subsearch and
// the options give nothing to run it with.
var ErrNoSubsearch = errors.New("subsearches cannot run here")

// ErrNeedsClickHouse is why RunStatic refuses a pipeline that reads
// events: only ClickHouse has them.
var ErrNeedsClickHouse = errors.New("needs ClickHouse")

// StaticLookups holds lookup tables in memory, for tests and for places
// without a store. Each is also named as a ClickHouse table,
// lookup_<name>, so plans compile the same way as against a store.
type StaticLookups map[string]*lookup.Table

// Resolve implements Lookups.
func (s StaticLookups) Resolve(name string) (*LookupRef, error) {
	t, ok := s[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", lookup.ErrNotFound, name)
	}
	return &LookupRef{Name: name, Fields: t.Fields, Table: lookup.TableName(name), Read: func() (*lookup.Table, error) { return t, nil }, Def: t.Def}, nil
}

// LoadLookupDir reads every .csv in a directory as a lookup named after
// the file, with the definition in <name>.def.json beside it when there
// is one. A missing directory is no lookups.
func LoadLookupDir(dir string) (StaticLookups, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return StaticLookups{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := StaticLookups{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".csv") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name())) // #nosec G304 -- a lookup file in the lookups directory, listed by ReadDir
		if err != nil {
			return nil, err
		}
		t, err := lookup.Parse(e.Name(), f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		defPath := filepath.Join(dir, strings.TrimSuffix(e.Name(), ".csv")+".def.json")
		if data, err := os.ReadFile(defPath); err == nil { // #nosec G304 -- a lookup's definition in the lookups directory
			var def lookup.Definition
			if err := json.Unmarshal(data, &def); err != nil {
				return nil, fmt.Errorf("%s: %w", defPath, err)
			}
			if t.Def, err = def.Normalize(t.Fields); err != nil {
				return nil, fmt.Errorf("%s: %w", defPath, err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		out[t.Name] = t
	}
	return out, nil
}

func (o *Options) resolve(name string) (*LookupRef, error) {
	if o.Lookups == nil {
		return nil, errors.New("no lookups are available here")
	}
	name, err := lookup.CleanName(name)
	if err != nil {
		return nil, err
	}
	return o.Lookups.Resolve(name)
}

// chsqlLookup is the resolver the SQL compiler gets.
func (o *Options) chsqlLookup() func(string) (*chsql.LookupDef, error) {
	if o.Lookups == nil {
		return nil
	}
	return func(name string) (*chsql.LookupDef, error) {
		ref, err := o.resolve(name)
		if err != nil {
			return nil, err
		}
		return lookupDef(ref), nil
	}
}

// lookupDef is what the SQL compiler needs of a lookup: its table, and
// from its definition whether the join can do it.
func lookupDef(ref *LookupRef) *chsql.LookupDef {
	d := &chsql.LookupDef{Name: ref.Name, Fields: ref.Fields, Table: ref.Table}
	if def := ref.Def; def != nil {
		d.CaseInsensitive = def.CaseInsensitive
		if def.MinMatches >= 1 {
			d.Default = &def.DefaultMatch
		}
		if ok, why := def.SQLable(); !ok {
			d.InProcess = why
		}
	}
	return d
}

// lookupRows are an inputlookup's rows: the table's, from Start, at most
// Max of them, those Where matches.
func lookupRows(t *lookup.Table, c *spl.InputlookupCmd) (*exec.Table, error) {
	out := TableOf(t)
	if c.Start > 0 {
		out.Rows = out.Rows[min(c.Start, len(out.Rows)):]
	}
	if c.Max > 0 && len(out.Rows) > c.Max {
		out.Rows = out.Rows[:c.Max]
	}
	if c.Where != nil {
		return (&exec.Search{Expr: c.Where}).Apply(out)
	}
	return out, nil
}

// subsearch runs a bracketed pipeline under the account's subsearch
// limits and returns its rows.
func (o *Options) subsearch(p *spl.Pipeline) (*exec.Table, error) {
	return o.subsearchWith(p, SubsearchLimits{})
}

// subsearchWith runs a bracketed pipeline under a command's own limits.
func (o *Options) subsearchWith(p *spl.Pipeline, lim SubsearchLimits) (*exec.Table, error) {
	if o.RunSubsearch == nil {
		return nil, ErrNoSubsearch
	}
	return o.RunSubsearch(p, lim)
}

// step builds the engine step for a command that runs in-process,
// resolving what lookup, join and append need.
func (o *Options) step(cmd spl.Command, env *exec.Env) (exec.Step, error) {
	switch c := cmd.(type) {
	case *spl.LookupCmd:
		return o.lookupStep(c, "", env)
	case *chsql.GuardedLookup:
		return o.lookupStep(c.LookupCmd, c.Sourcetype, env)
	case *spl.InputlookupCmd:
		if !c.Append {
			return nil, errors.New("inputlookup is only allowed as the first command, or with append=true")
		}
		ref, err := o.resolve(c.Table)
		if err != nil {
			return nil, fmt.Errorf("inputlookup: %w", err)
		}
		t, err := ref.Read()
		if err != nil {
			return nil, fmt.Errorf("inputlookup %s: %w", ref.Name, err)
		}
		rows, err := lookupRows(t, c)
		if err != nil {
			return nil, fmt.Errorf("inputlookup %s: %w", ref.Name, err)
		}
		return &exec.Append{Right: rows}, nil
	case *spl.JoinCmd:
		right, err := o.subsearch(c.Pipeline)
		if err != nil {
			return nil, fmt.Errorf("join: %w", err)
		}
		return &exec.Join{Type: c.Type, Overwrite: c.Overwrite, Max: c.Max, UseTime: c.UseTime, Earlier: c.Earlier, Fields: c.Fields, Right: right}, nil
	case *spl.AppendCmd:
		right, err := o.subsearchWith(c.Pipeline, SubsearchLimits{Rows: c.MaxOut, Timeout: time.Duration(c.MaxTime) * time.Second})
		if err != nil {
			return nil, fmt.Errorf("append: %w", err)
		}
		return &exec.Append{Right: right}, nil
	case *spl.AppendcolsCmd:
		right, err := o.subsearchWith(c.Pipeline, SubsearchLimits{Rows: c.MaxOut, Timeout: time.Duration(c.MaxTime) * time.Second})
		if err != nil {
			return nil, fmt.Errorf("appendcols: %w", err)
		}
		return &exec.AppendCols{Override: c.Override, Right: right}, nil
	case *spl.UnionCmd:
		u := &exec.Union{Name: "union"}
		for i, d := range c.Datasets {
			t, err := o.subsearchWith(d, SubsearchLimits{Rows: c.MaxOut, Timeout: time.Duration(c.MaxTime) * time.Second})
			if err != nil {
				return nil, fmt.Errorf("union, search %d: %w", i+1, err)
			}
			u.Datasets = append(u.Datasets, t)
		}
		return u, nil
	case *spl.AppendpipeCmd:
		a := &exec.AppendPipe{}
		for _, sc := range c.Pipeline.Commands {
			s, err := o.step(sc, env)
			if err != nil {
				return nil, fmt.Errorf("appendpipe: %w", err)
			}
			a.Steps = append(a.Steps, s)
		}
		return a, nil
	}
	return exec.FromCommand(cmd, env)
}

// lookupStep is a lookup in the engine; with a sourcetype, an automatic
// lookup that only that sourcetype's rows take.
func (o *Options) lookupStep(c *spl.LookupCmd, sourcetype string, env *exec.Env) (exec.Step, error) {
	ref, err := o.resolve(c.Table)
	if err != nil {
		return nil, fmt.Errorf("lookup: %w", err)
	}
	t, err := ref.Read()
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", ref.Name, err)
	}
	return &exec.Lookup{Table: t, Keys: c.Keys, Outputs: lookupOutputs(c, t.Fields), OutputNew: c.OutputNew, Loc: env.Loc, Sourcetype: sourcetype}, nil
}

// lookupOutputs is the command's OUTPUT list, or every field of the table
// that is not a key when it has none.
func lookupOutputs(c *spl.LookupCmd, fields []string) []spl.LookupField {
	if len(c.Outputs) > 0 {
		return c.Outputs
	}
	var out []spl.LookupField
	for _, f := range fields {
		isKey := false
		for _, k := range c.Keys {
			if k.Lookup == f {
				isKey = true
			}
		}
		if !isKey {
			out = append(out, spl.LookupField{Lookup: f, Local: f})
		}
	}
	return out
}

// resolveSubsearches runs every [subsearch] inside the pipeline's search
// commands and puts the search terms it yields in its place: one
// field="value" AND ... per row, the rows ORed. It returns the pipeline
// with those commands replaced; the commands with no subsearch are shared.
func (o *Options) resolveSubsearches(p *spl.Pipeline) (*spl.Pipeline, error) {
	out := &spl.Pipeline{Commands: make([]spl.Command, len(p.Commands))}
	for i, cmd := range p.Commands {
		out.Commands[i] = cmd
		switch c := cmd.(type) {
		case *spl.WhereCmd:
			if hasSubsearchVal(c.Expr) {
				e, err := o.resolveEval(c.Expr)
				if err != nil {
					return nil, err
				}
				out.Commands[i] = &spl.WhereCmd{Expr: e}
			}
			continue
		case *spl.EvalCmd:
			assigns := make([]spl.Assign, len(c.Assigns))
			changed := false
			for j, a := range c.Assigns {
				assigns[j] = a
				if !hasSubsearchVal(a.Expr) {
					continue
				}
				e, err := o.resolveEval(a.Expr)
				if err != nil {
					return nil, err
				}
				assigns[j].Expr, changed = e, true
			}
			if changed {
				out.Commands[i] = &spl.EvalCmd{Assigns: assigns}
			}
			continue
		}
		s, ok := cmd.(*spl.SearchCmd)
		if !ok || !hasSubsearch(s.Expr) {
			continue
		}
		e, err := o.resolveExpr(s.Expr)
		if err != nil {
			return nil, err
		}
		out.Commands[i] = &spl.SearchCmd{Expr: e, Earliest: s.Earliest, Latest: s.Latest}
	}
	return out, nil
}

func hasSubsearch(e spl.SearchExpr) bool {
	switch x := e.(type) {
	case *spl.AndExpr:
		for _, t := range x.Terms {
			if hasSubsearch(t) {
				return true
			}
		}
	case *spl.OrExpr:
		for _, t := range x.Terms {
			if hasSubsearch(t) {
				return true
			}
		}
	case *spl.NotExpr:
		return hasSubsearch(x.X)
	case *spl.SubsearchExpr:
		return true
	}
	return false
}

func (o *Options) resolveExpr(e spl.SearchExpr) (spl.SearchExpr, error) {
	switch x := e.(type) {
	case *spl.AndExpr:
		terms, err := o.resolveTerms(x.Terms)
		if err != nil {
			return nil, err
		}
		return &spl.AndExpr{Terms: terms}, nil
	case *spl.OrExpr:
		terms, err := o.resolveTerms(x.Terms)
		if err != nil {
			return nil, err
		}
		return &spl.OrExpr{Terms: terms}, nil
	case *spl.NotExpr:
		inner, err := o.resolveExpr(x.X)
		if err != nil {
			return nil, err
		}
		return &spl.NotExpr{X: inner}, nil
	case *spl.SubsearchExpr:
		t, err := o.subsearch(x.Pipeline)
		if err != nil {
			return nil, fmt.Errorf("subsearch: %w", err)
		}
		return ExprOf(t)
	}
	return e, nil
}

func (o *Options) resolveTerms(terms []spl.SearchExpr) ([]spl.SearchExpr, error) {
	out := make([]spl.SearchExpr, len(terms))
	for i, t := range terms {
		e, err := o.resolveExpr(t)
		if err != nil {
			return nil, err
		}
		out[i] = e
	}
	return out, nil
}

func hasSubsearchVal(e spl.Expr) bool {
	switch x := e.(type) {
	case *spl.SubsearchVal:
		return true
	case *spl.Binary:
		return hasSubsearchVal(x.L) || hasSubsearchVal(x.R)
	case *spl.Unary:
		return hasSubsearchVal(x.X)
	case *spl.Call:
		for _, a := range x.Args {
			if hasSubsearchVal(a) {
				return true
			}
		}
	}
	return false
}

// resolveEval runs the subsearches in an eval or where expression and
// puts what each returns in its place, as an expression: the search
// terms it gives (ExprOf) read as eval (EvalOf).
func (o *Options) resolveEval(e spl.Expr) (spl.Expr, error) {
	switch x := e.(type) {
	case *spl.SubsearchVal:
		t, err := o.subsearch(x.Pipeline)
		if err != nil {
			return nil, fmt.Errorf("subsearch: %w", err)
		}
		se, err := ExprOf(t)
		if err != nil {
			return nil, fmt.Errorf("subsearch: %w", err)
		}
		return EvalOf(se)
	case *spl.Binary:
		l, err := o.resolveEval(x.L)
		if err != nil {
			return nil, err
		}
		r, err := o.resolveEval(x.R)
		if err != nil {
			return nil, err
		}
		return &spl.Binary{Op: x.Op, L: l, R: r}, nil
	case *spl.Unary:
		inner, err := o.resolveEval(x.X)
		if err != nil {
			return nil, err
		}
		return &spl.Unary{Op: x.Op, X: inner}, nil
	case *spl.Call:
		c := &spl.Call{Func: x.Func, Args: make([]spl.Expr, len(x.Args))}
		for i, a := range x.Args {
			r, err := o.resolveEval(a)
			if err != nil {
				return nil, err
			}
			c.Args[i] = r
		}
		return c, nil
	}
	return e, nil
}

// EvalOf reads search terms a subsearch returned as an eval expression:
// field="value" a comparison, a bare value a literal (a number when it
// reads as one), AND, OR and NOT as themselves, a value with * a like(),
// and no terms (NOT (), no rows) false.
func EvalOf(e spl.SearchExpr) (spl.Expr, error) {
	lit := func(v string) spl.Expr {
		// Only a finite number is a number: nan and inf in the data
		// stay text, which the compiler quotes.
		if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return &spl.NumLit{Text: v, Value: f}
		}
		return &spl.StrLit{Value: v}
	}
	fold := func(op string, terms []spl.SearchExpr, empty bool) (spl.Expr, error) {
		if len(terms) == 0 {
			return &spl.Call{Func: strconv.FormatBool(empty)}, nil
		}
		out, err := EvalOf(terms[0])
		if err != nil {
			return nil, err
		}
		for _, t := range terms[1:] {
			r, err := EvalOf(t)
			if err != nil {
				return nil, err
			}
			out = &spl.Binary{Op: op, L: out, R: r}
		}
		return out, nil
	}
	switch x := e.(type) {
	case *spl.OrExpr:
		return fold("OR", x.Terms, false)
	case *spl.AndExpr:
		return fold("AND", x.Terms, true)
	case *spl.NotExpr:
		inner, err := EvalOf(x.X)
		if err != nil {
			return nil, err
		}
		return &spl.Unary{Op: "NOT", X: inner}, nil
	case *spl.TermExpr:
		return lit(x.Value), nil
	case *spl.CmpExpr:
		field := &spl.FieldRef{Name: x.Field}
		if !x.Quoted && strings.Contains(x.Value, "*") && (x.Op == "=" || x.Op == "!=") {
			like := &spl.Binary{Op: "LIKE", L: field, R: &spl.StrLit{Value: strings.ReplaceAll(x.Value, "*", "%")}}
			if x.Op == "!=" {
				return &spl.Unary{Op: "NOT", X: like}, nil
			}
			return like, nil
		}
		return &spl.Binary{Op: x.Op, L: field, R: lit(x.Value)}, nil
	case *spl.InExpr:
		var terms []spl.SearchExpr
		for _, v := range x.Values {
			terms = append(terms, &spl.CmpExpr{Field: x.Field, Op: "=", Value: v})
		}
		return fold("OR", terms, false)
	}
	return nil, fmt.Errorf("the subsearch returned search text that is not an expression: %s", spl.FormatSearch(e))
}

// noMatch is the search expression that matches nothing: an OR of no terms.
var noMatch = &spl.OrExpr{}

// ExprOf turns a subsearch's rows into search terms, as Splunk's format
// does: every field of a row ANDed into field="value" (fields whose
// names start with an underscore left out; a `search` or `query` field
// taken as search text), the rows ORed. No rows is a search that matches
// nothing.
func ExprOf(t *exec.Table) (spl.SearchExpr, error) {
	or := &spl.OrExpr{}
	for _, row := range t.Rows {
		var terms []spl.SearchExpr
		for _, c := range t.Columns {
			v, ok := row[c]
			if !ok || v == nil {
				continue
			}
			s := exec.Format(v)
			if s == "" {
				continue
			}
			switch {
			case c == "search" || c == "query":
				e, err := parseTerms(s)
				if err != nil {
					return nil, err
				}
				terms = append(terms, e)
			case strings.HasPrefix(c, "_"):
				continue
			default:
				terms = append(terms, &spl.CmpExpr{Field: c, Op: "=", Value: s, Quoted: true})
			}
		}
		switch len(terms) {
		case 0:
		case 1:
			or.Terms = append(or.Terms, terms[0])
		default:
			or.Terms = append(or.Terms, &spl.AndExpr{Terms: terms})
		}
	}
	if len(or.Terms) == 1 {
		return or.Terms[0], nil
	}
	return or, nil
}

// parseTerms reads search text a subsearch returned (return, format).
func parseTerms(s string) (spl.SearchExpr, error) {
	if strings.TrimSpace(s) == "NOT ()" {
		return noMatch, nil // what return and format give for no rows
	}
	// The text is data: parsed as it is, a backtick in it never calls a
	// macro, and its length is bounded by the subsearch's rows.
	p, err := spl.ParseExpanded("search " + s)
	if err != nil {
		return nil, fmt.Errorf("the subsearch returned search text that does not parse: %w", err)
	}
	first, ok := p.Commands[0].(*spl.SearchCmd)
	if !ok || len(p.Commands) != 1 {
		return nil, errors.New("the subsearch returned search text with a pipe in it")
	}
	if first.Expr == nil {
		return &spl.TermExpr{Value: "*"}, nil
	}
	return first.Expr, nil
}

// RunStatic runs a pipeline that starts from a lookup (`| inputlookup
// <table> | ...`) in the engine alone, with no ClickHouse: the rows come
// from the lookup's contents and every command runs in-process. It is
// what tests run subsearches with; the search package runs them against
// ClickHouse.
func RunStatic(p *spl.Pipeline, opts Options) (*exec.Table, error) {
	if len(p.Commands) == 0 {
		return nil, errors.New("empty pipeline")
	}
	first, ok := p.Commands[0].(*spl.InputlookupCmd)
	made, generated := p.Commands[0].(*spl.MakeresultsCmd)
	if !ok && !generated {
		return nil, fmt.Errorf("%w: only a search that starts with inputlookup or makeresults can run without it, not one starting with %s", ErrNeedsClickHouse, p.Commands[0].Name())
	}
	resolved, err := opts.resolveSubsearches(p)
	if err != nil {
		return nil, err
	}
	earliest, latest, err := opts.timeRange()
	if err != nil {
		return nil, err
	}
	var table *exec.Table
	if generated {
		table = exec.MakeresultsTable(made, opts.Now)
	} else {
		ref, err := opts.resolve(first.Table)
		if err != nil {
			return nil, fmt.Errorf("inputlookup: %w", err)
		}
		t, err := ref.Read()
		if err != nil {
			return nil, fmt.Errorf("inputlookup %s: %w", ref.Name, err)
		}
		if table, err = lookupRows(t, first); err != nil {
			return nil, fmt.Errorf("inputlookup %s: %w", ref.Name, err)
		}
	}
	env := &exec.Env{Now: opts.Now, Loc: opts.TimeZone, Earliest: earliest, Latest: latest, MaxBuckets: opts.maxBuckets()}
	var steps []exec.Step
	for _, cmd := range resolved.Commands[1:] {
		step, err := opts.step(cmd, env)
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	return exec.Run(table, steps)
}

// TableOf is a lookup's rows as the engine holds them.
func TableOf(t *lookup.Table) *exec.Table {
	out := &exec.Table{Columns: append([]string(nil), t.Fields...), Rows: make([]exec.Row, 0, len(t.Rows))}
	for _, r := range t.Rows {
		row := make(exec.Row, len(t.Fields))
		for i, f := range t.Fields {
			row[f] = r[i]
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

// LookupOf is a results table as a lookup: every value a string, the
// columns in order (what outputlookup writes). Internal columns, whose
// names start with an underscore, are left out unless they are all there is.
func LookupOf(name string, t *exec.Table) (*lookup.Table, error) {
	name, err := lookup.CleanName(name)
	if err != nil {
		return nil, err
	}
	var fields []string
	for _, c := range t.Columns {
		if !strings.HasPrefix(c, "_") || c == lookup.KeyField { // a KV store lookup's key goes back in
			fields = append(fields, c)
		}
	}
	if len(fields) == 0 {
		fields = append(fields, t.Columns...)
	}
	sort.SliceStable(fields, func(i, j int) bool { return false }) // keep the column order
	out := &lookup.Table{Name: name, Fields: fields, Rows: make([][]string, 0, len(t.Rows))}
	for _, r := range t.Rows {
		row := make([]string, len(fields))
		for i, f := range fields {
			if v, ok := r[f]; ok && v != nil {
				row[i] = exec.Format(v)
			}
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}
