// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

// The tests below hold the line between what a search writes and the SQL
// it compiles to: every string, field name and number a search carries
// reaches ClickHouse inside a quoted literal or a quoted identifier, or as
// text the compiler formatted itself, never as SQL of its own.

// marker is in every hostile value; outside a quoted literal or a quoted
// identifier it means the value escaped into the statement.
const marker = "zqx"

// stringPayloads are hostile string values: each tries to close the
// literal or identifier it lands in, or to start a comment.
var stringPayloads = []string{
	`zqx') OR 1 = 1 OR ('zqx`,
	`zqx\') OR 1 = 1 -- zqx`,
	`zqx'' OR zqx`,
	"zqx` zqx",
	"zqx\\` zqx",
	`zqx" zqx`,
	`0) + length((SELECT zqx FROM system.one)) + round(0, 0`,
	`1; SELECT zqx`,
	`zqx\`,
	"zqx\n) zqx /* zqx",
	`%zqx_*`,
	`$.zqx') zqx`,
}

// wordPayloads are hostile field names that lex as one word in a search:
// no space, parenthesis, quote, comma or pipe.
var wordPayloads = []string{
	"zqx`;--zqx",
	"zqx'zqx",
	"zqx\\`zqx",
	"zqx/*zqx",
	"zqx'--zqx",
}

// quotedNamePayloads are hostile field names in eval's single quotes,
// which hold anything but a single quote.
var quotedNamePayloads = []string{
	"zqx` + 1 -- zqx",
	"zqx\\` zqx",
	`zqx") zqx`,
	"zqx`.`zqx",
}

// sqlConfined checks that a statement keeps every hostile value inside a
// quoted literal or identifier: the marker never appears outside one,
// every literal and identifier is closed, there is no comment, and the
// parentheses balance. It reads ClickHouse's quoting: '...' and `...`
// and "..." with backslash escapes and the quote doubled.
func sqlConfined(sql string) error {
	lower := strings.ToLower(sql)
	depth := 0
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		switch {
		case c == '\'' || c == '`' || c == '"':
			end, ok := quotedEnd(lower, i)
			if !ok {
				return fmt.Errorf("the quote at %d is never closed", i)
			}
			i = end
		case strings.HasPrefix(lower[i:], "--"), strings.HasPrefix(lower[i:], "/*"), c == '#':
			return fmt.Errorf("a comment at %d: %q", i, excerpt(sql, i))
		case strings.HasPrefix(lower[i:], marker):
			return fmt.Errorf("a value outside quotes at %d: %q", i, excerpt(sql, i))
		case c == ';':
			return fmt.Errorf("a second statement at %d: %q", i, excerpt(sql, i))
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("a parenthesis closed before it opened at %d: %q", i, excerpt(sql, i))
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("%d parentheses left open", depth)
	}
	return nil
}

// quotedEnd returns the index of the quote that closes the one at start.
func quotedEnd(s string, start int) (int, bool) {
	q := s[start]
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			if i+1 < len(s) && s[i+1] == q {
				i++
				continue
			}
			return i, true
		}
	}
	return 0, false
}

func excerpt(s string, i int) string {
	lo, hi := max(0, i-40), min(len(s), i+40)
	return s[lo:hi]
}

// The checker itself: it finds what it is meant to find.
func TestSQLConfinedChecker(t *testing.T) {
	good := []string{
		"SELECT 'zqx'' OR 1' AS `zqx`",
		"SELECT 'a\\'zqx' FROM t WHERE (x = 1)",
		"SELECT \"zqx\" FROM t",
	}
	for _, s := range good {
		if err := sqlConfined(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{
		"SELECT round(x, 0) + zqx",
		"SELECT 'a' -- zqx",
		"SELECT 'a",
		"SELECT (1",
		"SELECT 1)",
		"SELECT 1; SELECT 2",
		"SELECT 1 /* x */",
	}
	for _, s := range bad {
		if err := sqlConfined(s); err == nil {
			t.Errorf("%s: no error", s)
		}
	}
}

// buildSQL plans a query under opts and returns its SQL; ok is false
// when the query is refused (a parse or plan error), which is a fine
// answer to a hostile value. A panic is not.
func buildSQL(t *testing.T, query string, opts Options) (sql string, ok bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%q: panic: %v", query, r)
			ok = false
		}
	}()
	pl, err := spl.Parse(query)
	if err != nil {
		return "", false
	}
	p, err := Build(pl, opts)
	if err != nil {
		return "", false
	}
	return p.SQL, true
}

// checkQuery plans a query on one host and on a cluster and checks both
// statements. It reports whether the query compiled.
func checkQuery(t *testing.T, query string, opts Options) bool {
	t.Helper()
	sql, ok := buildSQL(t, query, opts)
	if !ok {
		return false
	}
	if err := sqlConfined(sql); err != nil {
		t.Errorf("%q: %v\n%s", query, err, sql)
	}
	opts.Cluster = corpusCluster
	if sql, ok := buildSQL(t, query, opts); ok {
		if err := sqlConfined(sql); err != nil {
			t.Errorf("%q on shards: %v\n%s", query, err, sql)
		}
	}
	return true
}

// Every corpus search, as written, compiles to statements the checker
// accepts: the baseline the hostile variants are held to.
func TestCorpusSQLConfined(t *testing.T) {
	dir := corpusDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		query, opts := corpusCase(t, filepath.Join(dir, e.Name()))
		pl, err := spl.Parse(query)
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		p, err := Build(pl, opts)
		if errors.Is(err, ErrNeedsClickHouse) {
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if err := sqlConfined(p.SQL); err != nil {
			t.Errorf("%s: %v\n%s", e.Name(), err, p.SQL)
		}
	}
}

func corpusCase(t *testing.T, dir string) (string, Options) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "query.spl"))
	if err != nil {
		t.Fatal(err)
	}
	opts, err := CaseOptions(dir)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b)), opts
}

// splStrings returns the byte ranges of the double-quoted strings in a
// search, quotes included.
func splStrings(q string) [][2]int {
	var out [][2]int
	for i := 0; i < len(q); i++ {
		if q[i] != '"' {
			continue
		}
		j := i + 1
		for j < len(q) && q[j] != '"' {
			if q[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(q) {
			break
		}
		out = append(out, [2]int{i, j + 1})
		i = j
	}
	return out
}

// Each string in each corpus search, replaced by each hostile value,
// either is refused or stays a literal.
func TestCorpusHostileStrings(t *testing.T) {
	dir := corpusDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	compiled := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		query, opts := corpusCase(t, filepath.Join(dir, e.Name()))
		for _, r := range splStrings(query) {
			for _, p := range stringPayloads {
				variant := query[:r[0]] + spl.QuoteValue(p) + query[r[1]:]
				if checkQuery(t, variant, opts) {
					compiled++
				}
			}
		}
	}
	// Most variants compile: a value in the wrong place is refused, but
	// the check must not pass by refusing everything.
	if compiled < 500 {
		t.Errorf("only %d hostile variants compiled; the check is not reaching the compiler", compiled)
	}
}

// evalFunctions reads the eval functions the SQL compiler knows from the
// case labels of its call switch, so a new function is covered without a
// list to keep.
func evalFunctions(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "chsql", "eval.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "call" || fn.Recv == nil {
			continue
		}
		for _, st := range fn.Body.List {
			sw, ok := st.(*ast.SwitchStmt)
			if !ok {
				continue
			}
			for _, cc := range sw.Body.List {
				for _, e := range cc.(*ast.CaseClause).List {
					if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						s, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						names = append(names, s)
					}
				}
			}
		}
	}
	if len(names) < 50 {
		t.Fatalf("found %d eval functions in chsql/eval.go; the reader no longer matches the code", len(names))
	}
	slices.Sort(names)
	return names
}

// Every eval function, with a hostile string or field name in each
// argument position, in eval and in where.
func TestEvalFunctionsHostile(t *testing.T) {
	opts := CorpusOptions()
	compiled := 0
	for _, fn := range evalFunctions(t) {
		for n := 1; n <= 4; n++ {
			for pos := 0; pos < n; pos++ {
				var values []string
				for _, p := range stringPayloads {
					values = append(values, spl.QuoteValue(p))
				}
				for _, p := range quotedNamePayloads {
					values = append(values, "'"+p+"'")
				}
				for _, v := range values {
					args := make([]string, n)
					for i := range args {
						args[i] = []string{"bytes", "status", "host", "_time"}[i]
					}
					args[pos] = v
					call := fn + "(" + strings.Join(args, ", ") + ")"
					if checkQuery(t, "index=web | eval x = "+call+" | table x", opts) {
						compiled++
					}
					checkQuery(t, "index=web | where isnotnull("+call+")", opts)
					checkQuery(t, "index=web | stats count(eval(isnotnull("+call+"))) AS c", opts)
				}
			}
		}
	}
	if compiled < 1000 {
		t.Errorf("only %d hostile calls compiled; the check is not reaching the compiler", compiled)
	}
}

// Hostile field names and values in the commands that take them.
func TestCommandsHostile(t *testing.T) {
	templates := []string{
		`index=web F=1`,
		`index=web F="a"`,
		`index=web F>5`,
		`index=web F IN ("a", "b")`,
		`index=web NOT F=*`,
		`index=web | eval F = 1 | table F`,
		`index=web | eval x = F + 1 | table x`,
		`index=web | where F > 1`,
		`index=web | where F = "a"`,
		`index=web | search F=a`,
		`index=web | stats count by F`,
		`index=web | stats count AS F by host`,
		`index=web | stats sum(F) AS total, dc(F), values(F), avg(F), perc95(F), latest(F), first(F), mode(F), rate(F) by host`,
		`index=web | stats count(eval(F="a")) AS c`,
		`index=web | rename host AS F`,
		`index=web | rename F AS host`,
		`index=web | fields F`,
		`index=web | fields - F`,
		`index=web | table F, host`,
		`index=web | sort - F`,
		`index=web | dedup F`,
		`index=web | dedup F sortby -host`,
		`index=web | timechart count by F`,
		`index=web | timechart span=1h avg(F)`,
		`index=web | chart count over F by host`,
		`index=web | chart count over host by F`,
		`index=web | top F`,
		`index=web | top limit=3 F by host`,
		`index=web | rare F`,
		`index=web | eventstats count by F`,
		`index=web | eventstats avg(F) AS F`,
		`index=web | streamstats count by F`,
		`index=web | streamstats window=3 avg(F) AS F`,
		`index=web | fillnull value=0 F`,
		`index=web | fillnull value="none" F`,
		`index=web | rex field=F "(?<g>\d+)"`,
		`index=web | spath input=F path=a output=F`,
		`index=web | spath output=F path=F`,
		`index=web | mvexpand F`,
		`index=web | makemv delim="," F`,
		`index=web | nomv F`,
		`index=web | bin F span=10`,
		`index=web | bin span=1h _time AS F`,
		`index=web | convert num(F)`,
		`index=web | convert ctime(F) AS F`,
		`index=web | delta F AS d`,
		`index=web | accum F`,
		`index=web | addtotals F`,
		`index=web | iplocation F`,
		`index=web | strcat host "-" F x`,
		`index=web | rangemap field=F low=0-10 default=high`,
		`index=web | fieldsummary F`,
		`index=web | head (F > 1)`,
		`index=web | eval x = mvindex(F, 0), y = mvcount(F), z = mvjoin(F, ",") | table x, y, z`,
		`index=web | eval x = mvfilter(F > 1) | table x`,
		`index=web | lookup hosts host AS F OUTPUT team AS F`,
		`index=web | transaction F`,
		`index=web | ioc F`,
		// foreach puts the name in its parsed body, never in its text.
		`index=web | foreach fieldstr=@n F [eval @n_x = @n + 1, y = "@n" . '@n'] | table *`,
		`index=web | foreach fieldstr=@n F [eval '@n' = @n * 2] | table F`,
	}
	// A corpus case's options carry the test lookups, GeoIP and the
	// indicators, so lookup, iplocation and ioc compile.
	opts, err := CaseOptions(filepath.Join(corpusDir(t), "lookup_output"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	names = append(names, wordPayloads...)
	for _, p := range stringPayloads {
		names = append(names, spl.QuoteValue(p))
	}
	compiled := 0
	for _, tmpl := range templates {
		// The template itself is a search that compiles, so a refused
		// hostile variant is the value's doing.
		if _, ok := buildSQL(t, strings.ReplaceAll(tmpl, "F", "clientip"), opts); !ok {
			t.Errorf("%q does not compile with a plain field name", tmpl)
		}
		for _, name := range names {
			if checkQuery(t, strings.ReplaceAll(tmpl, "F", name), opts) {
				compiled++
			}
		}
	}
	if compiled < 200 {
		t.Errorf("only %d hostile commands compiled; the check is not reaching the compiler", compiled)
	}
}

// round()'s places: a whole number from -15 to 15, formatted by the
// compiler; anything else is refused with one error.
func TestRoundPlacesSQL(t *testing.T) {
	ok := []struct{ expr, want string }{
		{`round(bytes, 2)`, ", 2)"},
		{`round(bytes, "2")`, ", 2)"},
		{`round(bytes, -1)`, ", -1)"},
		{`round(bytes, "-15")`, ", -15)"},
		{`round(bytes, 15)`, ", 15)"},
		{`round(bytes)`, "round("},
	}
	for _, c := range ok {
		got := planSQL(t, "index=web | eval x = "+c.expr+" | table x")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: SQL lacks %q:\n%s", c.expr, c.want, got)
		}
	}
	refused := []string{
		`round(bytes, "0) + 1 + round(0, 0")`,
		`round(bytes, "1; SELECT 1")`,
		`round(bytes, "abc")`,
		`round(bytes, "")`,
		`round(bytes, 1.5)`,
		`round(bytes, 16)`,
		`round(bytes, -16)`,
		`round(bytes, status)`,
		`round(bytes, 1 + 1)`,
	}
	for _, expr := range refused {
		for _, q := range []string{"index=web | eval x = " + expr, "index=web | where " + expr + " > 1"} {
			pl, err := spl.Parse(q)
			if err != nil {
				t.Fatalf("Parse(%q): %v", q, err)
			}
			_, err = Build(pl, CorpusOptions())
			if err == nil || !strings.Contains(err.Error(), "round(): the number of places is a whole number from -15 to 15") {
				t.Errorf("%s: error %v, want the places error", q, err)
			}
		}
	}
}

// A number reaches the SQL only when it is finite: nan and inf compare
// as text, a non-finite bin span is refused, a percentile's level and a
// negation are written by the compiler.
func TestNumbersFinite(t *testing.T) {
	for _, c := range []struct{ query, want string }{
		{"index=web bytes>inf", "> 'inf'"},
		{"index=web bytes>=1e999", ">= '1e999'"},
		{"index=web bytes>0x1p4", "> 16)"},
		{"index=web | eval x = -bytes | table x", "(-("},
		{"index=web | stats perc95(bytes) AS p", "quantileExact(0.95)("},
	} {
		got := planSQL(t, c.query)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: SQL lacks %q:\n%s", c.query, c.want, got)
		}
	}
	pl, err := spl.Parse("index=web | bin bytes span=inf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(pl, CorpusOptions()); err == nil || !strings.Contains(err.Error(), "not a finite number") {
		t.Errorf("bin span=inf: error %v", err)
	}
	// A subsearch's nan is text in eval.
	e, err := EvalOf(&spl.CmpExpr{Field: "x", Op: "=", Value: "nan"})
	if err != nil {
		t.Fatal(err)
	}
	if b, ok := e.(*spl.Binary); !ok {
		t.Errorf("EvalOf(x=nan) = %s", spl.FormatExpr(e))
	} else if _, ok := b.R.(*spl.StrLit); !ok {
		t.Errorf("EvalOf(x=nan) = %s, want a string on the right", spl.FormatExpr(e))
	}
}
