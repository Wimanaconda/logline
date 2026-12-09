// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/spl"
)

var update = flag.Bool("update", false, "rewrite the golden searches in testdata/rules/*.golden")

// TestGolden converts every example rule under testdata/rules (written
// for these tests, never copied from a rule set) and compares what came
// out, the search or the reasons, with its .golden file. Regenerate with
// go test ./internal/sigma -update and review the diff.
func TestGolden(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "rules", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no example rules: %v", err)
	}
	table := NewTable(nil)
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		docs := ReadFile(string(src))
		for _, d := range docs {
			b.WriteString("## document at line " + strconv.Itoa(d.Line) + "\n")
			if d.Err != "" {
				b.WriteString("not a rule: " + d.Err + "\n\n")
				continue
			}
			var res Result
			if c := d.Rule.Correlation; c != nil {
				// The rules it names are the file's, by name or id, and
				// it reports on an hourly schedule.
				res = ConvertCorrelation(d.Rule, fileRefs(docs, c.Rules, table), 60)
				b.WriteString("correlation: " + c.Describe() + "\n")
			} else {
				res = Convert(d.Rule, Options{Table: table})
			}
			b.WriteString("title: " + d.Rule.Title + "\n")
			b.WriteString("level: " + d.Rule.Level + " (severity " + Severity(d.Rule.Level) + ")\n")
			if a := d.Rule.Attack(); len(a) > 0 {
				b.WriteString("attack: " + strings.Join(a, ", ") + "\n")
			}
			if res.Mapping != "" {
				b.WriteString("mapping: " + res.Mapping + "\n")
			}
			for _, p := range res.Problems {
				b.WriteString("refused: " + p + "\n")
			}
			if res.Query != "" {
				b.WriteString("search: " + res.Query + "\n")
				if len(res.Fields) > 0 {
					b.WriteString("fields: " + strings.Join(res.Fields, ", ") + "\n")
				}
				if _, err := spl.Parse(res.Query); err != nil {
					t.Errorf("%s: %s: the search does not parse: %v", f, d.Rule.Title, err)
				}
			}
			if res.Events != "" {
				b.WriteString("test: " + res.Test + "\n")
				b.WriteString("events: " + res.Events + "\n")
				b.WriteString("group by: " + strings.Join(res.GroupBy, ", ") + "; metric: " + res.Metric + "\n")
			}
			b.WriteString("\n")
		}
		golden := strings.TrimSuffix(f, ".yml") + ".golden"
		got := b.String()
		if *update {
			if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", golden, err)
		}
		if strings.ReplaceAll(string(want), "\r\n", "\n") != got {
			t.Errorf("%s differs from its golden file; got:\n%s", f, got)
		}
	}
}

// fileRefs finds the rules a correlation names among a file's
// documents, by name and then by id.
func fileRefs(docs []Document, names []string, table Table) []Ref {
	var out []Ref
	for _, n := range names {
		ref := Ref{Name: n, Options: Options{Table: table}}
		for _, d := range docs {
			if d.Rule != nil && (d.Rule.Name == n || d.Rule.ID == n) {
				ref.Rule, ref.Title = d.Rule, d.Rule.Title
				break
			}
		}
		out = append(out, ref)
	}
	return out
}

func convertOne(t *testing.T, src string, o Options) Result {
	t.Helper()
	docs := ReadFile(src)
	if len(docs) != 1 || docs[0].Err != "" {
		t.Fatalf("not one rule: %+v", docs)
	}
	if o.Table.Rows == nil {
		o.Table = NewTable(nil)
	}
	return Convert(docs[0].Rule, o)
}

func TestIndexScopeAndRuleFields(t *testing.T) {
	src := "title: t\nlogsource: {product: windows, category: process_creation}\ndetection:\n  sel:\n    CommandLine|contains: mimi\n  condition: sel\n"
	res := convertOne(t, src, Options{Index: "win, sec-*", Fields: map[string]string{"CommandLine": "process_command_line"}})
	want := `(index=win OR index=sec-*) sourcetype="windows:event:json" Channel="Microsoft-Windows-Sysmon/Operational" EventID=1 process_command_line="*mimi*"`
	if res.Query != want || len(res.Problems) > 0 {
		t.Fatalf("got %q %v\nwant %q", res.Query, res.Problems, want)
	}
	res = convertOne(t, src, Options{Index: "Bad Index"})
	if len(res.Problems) == 0 || res.Query != "" {
		t.Fatalf("a bad scope converted: %+v", res)
	}
}

func TestOperatorRowReplacesBuiltin(t *testing.T) {
	src := "title: t\nlogsource: {product: windows, category: process_creation}\ndetection:\n  sel:\n    Image: x\n  condition: sel\n"
	own := []Mapping{{Product: "windows", Category: "process_creation", Search: `sourcetype="xmlwin" EventCode=4688`, Fields: map[string]string{"Image": "NewProcessName"}}}
	for i := range own {
		if err := own[i].Check(); err != nil {
			t.Fatal(err)
		}
	}
	res := convertOne(t, src, Options{Table: NewTable(own)})
	if res.Query != `index=* sourcetype="xmlwin" EventCode=4688 NewProcessName="x"` {
		t.Fatalf("got %q %v", res.Query, res.Problems)
	}
}

func TestMappingCheck(t *testing.T) {
	for _, m := range []Mapping{
		{Search: "x=1"},
		{Product: "windows"},
		{Product: "windows", Search: "index=main sourcetype=x"},
		{Product: "windows", Search: "sourcetype=x | stats count"},
		{Product: "Windows Server", Search: "sourcetype=x"},
		{Product: "windows", Search: "sourcetype=x", Fields: map[string]string{"a b": "c"}},
	} {
		if err := m.Check(); err == nil {
			t.Errorf("accepted %+v", m)
		}
	}
	for _, m := range Builtin() {
		if err := m.Check(); err != nil {
			t.Errorf("built-in row: %v", err)
		}
	}
}

func TestBase64Offsets(t *testing.T) {
	// "ping" behind 0, 1 and 2 bytes: the three fragments that appear in
	// any base64 text containing it.
	got := base64Offsets([]byte("ping"))
	want := []string{"cGluZ", "Bpbm", "waW5n"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestWindash(t *testing.T) {
	v := windash(parseValue("* -enc /c"))
	if len(v) != 5 {
		t.Fatalf("%d variants", len(v))
	}
	if got := renderSearch(leaf{kind: kMatch, field: "c", pat: v[1]}, true); got != `c="* /enc /c"` {
		t.Fatalf("got %s", got)
	}
	if v := windash(parseValue("a-b")); len(v) != 1 {
		t.Fatalf("a dash inside a word changed: %v", v)
	}
}

func TestValueEscapes(t *testing.T) {
	p := parseValue(`C:\Windows\\*.exe\*y\?\\`)
	got := ""
	for _, s := range p {
		if s.wild != 0 {
			got += "<" + string(s.wild) + ">"
		} else {
			got += s.lit
		}
	}
	if got != `C:\Windows\<*>.exe*y?\` {
		t.Fatalf("got %q", got)
	}
	// A literal * cannot be a search term; it goes to where.
	res := convertOne(t, "title: t\nlogsource: {product: windows}\ndetection:\n  s:\n    Data: 'a\\*b'\n  condition: s\n", Options{})
	if !strings.HasSuffix(res.Query, `| where lower(Data)=="a*b"`) {
		t.Fatalf("got %q %v", res.Query, res.Problems)
	}
}

func TestNotGuardsMissingFields(t *testing.T) {
	res := convertOne(t, "title: t\nlogsource: {product: windows}\ndetection:\n  s:\n    A|re: x\n  f:\n    B|re: y\n  condition: s or not f\n", Options{})
	want := `index=* sourcetype="windows:event:json" | where match(A, "x") OR NOT (isnotnull(B) AND match(B, "y"))`
	if res.Query != want {
		t.Fatalf("got  %s\nwant %s", res.Query, want)
	}
}
