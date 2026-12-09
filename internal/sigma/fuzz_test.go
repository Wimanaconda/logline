// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
)

// FuzzSigma: a rule file, whatever it holds, reads to rules or errors
// and converts to a search or a refusal without panicking; a search it
// converts to parses, and compiles to a statement that holds
// chsql.CheckShape's invariants for an account limited to one index.
func FuzzSigma(f *testing.F) {
	files, err := filepath.Glob(filepath.Join("testdata", "rules", "*.yml"))
	if err != nil || len(files) == 0 {
		f.Fatalf("no rule files: %v", err)
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	f.Add("title: t\nlogsource:\n  product: linux\ndetection:\n  sel:\n    CommandLine|contains: \"') OR 1=1 --\"\n  condition: sel\n")
	f.Add("title: t\nlogsource:\n  category: proxy\ndetection:\n  sel:\n    c-uri|re: '(a|b)+\\\\'\n  keywords:\n    - '`m`'\n  condition: sel or keywords\n")
	table := NewTable(nil)
	opts := plan.CorpusOptions()
	opts.Indexes = []string{"web"}
	f.Fuzz(func(t *testing.T, src string) {
		docs := ReadFile(src)
		for _, d := range docs {
			if d.Rule == nil {
				continue
			}
			var res Result
			if c := d.Rule.Correlation; c != nil {
				res = ConvertCorrelation(d.Rule, fileRefs(docs, c.Rules, table), 60)
			} else {
				res = Convert(d.Rule, Options{Table: table, Index: "web"})
			}
			if res.Query == "" {
				continue
			}
			pl, err := spl.ParseExpanded(res.Query)
			if err != nil {
				t.Fatalf("the converted search does not parse: %v\n%s", err, res.Query)
			}
			p, err := plan.Build(pl, opts)
			if err != nil {
				continue
			}
			if err := chsql.CheckShape(p.SQL, chsql.ShapeOptions{Indexes: opts.Indexes}); err != nil {
				t.Fatalf("%v\n%s\n%s", err, res.Query, p.SQL)
			}
		}
	})
}
