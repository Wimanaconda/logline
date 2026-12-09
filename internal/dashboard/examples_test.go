// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package dashboard

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The example dashboards under docs/examples/dashboards import as they
// are: each decodes with no unknown fields, carries none of what the
// import gives (id, owner, timestamps), reads only the fixture dataset's
// indexes as the docs promise, and the store creates it under the id its
// file name says.
func TestExamplesImport(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "docs", "examples", "dashboards", "*.json"))
	if err != nil || len(paths) < 2 {
		t.Fatalf("examples: %v %v", err, paths)
	}
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	indexRe := regexp.MustCompile(`index=([^\s|]+)`)
	fixture := map[string]bool{"web": true, "app": true, "os": true}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		for _, k := range []string{"id", "owner", "created_at", "updated_at", "updated_by", "builtin", "reads"} {
			if _, ok := fields[k]; ok {
				t.Errorf("%s: carries %q, which the import gives", p, k)
			}
		}
		var d Dashboard
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&d); err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		var queries []string
		for _, s := range d.Searches {
			queries = append(queries, s.Query)
		}
		for _, pn := range d.Panels {
			queries = append(queries, pn.Query)
		}
		for _, in := range d.Inputs {
			queries = append(queries, in.Search)
		}
		for _, q := range queries {
			for _, m := range indexRe.FindAllStringSubmatch(q, -1) {
				if !fixture[m[1]] {
					t.Errorf("%s: %q reads index %q, not a fixture index", p, q, m[1])
				}
			}
		}
		d.Owner = "ann"
		got, err := st.Create(d)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		want := strings.TrimSuffix(filepath.Base(p), ".json")
		if got.ID != want || got.Builtin || got.Owner != "ann" || len(got.Panels) == 0 {
			t.Errorf("%s: imported as %+v", p, got)
		}
	}
}
