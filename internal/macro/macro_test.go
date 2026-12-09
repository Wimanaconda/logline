// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package macro

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func defs() []Macro {
	return []Macro{
		{Name: "web", Definition: "index=web sourcetype=nginx:access"},
		{Name: "errors_for", Args: []string{"idx", "status"}, Definition: "index=$idx$ status>=$status$"},
		{Name: "web_errors", Definition: "`web` status>=500"},
		{Name: "web_errors", Args: []string{"min"}, Definition: "`web` status>=$min$"},
		{Name: "by", Args: []string{"field"}, Definition: "| stats count by $field$ | sort - count"},
		{Name: "loop_a", Definition: "`loop_b`"},
		{Name: "loop_b", Definition: "`loop_a`"},
	}
}

func TestExpand(t *testing.T) {
	cases := []struct{ in, want, err string }{
		{"`web` | head 1", "index=web sourcetype=nginx:access | head 1", ""},
		{"`errors_for(app, 500)` `by(host)`", "index=app status>=500 | stats count by host | sort - count", ""},
		{"`web_errors`", "index=web sourcetype=nginx:access status>=500", ""},
		{"`web_errors(400)`", "index=web sourcetype=nginx:access status>=400", ""},
		{"`errors_for(\"a,b\", 5)`", "index=\"a,b\" status>=5", ""},
		{"`by(coalesce(a, b))`", "| stats count by coalesce(a, b) | sort - count", ""},
		{"index=web \"a `quoted` text\"", "index=web \"a `quoted` text\"", ""},
		{"index=web \"esc \\\" `still quoted`\"", "index=web \"esc \\\" `still quoted`\"", ""},
		{"no macros here", "no macros here", ""},
		{"`nope`", "", "unknown macro `nope`"},
		{"`web_errors(1, 2)`", "", "unknown macro `web_errors(2)` (there is web_errors, web_errors(1))"},
		{"`loop_a`", "", "loop_a uses itself (loop_a -> loop_b -> loop_a)"},
		{"index=web `web", "", "no closing backtick"},
		{"`not a call!`", "", "is not a macro call"},
	}
	for _, c := range cases {
		got, err := Expand(c.in, defs())
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	// Too deep: a chain of eleven.
	var chain []Macro
	for i := 0; i <= MaxDepth; i++ {
		next := "index=x"
		if i < MaxDepth {
			next = "`m" + string(rune('a'+i+1)) + "`"
		}
		chain = append(chain, Macro{Name: "m" + string(rune('a'+i)), Definition: next})
	}
	if _, err := Expand("`ma`", chain); err == nil || !strings.Contains(err.Error(), "more than 10 deep") {
		t.Errorf("too deep: %v", err)
	}
	// Doubling ten deep is cut, not built.
	big := []Macro{{Name: "d0", Definition: strings.Repeat("x", 4000)}}
	for i := 1; i <= 9; i++ {
		prev := "`d" + string(rune('0'+i-1)) + "`"
		big = append(big, Macro{Name: "d" + string(rune('0'+i)), Definition: prev + " " + prev})
	}
	if _, err := Expand("`d9`", big); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("a doubling macro: %v", err)
	}
}

// The text an expansion would build is measured before it is built: an
// argument put in many times, an argument holding another's $name$, and
// text before a call each stop at MaxExpanded.
func TestExpandBoundedBeforeBuilding(t *testing.T) {
	limit := MaxExpanded()
	many := []Macro{{Name: "many", Args: []string{"a"}, Definition: strings.Repeat("$a$", 1000)}}
	arg := strings.Repeat("y", limit/1000+1)
	if _, err := Expand("`many("+arg+")`", many); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("an argument put in 1000 times: %v", err)
	}
	if out, err := Expand("`many(y)`", many); err != nil || len(out) != 1000 {
		t.Errorf("a small argument: %d bytes, %v", len(out), err)
	}
	// $a$ holds $b$ many times: the second substitution is measured too.
	nested := []Macro{{Name: "two", Args: []string{"a", "b"}, Definition: strings.Repeat("$a$", 100)}}
	if _, err := Expand("`two("+strings.Repeat("$b$", 100)+", "+strings.Repeat("z", 100)+")`", nested); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("an argument holding another's name: %v", err)
	}
	// Text before a call counts against what the call may add.
	half := []Macro{{Name: "half", Definition: strings.Repeat("h", limit/2+1)}}
	if _, err := Expand(strings.Repeat("q", limit/2)+"`half`", half); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("text and a call together: %v", err)
	}
	if _, err := Expand(strings.Repeat("q", limit/2-1)+"`half`", half); err != nil {
		t.Errorf("text and a call at the limit: %v", err)
	}
	// A refused argument blow-up never builds the text: a handful of
	// allocations, not one the size of the result.
	before := testing.AllocsPerRun(5, func() {
		_, _ = Expand("`many("+arg+")`", many) // best effort: refused, only its allocations are measured
	})
	if before > 100 {
		t.Errorf("a refused expansion allocated %v times", before)
	}
}

func TestReferences(t *testing.T) {
	got := References("`web` OR `errors_for(a,1)` \"`quoted`\" `web`")
	if !slices.Equal(got, []string{"web", "errors_for(2)"}) {
		t.Errorf("references = %v", got)
	}
}

func TestValidate(t *testing.T) {
	bad := []Macro{
		{Name: "Bad Name", Definition: "x"},
		{Name: "a", Definition: ""},
		{Name: "a", Args: []string{"x", "x"}, Definition: "$x$"},
		{Name: "a", Args: []string{"1x"}, Definition: "$1x$"},
		{Name: "a", Args: []string{"unused"}, Definition: "index=web"},
		{Name: "a", Definition: "index=web `open"},
	}
	for _, m := range bad {
		if err := m.Validate(); err == nil {
			t.Errorf("accepted %+v", m)
		}
	}
	m := Macro{Name: " Web.Errors ", Args: []string{" Min "}, Definition: " status>=$min$ "}
	if err := m.Validate(); err != nil || m.Name != "web.errors" || m.Args[0] != "min" || m.ID() != "web.errors(1)" {
		t.Errorf("normalized: %+v %v", m, err)
	}
}

func TestStore(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := OpenStore(st)
	m, created, err := s.Put(Macro{Name: "web", Definition: "index=web"}, "pat", time.Time{})
	if err != nil || !created || m.UpdatedBy != "pat" {
		t.Fatalf("put: %+v %v %v", m, created, err)
	}
	if _, _, err := s.Put(Macro{Name: "web", Definition: "index=web2"}, "pat", m.UpdatedAt.Add(-time.Second)); !errors.Is(err, ErrConflict) {
		t.Errorf("a stale update: %v", err)
	}
	if _, created, err := s.Put(Macro{Name: "web", Definition: "index=web2"}, "sam", m.UpdatedAt); err != nil || created {
		t.Errorf("update: %v %v", created, err)
	}
	if _, _, err := s.Put(Macro{Name: "web", Args: []string{"x"}, Definition: "index=$x$"}, "pat", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Expand("`web` OR `web(app)`"); err != nil || got != "index=web2 OR index=app" {
		t.Errorf("expand: %q %v", got, err)
	}
	all, _ := s.List()
	if len(all) != 2 || all[0].ID() != "web" || all[1].ID() != "web(1)" {
		t.Errorf("list: %+v", all)
	}
	if err := s.Delete("web(1)"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("web(1)"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if err := s.Replace([]Macro{{Name: "a", Definition: "x"}, {Name: "a", Definition: "y"}}, "admin"); err == nil {
		t.Error("replace with a duplicate")
	}
}
