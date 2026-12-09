package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The DOM's own insert methods (replaceChildren, append, prepend, before,
// after, replaceWith) write a null argument as the text "null", unlike the
// UI's el(), which leaves it out (#355: a stray "null" in the inbox's chips
// and the saved searches' filter bar). A conditional child passed straight
// to one of them has to fall back to "" instead.
func TestUINoNullInDOMInserts(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("ui", "*.js"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no UI scripts found: %v", err)
	}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range nullDOMInserts(string(src)) {
			t.Errorf("%s:%d: a DOM insert gets a bare null, which shows as \"null\"; pass \"\" instead", filepath.Base(f), line)
		}
	}
}

func TestNullDOMInsertsScan(t *testing.T) {
	src := "a.replaceChildren(x ? el(\"p\", null, \"(null)\") : null);\n" +
		"b.append(el(\"p\", null), 'null', `${null}`);\n" +
		"c.prepend(f(null), [null], { k: null }, nullish);\n" +
		"d.after(\n  y ? z : null);\n"
	got := nullDOMInserts(src)
	if len(got) != 2 || got[0] != 1 || got[1] != 4 {
		t.Fatalf("lines = %v, want [1 4]", got)
	}
}

var domInsert = regexp.MustCompile(`\.(replaceChildren|append|prepend|before|after|replaceWith)\(`)

// nullDOMInserts returns the lines of DOM insert calls with a null among
// their own arguments: nested calls, arrays, objects and strings are skipped.
func nullDOMInserts(src string) []int {
	var lines []int
	for _, m := range domInsert.FindAllStringIndex(src, -1) {
		depth, quote := 0, byte(0)
	scan:
		for i := m[1]; i < len(src); i++ {
			c := src[i]
			switch {
			case quote != 0:
				if c == 0x5c { // a backslash escapes the next byte
					i++
				} else if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'' || c == '`':
				quote = c
			case c == '(' || c == '[' || c == '{':
				depth++
			case c == ')' || c == ']' || c == '}':
				if depth == 0 {
					break scan
				}
				depth--
			case depth == 0 && strings.HasPrefix(src[i:], "null") && !word(src, i-1) && !word(src, i+4):
				lines = append(lines, strings.Count(src[:m[0]], "\n")+1)
				break scan
			}
		}
	}
	return lines
}

func word(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
