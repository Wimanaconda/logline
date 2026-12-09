// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// caseStrings collects the quoted names in the `case "a", "b":` lines
// of one function of a source file: from the line that declares it to
// the next top-level declaration.
func caseStrings(t *testing.T, file, decl string) map[string]bool {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, decl)
	if start < 0 {
		t.Fatalf("%s: %q not found", file, decl)
	}
	body := text[start+len(decl):]
	if end := strings.Index(body, "\nfunc "); end >= 0 {
		body = body[:end]
	}
	out := map[string]bool{}
	caseRe := regexp.MustCompile(`(?m)^\s*case ((?:"[^"]+",?\s*)+):`)
	nameRe := regexp.MustCompile(`"([^"]+)"`)
	for _, m := range caseRe.FindAllStringSubmatch(body, -1) {
		for _, n := range nameRe.FindAllStringSubmatch(m[1], -1) {
			out[n[1]] = true
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The command list is the parser's switch, no more and no less.
func TestVocabularyCommandsMatchParser(t *testing.T) {
	want := caseStrings(t, "parser.go", "func (p *parser) command(sub bool) Command {")
	want["search"] = true // read by pipeline before the first pipe
	got := map[string]bool{}
	for _, c := range Words().Commands {
		if got[c] {
			t.Errorf("command %s listed twice", c)
		}
		got[c] = true
	}
	if g, w := sortedKeys(got), sortedKeys(want); strings.Join(g, " ") != strings.Join(w, " ") {
		t.Errorf("commands\n got %v\nwant %v", g, w)
	}
	// A listed command never parses as a generic (unknown) one.
	for _, c := range Words().Commands {
		pl, err := Parse("index=x | " + c)
		if err != nil {
			continue // the command wanted arguments; it was still recognised
		}
		if _, generic := pl.Commands[len(pl.Commands)-1].(*GenericCmd); generic {
			t.Errorf("%s parses as an unknown command", c)
		}
	}
	if pl, err := Parse("index=x | bogus"); err != nil {
		t.Fatal(err)
	} else if _, generic := pl.Commands[1].(*GenericCmd); !generic {
		t.Errorf("bogus should be a generic command")
	}
}

// Every option the vocabulary offers is one its command reads: the
// parser never answers "unknown option" or "not supported yet" to it.
func TestVocabularyOptionsAccepted(t *testing.T) {
	v := Words()
	known := map[string]bool{}
	for _, c := range v.Commands {
		known[c] = true
	}
	for cmd, opts := range v.Options {
		if !known[cmd] {
			t.Errorf("options for %s, which is not a command", cmd)
		}
		for _, o := range opts {
			q := "| " + cmd + " " + o + "=1"
			if cmd == "search" {
				q = "x " + o + "=-1h"
			}
			_, err := Parse(q)
			if err == nil {
				continue
			}
			msg := err.Error()
			if strings.Contains(msg, "unknown") || strings.Contains(msg, "not supported") {
				t.Errorf("%s option %s: %s", cmd, o, msg)
			}
		}
	}
	// The check means something: a made-up option is refused.
	if _, err := Parse("| head bogus=1"); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Errorf("head bogus=1: %v", err)
	}
	// Words returns copies: a caller cannot change the lists.
	v.Commands[0] = "changed"
	v.Options["head"][0] = "changed"
	if w := Words(); w.Commands[0] != "search" || w.Options["head"][0] != "limit" {
		t.Errorf("Words shares its slices")
	}
}

func TestVocabularyKeywords(t *testing.T) {
	kw := map[string]bool{}
	for _, k := range Words().Keywords {
		if k != strings.ToLower(k) {
			t.Errorf("keyword %s is not lower case", k)
		}
		kw[k] = true
	}
	for _, want := range []string{"by", "as", "over", "output", "outputnew", "sortby", "and", "or", "not", "in"} {
		if !kw[want] {
			t.Errorf("keyword %s missing", want)
		}
	}
}
