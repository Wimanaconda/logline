// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/extract"
)

// multiFlag collects a flag given several times.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// extractionsCmd is the field extractor from a shell, as the Field
// extractions page does it (docs/EXTRACTIONS.md):
//
//	logline extractions list [--sourcetype st] [--json]
//	logline extractions show <id> [--json]
//	logline extractions add --file x.json
//	logline extractions set <id> --file x.json
//	logline extractions enable|disable|rm <id>
//	logline extractions detect --file samples.log
//	logline extractions generate --file samples.log --field name=value [--field ...] [--wrong name=value] [--exclude N]
//	logline extractions test <id> --file samples.log | test --file x.json --samples samples.log
//
// Changes are audited and committed to the configuration history; the
// engine applies them to the next search.
func extractionsCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("extractions needs a subcommand: list, show, add, set, enable, disable, rm, detect, generate, test")
	}
	sub := args[0]
	fs := flag.NewFlagSet("extractions "+sub, flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	asJSON := fs.Bool("json", false, "list, show: print as JSON")
	sourcetype := fs.String("sourcetype", "", "list: only this sourcetype's")
	file := fs.String("file", "", "add, set: the extraction as JSON; detect, generate, test: the sample lines, one event per line")
	samplesFile := fs.String("samples", "", "test with --file x.json: the sample lines")
	var fields, wrong multiFlag
	var exclude multiFlag
	fs.Var(&fields, "field", "generate: name=value, a value in a sample line to extract as the field (again for more examples or fields)")
	fs.Var(&wrong, "wrong", "generate: name=value, a value the field must not take")
	fs.Var(&exclude, "exclude", "generate: the number (from 1) of a sample line the regex must not match")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	readLines := func(path string) ([]string, error) {
		if path == "" {
			return nil, usageErr("extractions %s needs --file with sample lines", sub)
		}
		f, err := os.Open(path) // #nosec G304 -- the sample file the user names with --file
		if err != nil {
			return nil, err
		}
		defer f.Close()
		var out []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), extract.MaxSampleBytes)
		for sc.Scan() {
			if line := strings.TrimRight(sc.Text(), "\r"); line != "" {
				out = append(out, line)
			}
			if len(out) == extract.MaxSamples {
				break
			}
		}
		return out, sc.Err()
	}
	printJSON := func(v any) error {
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	readExtraction := func() (extract.Extraction, error) {
		var x extract.Extraction
		if *file == "" {
			return x, usageErr("extractions %s needs --file with the extraction as JSON", sub)
		}
		b, err := os.ReadFile(*file)
		if err != nil {
			return x, err
		}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&x); err != nil {
			return x, fmt.Errorf("%s: %v", *file, err)
		}
		return x, nil
	}
	switch sub {
	case "detect":
		lines, err := readLines(*file)
		if err != nil {
			return err
		}
		return printJSON(extract.Detect(lines))
	case "generate":
		lines, err := readLines(*file)
		if err != nil {
			return err
		}
		req, err := generateRequest(lines, fields, wrong, exclude)
		if err != nil {
			return err
		}
		res, err := extract.Generate(req)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(res)
		}
		for i, a := range res.Alternatives {
			mark := " "
			if a.Best {
				mark = "*"
			}
			fmt.Printf("%s %d. %s\n     %s Right on %d of %d events, %d examples of %d, %d against.\n", mark, i+1, a.Regex, a.How, a.Score.Correct, a.Score.Samples, a.Score.Examples, a.Score.ExamplesTotal, a.Score.Violations)
		}
		if res.Note != "" {
			fmt.Println(res.Note)
		}
		return nil
	}
	stores, err := openStores(*data)
	if err != nil {
		return err
	}
	xs := stores.extractions
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
		if err == nil {
			commitConfig(*data, event, target)
		}
	}
	one := func(usage string) (string, error) {
		if len(rest) != 1 {
			return "", usageErr("%s", usage)
		}
		return rest[0], nil
	}
	switch sub {
	case "list":
		all, err := xs.List()
		if err != nil {
			return err
		}
		var shown []extract.Extraction
		for _, x := range all {
			if *sourcetype == "" || x.Sourcetype == *sourcetype {
				shown = append(shown, x)
			}
		}
		if *asJSON {
			if shown == nil {
				shown = []extract.Extraction{}
			}
			return printJSON(shown)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSOURCETYPE\tMETHOD\tFIELDS\tSTATE\tROLES")
		for _, x := range shown {
			state := "on"
			if x.Disabled {
				state = "off"
			}
			roles := "everyone"
			if len(x.Roles) > 0 {
				roles = strings.Join(x.Roles, ",")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", x.ID, x.Sourcetype, x.Method, strings.Join(x.FieldNames(), ","), state, roles)
		}
		return w.Flush()
	case "show":
		id, err := one("extractions show <id>")
		if err != nil {
			return err
		}
		x, err := xs.Get(id)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(map[string]any{"extraction": x, "search_time": x.SearchTime()})
		}
		fmt.Printf("%s: %s\nSourcetype %s, method %s, %s.\n", x.ID, x.Name, x.Sourcetype, x.Method, map[bool]string{true: "off", false: "on"}[x.Disabled])
		for _, f := range x.Fields {
			cim := ""
			if f.CIM != "" {
				cim = " (also " + f.CIM + ")"
			}
			fmt.Printf("  field %s%s\n", f.Name, cim)
		}
		for _, re := range x.Regexes() {
			fmt.Printf("Regex: %s\n", re)
			for _, p := range extract.Explain(re).Parts {
				fmt.Printf("  %-28s %s\n", p.Text, p.Words)
			}
		}
		for f, e := range x.SearchTime().Calculated {
			fmt.Printf("Calculated: %s = %s\n", f, e)
		}
		return nil
	case "add", "set":
		x, err := readExtraction()
		if err != nil {
			return err
		}
		if sub == "set" {
			id, err := one("extractions set <id> --file x.json")
			if err != nil {
				return err
			}
			x.ID = id
			saved, err := xs.Update(x, "cli", x.UpdatedAt)
			record("extraction.update", id, err, map[string]any{"sourcetype": x.Sourcetype, "method": x.Method})
			if err != nil {
				return err
			}
			fmt.Printf("Changed %s; the next search applies it.\n", saved.ID)
			return nil
		}
		saved, err := xs.Create(x, "cli")
		record("extraction.create", saved.ID, err, map[string]any{"sourcetype": x.Sourcetype, "method": x.Method})
		if err != nil {
			return err
		}
		fmt.Printf("Added %s for %s: %s; the next search applies it.\n", saved.ID, saved.Sourcetype, strings.Join(saved.FieldNames(), ", "))
		return nil
	case "enable", "disable":
		id, err := one("extractions " + sub + " <id>")
		if err != nil {
			return err
		}
		_, err = xs.SetDisabled(id, sub == "disable", "cli")
		record("extraction."+sub, id, err, nil)
		return err
	case "rm":
		id, err := one("extractions rm <id>")
		if err != nil {
			return err
		}
		_, err = xs.Delete(id)
		record("extraction.delete", id, err, nil)
		return err
	case "test":
		var x extract.Extraction
		var lines []string
		if len(rest) == 1 {
			if x, err = xs.Get(rest[0]); err != nil {
				return err
			}
			if lines, err = readLines(*file); err != nil {
				return err
			}
		} else {
			if x, err = readExtraction(); err != nil {
				return err
			}
			if lines, err = readLines(*samplesFile); err != nil {
				return err
			}
		}
		res, err := extract.Preview(x, lines, nil, 0)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(res)
		}
		fmt.Printf("Matched %d of %d events.\n", res.Matched, res.Total)
		for _, f := range res.Fields {
			fmt.Printf("  %-24s %5.1f%%  %d distinct", f.Name, 100*f.Rate, f.Distinct)
			if len(f.Top) > 0 {
				var top []string
				for _, v := range f.Top[:min(3, len(f.Top))] {
					top = append(top, fmt.Sprintf("%s (%d)", v.Value, v.Count))
				}
				fmt.Printf(": %s", strings.Join(top, ", "))
			}
			fmt.Println()
		}
		fmt.Println(res.Cost.Words)
		for _, w := range res.Cost.Warnings {
			fmt.Println("  Note: " + w.Text)
		}
		return nil
	}
	return usageErr("extractions: unknown subcommand %q", sub)
}

// generateRequest makes the generator's request from the command line's
// name=value examples: each value is looked for in the sample lines, the
// first line holding it not yet used by that field.
func generateRequest(lines []string, fields, wrong, exclude []string) (extract.GenerateRequest, error) {
	req := extract.GenerateRequest{Samples: lines}
	byName := map[string]int{}
	parse := func(s string) (string, string, error) {
		name, value, ok := strings.Cut(s, "=")
		if !ok || name == "" || value == "" {
			return "", "", usageErr("%q: write name=value", s)
		}
		return name, value, nil
	}
	used := map[string]map[int]bool{}
	find := func(name, value string) (extract.Example, error) {
		for i, l := range lines {
			if used[name][i] {
				continue
			}
			if k := strings.Index(l, value); k >= 0 {
				if used[name] == nil {
					used[name] = map[int]bool{}
				}
				used[name][i] = true
				return extract.Example{Event: i, Start: k, End: k + len(value)}, nil
			}
		}
		return extract.Example{}, fmt.Errorf("%q is in none of the sample lines", value)
	}
	for _, f := range fields {
		name, value, err := parse(f)
		if err != nil {
			return req, err
		}
		ex, err := find(name, value)
		if err != nil {
			return req, err
		}
		i, ok := byName[name]
		if !ok {
			req.Fields = append(req.Fields, extract.FieldExamples{Name: name})
			i = len(req.Fields) - 1
			byName[name] = i
		}
		req.Fields[i].Examples = append(req.Fields[i].Examples, ex)
	}
	for _, f := range wrong {
		name, value, err := parse(f)
		if err != nil {
			return req, err
		}
		i, ok := byName[name]
		if !ok {
			return req, usageErr("--wrong %s: give an example of %s with --field first", f, name)
		}
		ex, err := find(name+"\x00wrong", value)
		if err != nil {
			return req, err
		}
		req.Fields[i].Wrong = append(req.Fields[i].Wrong, ex)
	}
	for _, e := range exclude {
		var n int
		if _, err := fmt.Sscanf(e, "%d", &n); err != nil || n < 1 || n > len(lines) {
			return req, usageErr("--exclude %s: a line number from 1 to %d", e, len(lines))
		}
		req.Negatives = append(req.Negatives, n-1)
	}
	if len(req.Fields) == 0 {
		return req, errors.New("extractions generate needs --field name=value: a value in one of the lines to extract")
	}
	return req, nil
}
