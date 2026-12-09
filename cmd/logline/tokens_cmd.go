// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// logline inputs tokens: the tokens of a HEC input, one per team or
// application, each with its own defaults, allowed indexes and expiry.
// A new token's secret is printed once; after that it is in inputs.json
// (encrypted with the master key) and, from the next apply, in
// secrets.json. reset is for a lost master key: the input's tokens cannot
// be read any more, so it gets one new default token.
func inputsTokens(args []string) error {
	usage := "usage: logline inputs tokens list <input> | add <input> --name <name> [--index I] [--sourcetype S] [--source S] [--host H] [--indexes a,b] [--expires RFC3339 | --ttl 720h] | enable|disable|rm <input> <name> | reset <input>"
	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
	}
	fs := flag.NewFlagSet("inputs tokens "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	name := fs.String("name", "", "the token's name (lowercase, digits, _ and -)")
	index := fs.String("index", "", "default index for the token's events")
	sourcetype := fs.String("sourcetype", "", "default sourcetype")
	source := fs.String("source", "", "default source")
	host := fs.String("host", "", "fixed host for every event the token sends")
	indexes := fs.String("indexes", "", "comma-separated indexes the token may write to (default: any)")
	expires := fs.String("expires", "", "when the token stops being accepted, RFC 3339")
	ttl := fs.Duration("ttl", 0, "how long the token is accepted from now, e.g. 720h")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	s, err := openStore(*data)
	if err != nil {
		return err
	}
	need := func(n int) error {
		if len(pos) != n {
			return fmt.Errorf("%s", usage)
		}
		return nil
	}
	loadHEC := func(id string) (*ingest.Input, error) {
		in, err := s.Input(id)
		if err != nil {
			return nil, err
		}
		if in.Type != ingest.InputHEC {
			return nil, fmt.Errorf("input %s is not a HEC input", id)
		}
		return in, nil
	}
	switch args[0] {
	case "list":
		if err := need(1); err != nil {
			return err
		}
		in, err := loadHEC(pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("%-20s %-8s %-12s %-16s %-20s %s\n", "NAME", "ENABLED", "INDEX", "SOURCETYPE", "EXPIRES", "MAY WRITE TO")
		for _, t := range in.Tokens {
			enabled := "yes"
			if !t.Enabled {
				enabled = "no"
			}
			exp := "never"
			if t.Expires != nil {
				exp = t.Expires.UTC().Format(time.RFC3339)
				if t.Expired(time.Now()) {
					exp += " (expired)"
				}
			}
			may := "any index"
			if t.Indexes != nil {
				may = strings.Join(t.Indexes, ",")
			}
			fmt.Printf("%-20s %-8s %-12s %-16s %-20s %s\n", t.Name, enabled, orDash(t.Index, "-"), orDash(t.Sourcetype, "-"), exp, may)
		}
		return nil
	case "add":
		if err := need(1); err != nil {
			return err
		}
		if *name == "" {
			return fmt.Errorf("--name is required")
		}
		in, err := loadHEC(pos[0])
		if err != nil {
			return err
		}
		t := ingest.HECToken{Name: *name, Index: *index, Sourcetype: *sourcetype, Source: *source, Host: *host}
		if *indexes != "" {
			for _, ix := range strings.Split(*indexes, ",") {
				if ix = strings.TrimSpace(ix); ix != "" {
					t.Indexes = append(t.Indexes, ix)
				}
			}
		}
		switch {
		case *expires != "":
			at, err := time.Parse(time.RFC3339, *expires)
			if err != nil {
				return fmt.Errorf("--expires: %w", err)
			}
			at = at.UTC()
			t.Expires = &at
		case *ttl > 0:
			at := time.Now().UTC().Add(*ttl).Truncate(time.Second)
			t.Expires = &at
		}
		made, err := in.AddToken(t)
		if err != nil {
			return err
		}
		if err := s.UpdateInput(*in); err != nil {
			return err
		}
		commitConfig(*data, "hec.token.create", in.ID)
		fmt.Printf("added token %s to input %s\n", made.Name, in.ID)
		fmt.Printf("its secret (shown once): %s\n", made.Secret)
		fmt.Printf("send with: curl -H \"Authorization: Splunk %s\" -d '{\"event\":\"hello\"}' http://<host>:%d/services/collector/event\n", made.Secret, in.Port)
		fmt.Println("run `logline vector apply` to update Vector")
		return nil
	case "reset":
		if err := need(1); err != nil {
			return err
		}
		made, err := s.ResetTokens(pos[0])
		if err != nil {
			return err
		}
		commitConfig(*data, "hec.token.update", pos[0])
		fmt.Printf("replaced every token of input %s with a new token %s\n", pos[0], made.Name)
		fmt.Printf("its secret (shown once): %s\n", made.Secret)
		fmt.Println("run `logline vector apply` to update Vector; senders need the new secret")
		return nil
	case "enable", "disable", "rm":
		if err := need(2); err != nil {
			return err
		}
		in, err := loadHEC(pos[0])
		if err != nil {
			return err
		}
		if args[0] == "rm" {
			if err := in.RemoveToken(pos[1]); err != nil {
				return err
			}
		} else {
			t := in.FindToken(pos[1])
			if t == nil {
				return fmt.Errorf("input %s has no token named %s", in.ID, pos[1])
			}
			t.Enabled = args[0] == "enable"
		}
		if err := s.UpdateInput(*in); err != nil {
			return err
		}
		commitConfig(*data, map[string]string{"enable": "hec.token.update", "disable": "hec.token.update", "rm": "hec.token.delete"}[args[0]], in.ID)
		fmt.Printf("%s token %s of input %s\n", map[string]string{"enable": "enabled", "disable": "disabled", "rm": "removed"}[args[0]], pos[1], in.ID)
		fmt.Println("run `logline vector apply` to update Vector")
		return nil
	}
	return fmt.Errorf("%s", usage)
}
