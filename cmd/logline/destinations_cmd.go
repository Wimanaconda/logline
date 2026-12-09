// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/saved"
)

// destinationsCmd manages the chat and paging destinations from a
// shell, on the state store the engine serves (docs/NOTIFICATIONS.md,
// "From the command line"):
//
//	logline destinations list [--json]
//	logline destinations show <id> [--json]
//	logline destinations add --type slack|teams|pagerduty|chat --name <name> [--url-file f | --token-file f | --key-file f] [options]
//	logline destinations set <id> [options]
//	logline destinations test <id> [--as <account>]
//	logline destinations log <id> [--status failed] [--limit 50] [--json]
//	logline destinations remove <id>
//
// A secret is read from a file (or - for standard input), never from
// the command line, where the shell's history would keep it.
func destinationsCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("destinations needs a subcommand: list, show, add, set, test, log, remove")
	}
	fs := flag.NewFlagSet("destinations "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	asJSON := fs.Bool("json", false, "print as JSON")
	as := fs.String("as", "cli", "the account the change is made as")
	typ := fs.String("type", "", "add: slack, teams, pagerduty or chat")
	name := fs.String("name", "", "add, set: the name")
	desc := fs.String("description", "", "add, set: a description")
	mode := fs.String("mode", "", "add, set: Slack's webhook or bot")
	channel := fs.String("channel", "", "add, set: a Slack bot's channel (#name or an id)")
	apiURL := fs.String("api-url", "", "add, set: a Slack bot's Web API URL (GovSlack's https://slack-gov.com/api)")
	format := fs.String("format", "", "add, set: a chat webhook's slack or text")
	region := fs.String("region", "", "add, set: PagerDuty's us, eu or custom")
	endpoint := fs.String("endpoint", "", "add, set: PagerDuty's events URL with --region custom")
	urlFile := fs.String("url-file", "", "add, set: a file holding the webhook URL (- for standard input)")
	tokenFile := fs.String("token-file", "", "add, set: a file holding the Slack bot token")
	keyFile := fs.String("key-file", "", "add, set: a file holding PagerDuty's integration key")
	severities := fs.String("severities", "", "add, set: only these severities, comma-separated; all for every one")
	perMinute := fs.Int("per-minute", -1, "add, set: the rate limit, messages a minute")
	retries := fs.Int("retries", -1, "add, set: tries after a failure, 0 to 5")
	follow := fs.String("follow", "", "add, set: on or off, follow the inbox items (PagerDuty resolves, Slack threads)")
	disabled := fs.String("disabled", "", "set: on turns the destination off, off turns it on")
	status := fs.String("status", "", "log: sent, failed, rate_limited or skipped")
	limit := fs.Int("limit", 50, "log: at most this many")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	all, err := openStores(*data)
	if err != nil {
		return err
	}
	store := all.destinations
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: *as, Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	}
	printJSON := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	idArg := func() (string, error) {
		if len(rest) == 0 {
			return "", usageErr("destinations %s needs a destination id", args[0])
		}
		return rest[0], nil
	}
	readSecret := func(path string) (string, error) {
		var b []byte
		var err error
		if path == "-" {
			b, err = io.ReadAll(os.Stdin)
		} else {
			b, err = os.ReadFile(path) // #nosec G304 -- the file the administrator names on the command line
		}
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	// apply sets the flags given on d.
	apply := func(d *destinations.Destination) error {
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if set["name"] {
			d.Name = *name
		}
		if set["description"] {
			d.Description = *desc
		}
		if set["mode"] {
			d.Mode = *mode
		}
		if set["channel"] {
			d.Channel = *channel
		}
		if set["api-url"] {
			d.APIURL = *apiURL
		}
		if set["format"] {
			d.Format = *format
		}
		if set["region"] {
			d.Region = *region
		}
		if set["endpoint"] {
			d.Endpoint = *endpoint
		}
		for flagName, dst := range map[string]*string{"url-file": &d.URL, "token-file": &d.Token, "key-file": &d.RoutingKey} {
			if !set[flagName] {
				continue
			}
			path := map[string]string{"url-file": *urlFile, "token-file": *tokenFile, "key-file": *keyFile}[flagName]
			v, err := readSecret(path)
			if err != nil {
				return fmt.Errorf("--%s: %w", flagName, err)
			}
			*dst = v
		}
		if set["severities"] {
			d.Severities = nil
			if *severities != "all" {
				d.Severities = splitList(*severities)
			}
		}
		if *perMinute >= 0 {
			d.PerMinute = *perMinute
		}
		if *retries >= 0 {
			n := *retries
			d.Retries = &n
		}
		switch *follow {
		case "":
		case "on":
			d.Follow = nil
		case "off":
			off := false
			d.Follow = &off
		default:
			return usageErr("--follow is on or off")
		}
		switch *disabled {
		case "":
		case "on":
			d.Disabled = true
		case "off":
			d.Disabled = false
		default:
			return usageErr("--disabled is on or off")
		}
		return nil
	}

	switch args[0] {
	case "list":
		list, err := store.List()
		if err != nil {
			return err
		}
		now := time.Now()
		if *asJSON {
			out := []map[string]any{}
			for _, d := range list {
				log, _ := store.Log(d.ID) // best effort: a destination without a log has no stats
				out = append(out, map[string]any{"destination": d.View(), "stats": destinations.Summarize(log, now)})
			}
			return printJSON(out)
		}
		if len(list) == 0 {
			fmt.Println("No destinations. Add one with logline destinations add, or under Settings, Chat and paging.")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tTYPE\tWHERE\tSEVERITIES\tLAST DAY\tSTATE")
		for _, d := range list {
			log, _ := store.Log(d.ID) // best effort: a destination without a log has no stats
			st := destinations.Summarize(log, now)
			sev := "all"
			if len(d.Severities) > 0 {
				sev = strings.Join(d.Severities, ",")
			}
			state := "on"
			if d.Disabled {
				state = "off"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d sent, %d failed\t%s\n", d.ID, destinations.TypeNames[d.Type], d.View().Hint, sev, st.Sent, st.Failed+st.RateLimited, state)
		}
		return tw.Flush()
	case "show":
		id, err := idArg()
		if err != nil {
			return err
		}
		d, err := store.Get(id)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(d.View())
		}
		v := d.View()
		fmt.Printf("%s (%s)\n  type     %s\n  sends to %s\n  secret   %s\n", v.Name, v.ID, v.TypeName, v.Target, map[bool]string{true: "set (never shown)", false: "not set"}[v.SecretSet])
		if len(v.Severities) > 0 {
			fmt.Printf("  routes   %s only\n", strings.Join(v.Severities, ", "))
		}
		fmt.Printf("  limit    %d a minute, %d tries\n  follows  %v\n", d.Limit(), d.Tries(), d.Follows())
		return nil
	case "add":
		d := destinations.Destination{Type: *typ}
		if err := apply(&d); err != nil {
			return err
		}
		out, err := store.Create(d, *as)
		record("destination.create", out.ID, err, map[string]any{"name": out.Name, "type": out.Type})
		if err != nil {
			return err
		}
		fmt.Printf("Added %s (%s). Try it: logline destinations test %s\n", out.Name, out.ID, out.ID)
		return nil
	case "set":
		id, err := idArg()
		if err != nil {
			return err
		}
		d, err := store.Get(id)
		if err != nil {
			return err
		}
		d.URL, d.Token, d.RoutingKey = "", "", "" // empty keeps the stored ones
		if err := apply(&d); err != nil {
			return err
		}
		out, err := store.Update(d, *as)
		record("destination.update", id, err, map[string]any{"name": out.Name, "type": out.Type})
		if err != nil {
			return err
		}
		fmt.Printf("Changed %s.\n", out.Name)
		return nil
	case "remove":
		id, err := idArg()
		if err != nil {
			return err
		}
		var users []string
		if list, err := all.saved.List(); err == nil {
			for _, sv := range list {
				if sv.Alert == nil {
					continue
				}
				for _, a := range sv.Alert.Actions {
					if saved.DestinationAction(a.Type) && a.Destination == id {
						users = append(users, sv.ID)
						break
					}
				}
			}
		}
		if len(users) > 0 {
			return fmt.Errorf("%s is in use by %s: take it off them first (the alert editor, or Settings, Chat and paging, Delete, which offers to)", id, strings.Join(users, ", "))
		}
		err = store.Delete(id)
		record("destination.delete", id, err, nil)
		if err != nil {
			return err
		}
		fmt.Printf("Removed %s.\n", id)
		return nil
	case "test":
		id, err := idArg()
		if err != nil {
			return err
		}
		d, err := store.Get(id)
		if err != nil {
			return err
		}
		sender := destinations.NewSender(store, logx.Discard())
		host, _ := os.Hostname() // best effort: the message names the host when it has one
		sv := saved.Search{ID: "cli-test", Title: "Logline test message", Alert: &saved.Alert{Severity: "info"}}
		f := saved.Firing{Payload: saved.Payload{Alert: sv.ID, Title: sv.Title, Severity: "info", Message: "A test from the command line.", FiredAt: time.Now().UTC(), Host: host}}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		out := sender.Test(ctx, d, sv, saved.Action{}, f, *as)
		var terr error
		if out.Status != destinations.StatusSent {
			terr = fmt.Errorf("%s", out.Error)
		}
		record("destination.test", id, terr, map[string]any{"attempts": out.Attempts, "code": out.Code})
		if terr != nil {
			return fmt.Errorf("%s: %s after %d tries", d.Name, out.Error, out.Attempts)
		}
		fmt.Printf("Sent a test to %s (%d, %d %s).\n", d.Target(), out.Code, out.Attempts, map[bool]string{true: "try", false: "tries"}[out.Attempts == 1])
		return nil
	case "log":
		id, err := idArg()
		if err != nil {
			return err
		}
		log, err := store.Log(id)
		if err != nil {
			return err
		}
		var out []destinations.Delivery
		for _, d := range log {
			if *status != "" && d.Status != *status {
				continue
			}
			out = append(out, d)
			if len(out) >= *limit {
				break
			}
		}
		if *asJSON {
			if out == nil {
				out = []destinations.Delivery{}
			}
			return printJSON(out)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "TIME\tKIND\tALERT\tSTATUS\tTRIES\tCODE\tERROR")
		for _, d := range out {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", d.At.UTC().Format("2006-01-02 15:04:05"), d.Kind, d.Alert, d.Status, d.Attempts, d.Code, d.Error)
		}
		return tw.Flush()
	}
	return usageErr("destinations %s: the subcommands are list, show, add, set, test, log, remove", args[0])
}
