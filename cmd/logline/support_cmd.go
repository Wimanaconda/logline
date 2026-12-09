// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/support"
)

// logline support-bundle: one tar.gz for a bug report, with doctor's
// report, the host facts, the versions, the configuration and the
// generated Vector configuration with every secret redacted, the last
// hour of the services' journals and of index=_internal, and
// ClickHouse's parts and error counters. Run as root to include the
// configuration; without root it holds what it can read and lists the
// rest. With --send the bundle goes to logline.cloud as a support case
// (docs/SELF-LOGGING.md, "Sending a bundle"), the case id and its claim
// code are printed, and the case is recorded where the About page keeps
// the cases it sent, so the engine checks it for replies and the page
// lists it; nothing is sent without the flag.
func supportBundleCmd(args []string) error {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	root := fs.String("root", "/", "install root")
	out := fs.String("out", "", "where to write the bundle (default logline-support-<host>-<time>.tar.gz in the current directory; with --send, a temporary file that is removed)")
	since := fs.Duration("since", time.Hour, "how far back the journals and index=_internal go")
	parts := fs.String("parts", "", "the parts to include, a comma list of config, stores, logs, doctor (default all)")
	send := fs.Bool("send", false, "send the bundle to the maintainers as a support case and print the case id")
	subject := fs.String("subject", "", "with --send: the case's subject (default \"Support bundle from the command line\")")
	message := fs.String("message", "", "with --send: what to tell the maintainers")
	server := fs.String("server", envOr(support.ServerEnv, support.DefaultServer), "with --send: the support endpoint (default $"+support.ServerEnv+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	partList, err := support.ParseParts(*parts)
	if err != nil {
		return err
	}
	keep := *out != ""
	if *out == "" && !*send {
		host, _ := os.Hostname() // best effort: the name is only part of the file name
		if host == "" {
			host = "host"
		}
		*out = fmt.Sprintf("logline-support-%s-%s.tar.gz", host, time.Now().UTC().Format("20060102T150405Z"))
		keep = true
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	p := install.Paths{Root: *root}
	opts := support.Options{Paths: p, Sys: &install.Sys{Log: stepLog(), Rehearsal: *root != "/"}, Since: *since, Parts: partList, Version: version, Out: *out}
	if dsn := os.Getenv("LOGLINE_CH_DSN"); dsn != "" && *root == "/" {
		if c, err := ch.Open(dsn, "logline"); err == nil {
			opts.Client = c
		}
	}
	res, err := support.Build(ctx, opts)
	if err != nil {
		return err
	}
	if !keep {
		defer os.Remove(res.Path) // best effort: a temporary file; the next run makes another
	}
	rep := res.Manifest
	if keep {
		fmt.Printf("wrote %s (%d files, %d bytes, mode 0600)\n", res.Path, len(rep.Files), rep.Bytes)
	} else {
		fmt.Printf("built a bundle of %d files, %d bytes\n", len(rep.Files), rep.Bytes)
	}
	fmt.Println("it holds no secrets: tokens, passwords and hashes are redacted; the master key, secrets.json, sessions, API tokens, the audit log and the search histories are left out")
	if len(rep.Missing) > 0 {
		fmt.Printf("not included (%d):\n", len(rep.Missing))
		for _, m := range rep.Missing {
			fmt.Println("  " + m)
		}
		if all := strings.ToLower(strings.Join(rep.Missing, "\n")); os.Geteuid() != 0 && (strings.Contains(all, "permission denied") || strings.Contains(all, "journal/")) {
			fmt.Println("run as root to include the configuration and the journals")
		}
	}
	if !*send {
		return nil
	}
	c := support.Case{Kind: support.KindBundle, Subject: *subject, Text: *message, Parts: partList, Bundle: res.Path}
	if c.Subject == "" {
		c.Subject = "Support bundle from the command line"
	}
	if c.Text == "" {
		c.Text = "Sent with logline support-bundle --send; no message was given."
	}
	open := func() (state.Store, error) {
		if p.Installed() {
			st, _, err := install.OpenState(ctx, p, nil)
			return st, err
		}
		if *root != "/" {
			return nil, nil // a rehearsal root without an install: nowhere to record
		}
		return openState(defaultDataDir())
	}
	return sendSupportCase(ctx, support.Sender{URL: *server, Version: version}, c, rep.Bytes, open, os.Stdout)
}

// sendSupportCase sends c and records it in the state open returns, in
// support.SentDoc as the UI records the cases it sends: with its claim
// code, so the engine asks the service about it and the About page lists
// it. open returning a nil store records nothing. A case the service
// opened is recorded even when its bundle did not reach it; a failure to
// record is a warning, since the case is sent and its claim code printed.
func sendSupportCase(ctx context.Context, s support.Sender, c support.Case, bytes int64, open func() (state.Store, error), out io.Writer) error {
	rc, err := s.Send(ctx, c)
	var ue *support.UploadError
	if err != nil && !errors.As(err, &ue) {
		return fmt.Errorf("send: %w", err)
	}
	fmt.Fprintf(out, "sent case %s: %s\n", rc.ID, rc.URL)
	if rc.Claim != "" {
		fmt.Fprintf(out, "claim code %s: %s\n", rc.Claim, support.ClaimSentence)
	}
	sent := support.SentCase{ID: rc.ID, URL: rc.URL, Claim: rc.Claim, Kind: c.Kind, Subject: c.Subject, At: time.Now().UTC(), Parts: c.Parts, Bytes: bytes, Actor: actor()}
	if ue != nil {
		sent.Parts, sent.Bytes = nil, 0
	}
	st, err := open()
	if err == nil && st != nil {
		err = support.RecordSent(st, sent)
		_ = st.Close() // best effort: the record is written or err says why
		if err == nil {
			fmt.Fprintln(out, "recorded on this host: Settings, About lists the case and the engine checks it for replies")
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: the case is sent, but this host could not record it (%v): keep its claim code to follow it on logline.cloud\n", err)
	}
	if ue != nil {
		// The case is open; the bundle is not on it.
		return fmt.Errorf("the bundle did not reach the case: %w", ue.Err)
	}
	return nil
}
