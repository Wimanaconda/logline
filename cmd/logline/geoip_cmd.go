// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/geoip"
)

// geoipCmd loads, shows and removes the GeoIP database iplocation reads
// (docs/LOOKUPS.md, "GeoIP"), as the Lookups page does:
//
//	logline geoip status [--json]
//	logline geoip load <file> [--check] [--name <file name>]
//	logline geoip remove
//
// The file is DB-IP's IP to City Lite CSV (gzip or plain) or MaxMind's
// GeoLite2 City CSV zip, downloaded by the administrator; Logline
// downloads none. On a cluster node the rows reach every data node
// through the replicated table, and each node makes its dictionaries
// when a search first needs them there.
func geoipCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("geoip needs a subcommand: status, load, remove")
	}
	fs := flag.NewFlagSet("geoip "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	check := fs.Bool("check", false, "load: read the file and say what it holds; load nothing")
	name := fs.String("name", "", "load: the file's name as the database's source gave it, when the file was renamed (a DB-IP file's month is read from it)")
	asJSON := fs.Bool("json", false, "status: print as JSON")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	title := ""
	switch args[0] {
	case "load":
		if len(rest) != 1 {
			return usageErr("geoip load <file> [--check] [--name <file name>]")
		}
		file := rest[0]
		n := *name
		if n == "" {
			n = filepath.Base(file)
		}
		src, err := geoip.Open(file, n)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %s\n", n, geoip.LicenseOf(src.Format).Title)
		if *check {
			rv, err := src.Review(n)
			if err != nil {
				return err
			}
			printReview(rv)
			return nil
		}
	case "status", "remove":
		if len(rest) != 0 {
			return usageErr("geoip %s takes no arguments", args[0])
		}
	default:
		return usageErr("geoip: status, load, remove")
	}
	all, err := openStores(*data)
	if err != nil {
		return err
	}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	m := &geoip.Manager{State: all.state, DB: *db, Dir: *data, Nodes: func() []geoip.Node { return []geoip.Node{{Name: "local", Client: client}} }}
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	}
	switch args[0] {
	case "status":
		meta, err := m.Current()
		if err != nil {
			return err
		}
		if *asJSON {
			out, err := json.MarshalIndent(map[string]any{"database": meta}, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(out))
			return nil
		}
		if meta == nil {
			fmt.Println("No GeoIP database is loaded; iplocation fails until one is (logline geoip load <file>, or Settings, Lookups, GeoIP).")
			return nil
		}
		printMeta(meta)
		return nil
	case "remove":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		was, err := m.Remove(ctx)
		target := ""
		if was != nil {
			target = was.Title
		}
		record("geoip.remove", target, err, nil)
		if err != nil {
			return err
		}
		fmt.Printf("Removed %s (%s). iplocation fails until a database is loaded again.\n", was.Title, dateText(was.Date))
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	n := *name
	if n == "" {
		n = filepath.Base(rest[0])
	}
	fmt.Println("Loading; a City file takes a few minutes.")
	meta, err := m.LoadFile(ctx, rest[0], n, "cli")
	record("geoip.load", title, err, map[string]any{"file": n})
	if err != nil {
		return err
	}
	printMeta(meta)
	return nil
}

func dateText(d string) string {
	if d == "" {
		return "date not known"
	}
	return "dated " + d
}

func printReview(rv *geoip.Review) {
	fmt.Printf("  date:      %s\n", dateText(rv.Date))
	fmt.Printf("  size:      %d bytes\n", rv.Bytes)
	fmt.Printf("  networks:  %d rows (%d IPv4, %d IPv6), %d with no location\n", rv.Rows, rv.IPv4, rv.IPv6, rv.Skipped)
	printLicense(rv.License)
}

func printMeta(m *geoip.Meta) {
	fmt.Printf("%s (%s), loaded %s by %s\n", m.Title, dateText(m.Date), m.LoadedAt.Format("2006-01-02 15:04 UTC"), m.LoadedBy)
	if m.File != "" {
		fmt.Printf("  file:      %s\n", m.File)
	}
	fmt.Printf("  networks:  %d rows (%d IPv4, %d IPv6); %d in the table, %d places\n", m.Rows, m.IPv4, m.IPv6, m.Networks, m.Locations)
	printLicense(m.License)
}

func printLicense(l geoip.License) {
	fmt.Printf("  license:   %s\n", l.License)
	if l.Attribution != "" {
		fmt.Printf("  attribution, shown wherever its data is: %s", l.Attribution)
		if l.AttributionURL != "" && l.AttributionURL != "https://www.maxmind.com" {
			fmt.Printf(" (%s)", l.AttributionURL)
		}
		fmt.Println()
	}
	fmt.Fprintln(os.Stdout, "  Logline ships and downloads no GeoIP data; the administrator supplies the file under its license.")
}

// cliGeoIP is what a terminal search's iplocation reads: the database
// the data directory's state names, checked on this host's ClickHouse.
func cliGeoIP(client *ch.Client, db string) func() (*chsql.GeoIPDef, error) {
	return func() (*chsql.GeoIPDef, error) {
		dir := defaultDataDir()
		if _, err := os.Stat(dir); err != nil {
			return nil, chsql.ErrNoGeoIP
		}
		st, err := openState(dir)
		if err != nil {
			return nil, err
		}
		m := &geoip.Manager{State: st, DB: db}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return m.Resolve(ctx, []geoip.Node{{Name: "local", Client: client}})
	}
}
