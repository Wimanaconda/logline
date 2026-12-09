// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package devdata

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
)

// Activity is a second dataset, written for the Unusual activity alerts
// (docs/BASELINES.md): weeks of sign-ins per user and processes per
// host with a daily and weekly rhythm, and a few anomalies put in on
// purpose, so a test can say what must fire and what must not. Every
// value is made here from a seeded generator; nothing is copied from
// anywhere.
//
//   - index=auth, sourcetype activity:auth: `user`, `src_ip`,
//     `country`, `action` (success or failure), `app`; each user signs
//     in more on weekday working hours than at night and at weekends.
//   - index=os, sourcetype activity:proc: `process`, `user`, `pid`; each
//     host runs the processes of its kind (web, db, build, infra) all
//     day.
//
// The anomalies, all on the last day before End (ActivityAnomalies):
//
//   - SpikeUser fails to sign in SpikeFactor times their usual number in
//     the hour at SpikeHour;
//   - DropHost logs nothing for the six hours from DropHour;
//   - NewCountryUser signs in from NewCountry for the first time, at
//     NewCountryHour;
//   - NewProcessHost runs NewProcess for the first time, at
//     NewProcessHour;
//   - RareProcess runs on RareHost alone, from the second week on;
//   - LateUser is first seen two days before End, so it is still
//     warming up and must not fire whatever it does.
type ActivityOptions struct {
	// End is where the data stops: a whole hour. Weeks of it end there.
	End   time.Time
	Weeks int
	// Noise is how much a count varies around its rhythm, 0 to 1 (0.1 is
	// ten percent either way).
	Noise float64
	// Users and Hosts are how many of each; 0 is every one (24 and 13).
	Users, Hosts int
	Seed         int64
}

// The anomalies the Activity dataset holds; the hours are hours of the
// last day, UTC.
const (
	SpikeUser      = "mallory"
	SpikeHour      = 14
	SpikeFactor    = 15
	DropHost       = "web-04"
	DropHour       = 9
	NewCountryUser = "alice"
	NewCountry     = "Brazil"
	NewCountryHour = 3
	NewProcessHost = "db-02"
	NewProcess     = "nc"
	NewProcessHour = 2
	RareProcess    = "xmrig"
	RareHost       = "build-01"
	LateUser       = "newhire"
)

var (
	activityUsers = []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "niaj",
		"olivia", "peggy", "rupert", "sybil", "trent", "victor", "walter", "wendy", "xavier", "yolanda", "zara", "quentin"}
	activityHosts     = []string{"web-01", "web-02", "web-03", "web-04", "db-01", "db-02", "db-03", "build-01", "build-02", "build-03", "infra-01", "infra-02", "infra-03"}
	activityCountries = []string{"United States", "Canada", "Germany", "United Kingdom", "Japan", "Australia"}
	// Each kind of host runs its own processes, and there are at least
	// three of each kind, so none of their processes is rare.
	hostProcesses = map[string][]string{
		"web":   {"nginx", "php-fpm", "sshd", "cron", "node_exporter"},
		"db":    {"postgres", "pgbouncer", "sshd", "cron", "node_exporter"},
		"build": {"jenkins", "java", "git", "sshd", "cron", "docker"},
		"infra": {"postfix", "openvpn", "smbd", "sshd", "cron"},
	}
)

// rhythm is how busy an hour is, 0.1 to 1: working hours on weekdays the
// most, nights and weekends the least.
func rhythm(t time.Time) float64 {
	h := float64(t.Hour())
	day := 0.15 + 0.85*math.Max(0, math.Sin((h-6)/12*math.Pi))
	if wd := t.Weekday(); wd == time.Saturday || wd == time.Sunday {
		day *= 0.35
	}
	return math.Max(0.1, day)
}

func noisy(r *rand.Rand, mean, noise float64) int {
	v := mean * (1 + noise*(2*r.Float64()-1))
	return int(math.Round(math.Max(0, v)))
}

// Activity generates the dataset, sorted by time.
func Activity(o ActivityOptions) []Event {
	if o.Weeks <= 0 {
		o.Weeks = 5
	}
	if o.Users <= 0 || o.Users > len(activityUsers) {
		o.Users = len(activityUsers)
	}
	if o.Hosts <= 0 || o.Hosts > len(activityHosts) {
		o.Hosts = len(activityHosts)
	}
	r := rand.New(rand.NewSource(o.Seed + 7))
	end := o.End.UTC().Truncate(time.Hour)
	start := end.Add(-time.Duration(o.Weeks) * 7 * 24 * time.Hour)
	last := end.Add(-24 * time.Hour)
	users := append([]string{}, activityUsers[:o.Users]...)
	if !contains(users, SpikeUser) {
		users = append(users, SpikeUser)
	}
	if !contains(users, NewCountryUser) {
		users = append(users, NewCountryUser)
	}
	hosts := append([]string{}, activityHosts[:o.Hosts]...)
	for _, h := range []string{DropHost, NewProcessHost, RareHost} {
		if !contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	base := map[string]float64{}
	home := map[string]string{}
	for i, u := range users {
		base[u] = 4 + float64((i*7)%9)
		home[u] = activityCountries[i%len(activityCountries)]
	}
	home[NewCountryUser] = "United States"
	var out []Event
	at := func(t time.Time, n int) []time.Time {
		ts := make([]time.Time, n)
		for i := range ts {
			ts[i] = t.Add(time.Duration(r.Int63n(int64(time.Hour)))).Truncate(time.Millisecond)
		}
		return ts
	}
	for t := start; t.Before(end); t = t.Add(time.Hour) {
		lastDay := !t.Before(last)
		for i, u := range users {
			mean := base[u] * rhythm(t)
			n := noisy(r, mean, o.Noise)
			fails := noisy(r, mean*0.1, o.Noise)
			if lastDay && u == SpikeUser && t.Hour() == SpikeHour {
				fails = int(math.Max(1, mean) * SpikeFactor)
			}
			for _, ts := range at(t, n) {
				country := home[u]
				out = append(out, authEvent2(ts, u, i, country, "success"))
			}
			for _, ts := range at(t, fails) {
				out = append(out, authEvent2(ts, u, i, home[u], "failure"))
			}
			if lastDay && u == NewCountryUser && t.Hour() == NewCountryHour {
				out = append(out, authEvent2(t.Add(17*time.Minute), u, i, NewCountry, "success"))
			}
		}
		// The late user: from two days before the end, busy from the start.
		if !t.Before(end.Add(-48 * time.Hour)) {
			for _, ts := range at(t, noisy(r, 6*rhythm(t), o.Noise)) {
				out = append(out, authEvent2(ts, LateUser, 99, "Canada", "success"))
			}
			if t.Hour() == 20 && lastDay {
				for _, ts := range at(t, 60) {
					out = append(out, authEvent2(ts, LateUser, 99, "Canada", "failure"))
				}
			}
		}
		for _, h := range hosts {
			if lastDay && h == DropHost && t.Hour() >= DropHour && t.Hour() < DropHour+6 {
				continue
			}
			procs := hostProcesses[strings.SplitN(h, "-", 2)[0]]
			for _, p := range procs {
				for _, ts := range at(t, noisy(r, 3+2*rhythm(t), o.Noise)) {
					out = append(out, procEvent(ts, h, p))
				}
			}
			if h == RareHost && t.After(start.Add(7*24*time.Hour)) && t.Hour()%6 == 0 {
				out = append(out, procEvent(t.Add(5*time.Minute), h, RareProcess))
			}
			if lastDay && h == NewProcessHost && t.Hour() == NewProcessHour {
				out = append(out, procEvent(t.Add(23*time.Minute), h, NewProcess))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func authEvent2(t time.Time, user string, i int, country, action string) Event {
	ip := fmt.Sprintf("10.%d.%d.%d", 20+i%5, i, 10+i%200)
	if country != "United States" && country != "Canada" && user == NewCountryUser {
		ip = "198.51.100.23"
	}
	raw := fmt.Sprintf("%s app=vpn action=%s user=%s src_ip=%s country=%q", t.Format(time.RFC3339), action, user, ip, country)
	return Event{Time: t, Index: "auth", Host: "vpn-01", Source: "/var/log/vpn/auth.log", Sourcetype: "activity:auth", Raw: raw,
		Fields: map[string]any{"user": user, "src_ip": ip, "country": country, "action": action, "app": "vpn"}}
}

func procEvent(t time.Time, host, process string) Event {
	user := "root"
	if process == "nginx" || process == "php-fpm" {
		user = "www-data"
	}
	pid := 1000 + int(t.UnixMilli()%30000)
	raw := fmt.Sprintf("%s %s exec process=%s user=%s pid=%d", t.Format(time.RFC3339), host, process, user, pid)
	return Event{Time: t, Index: "os", Host: host, Source: "/var/log/audit/exec.log", Sourcetype: "activity:proc", Raw: raw,
		Fields: map[string]any{"process": process, "user": user, "pid": pid}}
}

// LoadActivity creates the schema when missing and inserts the Activity
// dataset into db's events table, in batches.
func LoadActivity(ctx context.Context, c *ch.Client, db string, o ActivityOptions) (int, error) {
	for _, stmt := range schema.Statements(db) {
		if err := c.Exec(ctx, stmt); err != nil {
			return 0, fmt.Errorf("creating schema: %w", err)
		}
	}
	events := Activity(o)
	const batch = 50000
	for i := 0; i < len(events); i += batch {
		j := min(i+batch, len(events))
		rows := make([]map[string]any, 0, j-i)
		for _, e := range events[i:j] {
			rows = append(rows, map[string]any{
				"_time": e.Time.Format("2006-01-02 15:04:05.000"), "_indextime": e.Time.Add(2 * time.Second).Format("2006-01-02 15:04:05.000"),
				"index": e.Index, "host": e.Host, "source": e.Source, "sourcetype": e.Sourcetype, "_raw": e.Raw, "fields": e.Fields,
			})
		}
		if err := c.InsertWith(ctx, fmt.Sprintf("`%s`.`events`", db), rows, schema.InsertSettings("events")); err != nil {
			return i, fmt.Errorf("inserting events: %w", err)
		}
	}
	return len(events), nil
}
