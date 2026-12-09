// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"testing"
	"time"
)

func TestCron(t *testing.T) {
	at := func(s string) time.Time {
		t, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			panic(err)
		}
		return t
	}
	cases := []struct {
		expr  string
		match []string
		miss  []string
		next  string // after 2026-11-08 20:58
		words string
	}{
		{"*/5 * * * *", []string{"2026-11-08 20:55", "2026-11-08 00:00"}, []string{"2026-11-08 20:56"}, "2026-11-08 21:00", "every 5 minutes"},
		{"0 * * * *", []string{"2026-11-08 21:00"}, []string{"2026-11-08 21:01"}, "2026-11-08 21:00", "every hour at :00"},
		{"30 6 * * *", []string{"2026-11-09 06:30"}, []string{"2026-11-09 06:31", "2026-11-09 07:30"}, "2026-11-09 06:30", "every day at 06:30"},
		{"0 9 * * 1-5", []string{"2026-11-09 09:00"}, []string{"2026-11-08 09:00"}, "2026-11-09 09:00", "every weekday at 09:00"},
		{"0 9 * * 0", []string{"2026-11-08 09:00"}, []string{"2026-11-09 09:00"}, "2026-11-15 09:00", "every Sunday at 09:00"},
		{"0 9 * * 7", []string{"2026-11-08 09:00"}, []string{"2026-11-09 09:00"}, "2026-11-15 09:00", "every Sunday at 09:00"},
		{"0 0 1 * *", []string{"2026-12-01 00:00"}, []string{"2026-11-08 00:00"}, "2026-12-01 00:00", "on the 1st of every month at 00:00"},
		{"0 0 15 * 1", []string{"2026-11-15 00:00", "2026-11-09 00:00"}, []string{"2026-11-10 00:00"}, "2026-11-09 00:00", "cron 0 0 15 * 1"},
		{"0 12 * 2 *", []string{"2027-02-03 12:00"}, []string{"2026-11-08 12:00"}, "2027-02-01 12:00", "cron 0 12 * 2 *"},
		{"1,31 */2 * * *", []string{"2026-11-08 22:01", "2026-11-08 22:31"}, []string{"2026-11-08 21:01"}, "2026-11-08 22:01", "cron 1,31 */2 * * *"},
		{"15 */6 * * *", []string{"2026-11-09 00:15"}, []string{"2026-11-09 01:15"}, "2026-11-09 00:15", "every 6 hours at :15"},
	}
	after := at("2026-11-08 20:58")
	for _, c := range cases {
		cr, err := ParseCron(c.expr)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		for _, m := range c.match {
			if !cr.Matches(at(m)) {
				t.Errorf("%s should match %s", c.expr, m)
			}
		}
		for _, m := range c.miss {
			if cr.Matches(at(m)) {
				t.Errorf("%s should not match %s", c.expr, m)
			}
		}
		if got := cr.Next(after); got.Format("2006-01-02 15:04") != c.next {
			t.Errorf("%s next after %s = %s, want %s", c.expr, after.Format("2006-01-02 15:04"), got.Format("2006-01-02 15:04"), c.next)
		}
		if got := cr.Describe(); got != c.words {
			t.Errorf("%s describes as %q, want %q", c.expr, got, c.words)
		}
	}
	for _, bad := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-1 * * * *", "a * * * *", "* * * * * *"} {
		if _, err := ParseCron(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if cr, _ := ParseCron("0 0 31 2 *"); !cr.Next(after).IsZero() {
		t.Error("the 31st of February has a next run")
	}
}

func TestCronPrev(t *testing.T) {
	utc := func(s string) time.Time {
		t, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			panic(err)
		}
		return t
	}
	floor := utc("2026-10-01 00:00")
	cases := []struct {
		expr, now, want string
	}{
		{"*/5 * * * *", "2026-11-08 20:58", "2026-11-08 20:55"},
		{"*/5 * * * *", "2026-11-08 20:55", "2026-11-08 20:50"}, // the minute itself is the tick's, not missed
		{"0 0 * * *", "2026-11-08 20:58", "2026-11-08 00:00"},
		{"30 6 * * 1", "2026-11-08 20:58", "2026-11-02 06:30"},
		{"0 9 1 * *", "2026-11-08 20:58", "2026-11-01 09:00"},
		{"0 9 1 10 *", "2026-11-08 20:58", "2026-10-01 09:00"},
		{"0 9 1 9 *", "2026-11-08 20:58", ""}, // before the floor
	}
	for _, c := range cases {
		cr, err := ParseCron(c.expr)
		if err != nil {
			t.Fatal(err)
		}
		got := cr.Prev(utc(c.now), floor)
		if (c.want == "" && !got.IsZero()) || (c.want != "" && !got.Equal(utc(c.want))) {
			t.Errorf("%s before %s = %v, want %s", c.expr, c.now, got, c.want)
		}
	}
	// A zone half an hour off UTC: the hour skip keeps to its wall clock.
	kol, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no zone data")
	}
	cr, _ := ParseCron("45 9 * * *")
	now := time.Date(2026, 11, 8, 10, 15, 0, 0, kol)
	if got := cr.Prev(now, floor); !got.Equal(time.Date(2026, 11, 8, 9, 45, 0, 0, kol)) {
		t.Errorf("Kolkata: %v", got)
	}
}
