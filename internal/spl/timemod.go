// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseTime resolves a Splunk time modifier such as "-15m@m", "@d-1d",
// "now", an epoch value, or an absolute timestamp, relative to now, in UTC.
func ParseTime(s string, now time.Time) (time.Time, error) {
	return ParseTimeIn(s, now, time.UTC)
}

// ParseTimeIn is ParseTime in a time zone, as Splunk resolves modifiers in
// the user's: snaps such as @d and @w1 land on the zone's midnight, and an
// absolute timestamp without an offset is a wall-clock time there. An epoch
// or a timestamp with an offset is the same instant anywhere. The result
// is in UTC.
func ParseTimeIn(s string, now time.Time, loc *time.Location) (time.Time, error) {
	if loc == nil {
		loc = time.UTC
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty time modifier")
	}
	now = now.In(loc)
	lower := strings.ToLower(s)
	if lower == "now" || lower == "now()" {
		return now.UTC(), nil
	}
	if t, ok := parseAbsolute(s, loc); ok {
		return t, nil
	}
	if s[0] == '-' || s[0] == '+' || s[0] == '@' {
		return parseRelative(s, now)
	}
	if isDigit(s[0]) {
		// A bare number is an epoch; anything else that starts with a digit
		// is a relative offset without a sign, which Splunk treats as a
		// positive offset.
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			sec := int64(f)
			return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC(), nil
		}
		return parseRelative("+"+s, now)
	}
	return time.Time{}, fmt.Errorf("unrecognized time modifier %q", s)
}

var absoluteLayouts = []string{
	"01/02/2006:15:04:05",
	"01/02/2006",
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02T15:04",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04",
	"2006-01-02",
}

func parseAbsolute(s string, loc *time.Location) (time.Time, bool) {
	for _, layout := range absoluteLayouts {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// TimeUnit is the unit of a relative time modifier step.
type TimeUnit int

const (
	UnitSecond TimeUnit = iota
	UnitMinute
	UnitHour
	UnitDay
	UnitWeek
	UnitMonth
	UnitQuarter
	UnitYear
)

func parseUnit(s string) (TimeUnit, bool) {
	switch strings.ToLower(s) {
	case "s", "sec", "secs", "second", "seconds":
		return UnitSecond, true
	case "m", "min", "mins", "minute", "minutes":
		return UnitMinute, true
	case "h", "hr", "hrs", "hour", "hours":
		return UnitHour, true
	case "d", "day", "days":
		return UnitDay, true
	case "w", "week", "weeks":
		return UnitWeek, true
	case "mon", "month", "months":
		return UnitMonth, true
	case "q", "qtr", "qtrs", "quarter", "quarters":
		return UnitQuarter, true
	case "y", "yr", "yrs", "year", "years":
		return UnitYear, true
	}
	return 0, false
}

func addUnit(t time.Time, n int, u TimeUnit) time.Time {
	switch u {
	case UnitSecond:
		return t.Add(time.Duration(n) * time.Second)
	case UnitMinute:
		return t.Add(time.Duration(n) * time.Minute)
	case UnitHour:
		return t.Add(time.Duration(n) * time.Hour)
	case UnitDay:
		return t.AddDate(0, 0, n)
	case UnitWeek:
		return t.AddDate(0, 0, 7*n)
	case UnitMonth:
		return t.AddDate(0, n, 0)
	case UnitQuarter:
		return t.AddDate(0, 3*n, 0)
	case UnitYear:
		return t.AddDate(n, 0, 0)
	}
	return t
}

// snap moves t back to the start of its unit, in t's own location.
func snap(t time.Time, u TimeUnit, weekday int) time.Time {
	y, m, d := t.Date()
	loc := t.Location()
	switch u {
	case UnitSecond:
		return time.Date(y, m, d, t.Hour(), t.Minute(), t.Second(), 0, loc)
	case UnitMinute:
		return time.Date(y, m, d, t.Hour(), t.Minute(), 0, 0, loc)
	case UnitHour:
		return time.Date(y, m, d, t.Hour(), 0, 0, 0, loc)
	case UnitDay:
		return time.Date(y, m, d, 0, 0, 0, 0, loc)
	case UnitWeek:
		day := time.Date(y, m, d, 0, 0, 0, 0, loc)
		diff := (int(day.Weekday()) - weekday + 7) % 7
		return day.AddDate(0, 0, -diff)
	case UnitMonth:
		return time.Date(y, m, 1, 0, 0, 0, 0, loc)
	case UnitQuarter:
		qm := time.Month((int(m)-1)/3*3 + 1)
		return time.Date(y, qm, 1, 0, 0, 0, 0, loc)
	case UnitYear:
		return time.Date(y, 1, 1, 0, 0, 0, 0, loc)
	}
	return t
}

// RelStep is one step of a relative time modifier, applied left to right:
// an offset of N units (N negative for -), or with Snap a move back to the
// start of the unit; Weekday is the day a week snap lands on, 0 for Sunday.
type RelStep struct {
	Snap    bool
	N       int
	Unit    TimeUnit
	Weekday int
}

// ParseRelative parses a relative time modifier such as "-1d@d+3h" or
// "@w1" into its steps. "now" has none.
func ParseRelative(s string) ([]RelStep, error) {
	s = strings.TrimSpace(s)
	if l := strings.ToLower(s); l == "now" || l == "now()" {
		return nil, nil
	}
	if s == "" || (s[0] != '-' && s[0] != '+' && s[0] != '@') {
		return nil, fmt.Errorf("%q is not a relative time modifier", s)
	}
	var steps []RelStep
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '@':
			i++
			start := i
			for i < len(s) && isLetter(s[i]) {
				i++
			}
			unit := s[start:i]
			weekday := 0
			if strings.HasPrefix(strings.ToLower(unit), "w") && i < len(s) && isDigit(s[i]) {
				weekday = int(s[i] - '0')
				i++
				if weekday > 7 {
					return nil, fmt.Errorf("bad weekday in %q", s)
				}
				if weekday == 7 {
					weekday = 0
				}
			}
			u, ok := parseUnit(unit)
			if !ok {
				return nil, fmt.Errorf("unknown snap unit %q in %q", unit, s)
			}
			steps = append(steps, RelStep{Snap: true, Unit: u, Weekday: weekday})
		case c == '-' || c == '+':
			sign := 1
			if c == '-' {
				sign = -1
			}
			i++
			start := i
			for i < len(s) && isDigit(s[i]) {
				i++
			}
			n := 1
			if i > start {
				n, _ = strconv.Atoi(s[start:i]) // cannot fail: s[start:i] is a run of digits
			}
			ustart := i
			for i < len(s) && isLetter(s[i]) {
				i++
			}
			u, ok := parseUnit(s[ustart:i])
			if !ok {
				return nil, fmt.Errorf("unknown time unit %q in %q", s[ustart:i], s)
			}
			steps = append(steps, RelStep{N: sign * n, Unit: u})
		default:
			return nil, fmt.Errorf("unexpected %q in time modifier %q", string(c), s)
		}
	}
	return steps, nil
}

// ApplyRelative applies the steps to t, snapping in t's location.
func ApplyRelative(steps []RelStep, t time.Time) time.Time {
	for _, st := range steps {
		if st.Snap {
			t = snap(t, st.Unit, st.Weekday)
		} else {
			t = addUnit(t, st.N, st.Unit)
		}
	}
	return t
}

func parseRelative(s string, now time.Time) (time.Time, error) {
	steps, err := ParseRelative(s)
	if err != nil {
		return now, err
	}
	return ApplyRelative(steps, now).UTC(), nil
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
