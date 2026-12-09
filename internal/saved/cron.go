// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Cron is a parsed five-field schedule: minute, hour, day of month,
// month and day of week, each a set. As in cron, when both the day of
// month and the day of week are restricted a date matches either.
type Cron struct {
	Text    string
	min     uint64
	hour    uint64
	dom     uint64
	mon     uint64
	dow     uint64
	domStar bool
	dowStar bool
}

type cronField struct {
	name     string
	min, max int
}

var cronFields = []cronField{{"minute", 0, 59}, {"hour", 0, 23}, {"day of month", 1, 31}, {"month", 1, 12}, {"day of week", 0, 7}}

// ParseCron parses "minute hour day-of-month month day-of-week": each
// field a number, a range (1-5), a list (1,3,5), a step (*/5, 1-30/2)
// or *; the day of week 0 to 7 with 0 and 7 both Sunday.
func ParseCron(expr string) (Cron, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return Cron{}, errors.New("a schedule is five fields: minute hour day-of-month month day-of-week")
	}
	c := Cron{Text: strings.Join(fields, " ")}
	sets := make([]uint64, 5)
	for i, f := range fields {
		set, star, err := parseCronField(f, cronFields[i])
		if err != nil {
			return Cron{}, fmt.Errorf("%s: %w", cronFields[i].name, err)
		}
		sets[i] = set
		switch i {
		case 2:
			c.domStar = star
		case 4:
			c.dowStar = star
			if set&(1<<7) != 0 {
				set |= 1 // 7 is Sunday too
			}
			sets[i] = set
		}
	}
	c.min, c.hour, c.dom, c.mon, c.dow = sets[0], sets[1], sets[2], sets[3], sets[4]
	return c, nil
}

func parseCronField(f string, cf cronField) (set uint64, star bool, err error) {
	for _, part := range strings.Split(f, ",") {
		rng, stepText, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			step, err = strconv.Atoi(stepText)
			if err != nil || step < 1 {
				return 0, false, fmt.Errorf("%q: the step after / is a number from 1", part)
			}
		}
		lo, hi := cf.min, cf.max
		switch {
		case rng == "*":
			if !hasStep {
				star = true
			}
		case strings.Contains(rng, "-"):
			a, b, _ := strings.Cut(rng, "-")
			if lo, err = cronNum(a, cf); err != nil {
				return 0, false, err
			}
			if hi, err = cronNum(b, cf); err != nil {
				return 0, false, err
			}
			if lo > hi {
				return 0, false, fmt.Errorf("%q: the range runs backwards", part)
			}
		default:
			if lo, err = cronNum(rng, cf); err != nil {
				return 0, false, err
			}
			hi = lo
			if hasStep {
				hi = cf.max
			}
		}
		for v := lo; v <= hi; v += step {
			set |= 1 << uint(v)
		}
	}
	return set, star, nil
}

func cronNum(s string, cf cronField) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", s)
	}
	if n < cf.min || n > cf.max {
		return 0, fmt.Errorf("%d is outside %d to %d", n, cf.min, cf.max)
	}
	return n, nil
}

func has(set uint64, v int) bool { return set&(1<<uint(v)) != 0 }

// Matches says whether the minute t falls in is one the schedule names.
func (c Cron) Matches(t time.Time) bool {
	if !has(c.min, t.Minute()) || !has(c.hour, t.Hour()) || !has(c.mon, int(t.Month())) {
		return false
	}
	dom := has(c.dom, t.Day())
	dow := has(c.dow, int(t.Weekday()))
	switch {
	case c.domStar && c.dowStar:
		return true
	case c.domStar:
		return dow
	case c.dowStar:
		return dom
	default:
		return dom || dow
	}
}

// Next is the first matching minute after t, or the zero time when none
// comes within a year (a schedule such as the 31st of February).
func (c Cron) Next(t time.Time) time.Time {
	t = t.Truncate(time.Minute).Add(time.Minute)
	end := t.AddDate(1, 0, 1)
	for ; t.Before(end); t = t.Add(time.Minute) {
		if !has(c.mon, int(t.Month())) {
			// Skip to the first of the next month.
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location()).Add(-time.Minute)
			continue
		}
		if !has(c.hour, t.Hour()) {
			t = t.Truncate(time.Hour).Add(time.Hour).Add(-time.Minute)
			continue
		}
		if c.Matches(t) {
			return t
		}
	}
	return time.Time{}
}

// Prev is the last matching minute before the minute t falls in and
// after floor, or the zero time when there is none. It reads the wall
// clock of t's location, as Matches does.
func (c Cron) Prev(t, floor time.Time) time.Time {
	loc := t.Location()
	t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, loc).Add(-time.Minute)
	for t.After(floor) {
		switch {
		case !has(c.mon, int(t.Month())):
			// To the last minute of the month before.
			t = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc).Add(-time.Minute)
		case !has(c.hour, t.Hour()):
			// To the last minute of the hour before.
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, loc).Add(-time.Minute)
		case c.Matches(t):
			return t
		default:
			t = t.Add(-time.Minute)
		}
	}
	return time.Time{}
}

// Describe says the schedule in words where it has a common shape, else
// the expression itself.
func (c Cron) Describe() string {
	f := strings.Fields(c.Text)
	if len(f) != 5 {
		return c.Text
	}
	min, hour, dom, mon, dow := f[0], f[1], f[2], f[3], f[4]
	if dom == "*" && mon == "*" && dow == "*" {
		switch {
		case min == "*" && hour == "*":
			return "every minute"
		case strings.HasPrefix(min, "*/") && hour == "*":
			n := strings.TrimPrefix(min, "*/")
			if n == "1" {
				return "every minute"
			}
			return "every " + n + " minutes"
		case isNum(min) && hour == "*":
			return "every hour at :" + pad(min)
		case isNum(min) && strings.HasPrefix(hour, "*/"):
			return "every " + strings.TrimPrefix(hour, "*/") + " hours at :" + pad(min)
		case isNum(min) && isNum(hour):
			return "every day at " + pad(hour) + ":" + pad(min)
		}
	}
	if dom == "*" && mon == "*" && isNum(min) && isNum(hour) {
		if names := dayNames(dow); names != "" {
			return "every " + names + " at " + pad(hour) + ":" + pad(min)
		}
	}
	if dow == "*" && mon == "*" && isNum(min) && isNum(hour) && isNum(dom) {
		return "on the " + ordinal(dom) + " of every month at " + pad(hour) + ":" + pad(min)
	}
	return "cron " + c.Text
}

func isNum(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

func pad(s string) string {
	if len(s) == 1 {
		return "0" + s
	}
	return s
}

func ordinal(s string) string {
	n, _ := strconv.Atoi(s) // cannot fail: the parser accepted the field as a number
	switch {
	case n%10 == 1 && n != 11:
		return s + "st"
	case n%10 == 2 && n != 12:
		return s + "nd"
	case n%10 == 3 && n != 13:
		return s + "rd"
	}
	return s + "th"
}

var weekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}

func dayNames(dow string) string {
	if dow == "1-5" {
		return "weekday"
	}
	var names []string
	for _, p := range strings.Split(dow, ",") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 7 {
			return ""
		}
		names = append(names, weekdays[n])
	}
	return strings.Join(names, ", ")
}
