// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// span is a bucket size: a fixed Dur for seconds to weeks, or N calendar
// Units (month, quarter, year) with Dur 0. It mirrors chsql's span, and
// bucket mirrors its toStartOfInterval(..., 'UTC').
type span struct {
	N    int
	Unit string
	Dur  time.Duration
}

var spanRe = regexp.MustCompile(`^(\d+)?\s*([a-zA-Z]+)$`)

func parseSpan(s string) (span, error) {
	m := spanRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return span{}, fmt.Errorf("bad span %q", s)
	}
	n := 1
	if m[1] != "" {
		n, _ = strconv.Atoi(m[1]) // cannot fail: spanRe matched a run of digits
		if n <= 0 {
			return span{}, fmt.Errorf("bad span %q", s)
		}
	}
	switch strings.ToLower(m[2]) {
	case "s", "sec", "secs", "second", "seconds":
		return span{n, "SECOND", time.Duration(n) * time.Second}, nil
	case "m", "min", "mins", "minute", "minutes":
		return span{n, "MINUTE", time.Duration(n) * time.Minute}, nil
	case "h", "hr", "hrs", "hour", "hours":
		return span{n, "HOUR", time.Duration(n) * time.Hour}, nil
	case "d", "day", "days":
		return span{n, "DAY", time.Duration(n) * 24 * time.Hour}, nil
	case "w", "week", "weeks":
		return span{n, "WEEK", time.Duration(n) * 7 * 24 * time.Hour}, nil
	case "mon", "month", "months":
		return span{n, "MONTH", 0}, nil
	case "q", "qtr", "quarter", "quarters":
		return span{n, "QUARTER", 0}, nil
	case "y", "yr", "year", "years":
		return span{n, "YEAR", 0}, nil
	}
	return span{}, fmt.Errorf("unknown span unit %q", m[2])
}

// autoSpan picks a bucket size giving roughly a hundred buckets, as the
// SQL side does for timechart without span=.
func autoSpan(rng time.Duration) span { return binsSpan(rng, 100) }

// binsSpan is the smallest span of the automatic list that cuts rng into
// at most bins buckets (chart bins=), the longest when none does.
func binsSpan(rng time.Duration, bins int) span {
	candidates := []span{
		{1, "SECOND", time.Second}, {5, "SECOND", 5 * time.Second}, {10, "SECOND", 10 * time.Second}, {30, "SECOND", 30 * time.Second},
		{1, "MINUTE", time.Minute}, {5, "MINUTE", 5 * time.Minute}, {10, "MINUTE", 10 * time.Minute}, {30, "MINUTE", 30 * time.Minute},
		{1, "HOUR", time.Hour}, {4, "HOUR", 4 * time.Hour}, {12, "HOUR", 12 * time.Hour},
		{1, "DAY", 24 * time.Hour}, {7, "DAY", 7 * 24 * time.Hour}, {30, "DAY", 30 * 24 * time.Hour},
	}
	for _, c := range candidates {
		if int(rng/c.Dur) <= bins {
			return c
		}
	}
	return candidates[len(candidates)-1]
}

// epochMonday is the first Monday after the epoch, where ClickHouse
// counts week intervals from.
var epochMonday = time.Date(1970, 1, 5, 0, 0, 0, 0, time.UTC)

// bucket is the start of the span-sized interval t falls in, in UTC:
// fixed spans count from the epoch (weeks from its first Monday), calendar
// spans from January 1970.
func (sp span) bucket(t time.Time) time.Time {
	t = t.UTC()
	switch sp.Unit {
	case "WEEK":
		d := t.Sub(epochMonday)
		return epochMonday.Add(d - d%sp.Dur)
	case "MONTH", "QUARTER", "YEAR":
		months := (t.Year()-1970)*12 + int(t.Month()) - 1
		per := sp.N
		if sp.Unit == "QUARTER" {
			per *= 3
		} else if sp.Unit == "YEAR" {
			per *= 12
		}
		months -= months % per
		return time.Date(1970+months/12, time.Month(months%12+1), 1, 0, 0, 0, 0, time.UTC)
	}
	return time.Unix(0, 0).UTC().Add(t.Sub(time.Unix(0, 0)).Truncate(sp.Dur))
}

// zoned reports whether the span's buckets follow the search's time zone:
// a day or longer starts at the zone's midnight, as Splunk's do. Shorter
// spans count from the epoch whatever the zone, as ClickHouse's
// toStartOfInterval(..., 'UTC') does on the SQL side.
func (sp span) zoned() bool {
	switch sp.Unit {
	case "DAY", "WEEK", "MONTH", "QUARTER", "YEAR":
		return true
	}
	return false
}

// bucketIn is bucket in the zone loc: for a span of a day or longer, the
// bucket of t's wall-clock time in loc, starting at loc's midnight, as
// toStartOfInterval(t, INTERVAL n DAY, loc) gives. A nil or UTC zone, or
// a shorter span, is bucket.
func (sp span) bucketIn(t time.Time, loc *time.Location) time.Time {
	if loc == nil || loc == time.UTC || !sp.zoned() {
		return sp.bucket(t)
	}
	w := t.In(loc)
	b := sp.bucket(time.Date(w.Year(), w.Month(), w.Day(), w.Hour(), w.Minute(), w.Second(), w.Nanosecond(), time.UTC))
	return time.Date(b.Year(), b.Month(), b.Day(), 0, 0, 0, 0, loc)
}

// nextIn is next in the zone loc: a day further on loc's calendar, so a
// day with a daylight-saving change is 23 or 25 hours long.
func (sp span) nextIn(t time.Time, loc *time.Location) time.Time {
	if loc == nil || loc == time.UTC || !sp.zoned() {
		return sp.next(t)
	}
	t = t.In(loc)
	switch sp.Unit {
	case "DAY":
		return t.AddDate(0, 0, sp.N)
	case "WEEK":
		return t.AddDate(0, 0, 7*sp.N)
	}
	return sp.next(t)
}

// next is the start of the bucket after the one starting at t.
func (sp span) next(t time.Time) time.Time {
	switch sp.Unit {
	case "MONTH":
		return t.AddDate(0, sp.N, 0)
	case "QUARTER":
		return t.AddDate(0, 3*sp.N, 0)
	case "YEAR":
		return t.AddDate(sp.N, 0, 0)
	}
	return t.Add(sp.Dur)
}
