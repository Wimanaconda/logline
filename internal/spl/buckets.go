// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"math"
	"time"
)

// DefaultMaxBuckets is how many buckets timechart may fill in when the
// search's limits do not say: ClickHouse's max_result_rows for the
// default limits (limits.Defaults().ClickHouseResultRows(), which a test
// in internal/plan holds it to).
const DefaultMaxBuckets = 100_001

// TimechartBuckets estimates how many buckets of a span fit between
// start and end: the range divided by the span, plus the bucket start
// falls in. dur is the span's length, or 0 for a calendar span (unit
// MONTH, QUARTER or YEAR, n of them), counted by its shortest length so
// that the estimate never runs short.
func TimechartBuckets(start, end time.Time, n int, unit string, dur time.Duration) int64 {
	if !end.After(start) {
		return 0
	}
	if dur <= 0 {
		days := map[string]int{"MONTH": 28, "QUARTER": 89, "YEAR": 365}[unit]
		if days == 0 || n <= 0 {
			return 0
		}
		dur = time.Duration(n*days) * 24 * time.Hour
	}
	return int64(end.Sub(start)/dur) + 1
}

// CheckBuckets refuses a timechart that would fill in more than max
// buckets in all, its series counted (series is 1 without a split): the
// engine builds every one in memory. max 0 is DefaultMaxBuckets.
func CheckBuckets(buckets, series int64, max int) error {
	if max <= 0 {
		max = DefaultMaxBuckets
	}
	if series < 1 {
		series = 1
	}
	n := buckets * series
	if buckets > 0 && series > math.MaxInt64/buckets {
		n = math.MaxInt64
	}
	if n > int64(max) {
		return fmt.Errorf("timechart would draw %d buckets; use a larger span or a shorter range", n)
	}
	return nil
}
