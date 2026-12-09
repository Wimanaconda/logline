// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"strings"
	"testing"
	"time"
)

func parseBaseline(t *testing.T, q string) *BaselineCmd {
	t.Helper()
	p, err := Parse("index=x | " + q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	c, ok := p.Commands[1].(*BaselineCmd)
	if !ok {
		t.Fatalf("%s: got %T", q, p.Commands[1])
	}
	return c
}

func TestBaselineParse(t *testing.T) {
	c := parseBaseline(t, "baseline by user")
	if c.Mode != BaselineBand || c.Agg.Func != "count" || len(c.By) != 1 || c.By[0] != "user" {
		t.Errorf("defaults: %+v", c)
	}
	c = parseBaseline(t, "baseline sum(bytes) AS sent by src_ip, dest span=15m season=week weeks=6 sensitivity=high threshold=3 direction=spikes min_volume=0 warmup=2d max_entities=50 recent=1h only=true")
	if c.Agg.Func != "sum" || c.Agg.Field != "bytes" || c.Agg.Alias != "sent" || strings.Join(c.By, ",") != "src_ip,dest" || c.Span != "15m" ||
		c.Season != "week" || c.Weeks != 6 || c.Sensitivity != "high" || c.Threshold != 3 || c.Direction != "up" || !c.HasVolume || c.MinVolume != 0 ||
		c.Warmup != "2d" || c.MaxEntities != 50 || c.Recent != "1h" || !c.Only {
		t.Errorf("options: %+v", c)
	}
	s := c.Settings()
	if s.Threshold != 3 || s.MinVolume != 0 || s.Warmup != 48*time.Hour || s.MaxEntities != 50 || s.Recent != time.Hour || s.Direction != "up" || !s.Only {
		t.Errorf("settings: %+v", s)
	}
	// The preset fills what is not given.
	s = parseBaseline(t, "baseline by user sensitivity=low").Settings()
	if s.Threshold != 4.5 || s.MinVolume != 20 || s.Warmup != 14*24*time.Hour || s.MaxEntities != 500 {
		t.Errorf("low: %+v", s)
	}
	c = parseBaseline(t, "baseline new country by user warmup=3d recent=1h")
	if c.Mode != BaselineNew || c.Field != "country" || c.By[0] != "user" {
		t.Errorf("new: %+v", c)
	}
	c = parseBaseline(t, "baseline rare process by host entities=2 summary=true")
	if c.Mode != BaselineRare || c.Field != "process" || c.Entities != 2 || !c.Summary {
		t.Errorf("rare: %+v", c)
	}
	c = parseBaseline(t, "baseline model=login-spikes only=true threshold=5")
	if c.Model != "login-spikes" || !c.Only || c.Threshold != 5 {
		t.Errorf("model: %+v", c)
	}
	// A field named new is still a field to measure.
	c = parseBaseline(t, "baseline dc(new) by user")
	if c.Mode != BaselineBand || c.Agg.Field != "new" {
		t.Errorf("dc(new): %+v", c)
	}
}

func TestBaselineParseErrors(t *testing.T) {
	for q, want := range map[string]string{
		"baseline":                                      "needs the fields that name an entity",
		"baseline count":                                "needs the fields that name an entity",
		"baseline max(bytes) by host":                   "count, dc(field), sum(field) or avg(field)",
		"baseline sum by host":                          "needs a field",
		"baseline count by a, b, c, d":                  "at most 3",
		"baseline count by host span=7m":                "must divide an hour",
		"baseline count by host span=5h":                "must divide a day",
		"baseline count by host span=2d":                "from 1m to 1d",
		"baseline count by host season=month":           "auto, week, day or none",
		"baseline count by host weeks=20":               "from 1 to 12",
		"baseline count by host sensitivity=wild":       "low, medium or high",
		"baseline count by host direction=left":         "both, up or down",
		"baseline count by host entities=3":             "for rare mode",
		"baseline new by user":                          "needs the field",
		"baseline new country by user span=1h":          "has no buckets or band",
		"baseline new user by user":                     "names user twice",
		"baseline count by host summary=true only=true": "only=true cannot narrow",
		"baseline count by host model=x":                "takes its metric",
		"baseline model=Bad_Id":                         "an Unusual activity alert's id",
		"baseline count by host warmup=soon":            "not a span",
		"baseline count by host bogus=1":                "unknown baseline option",
		"baseline count by h* ":                         "without wildcards",
	} {
		_, err := Parse("index=x | " + q)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", q, err, want)
		}
	}
}

func TestBaselineFormat(t *testing.T) {
	for _, q := range []string{
		"baseline count by user",
		"baseline sum(bytes) AS sent by src_ip, dest span=15m season=week weeks=6 sensitivity=high threshold=3 direction=up min_volume=0 warmup=2d max_entities=50 recent=1h only=true",
		"baseline new country by user warmup=3d",
		"baseline rare process by host entities=2 summary=true",
		"baseline model=login-spikes threshold=5 only=true",
	} {
		c := parseBaseline(t, q)
		if got := FormatCommand(c); got != q {
			t.Errorf("format\n got %s\nwant %s", got, q)
		}
		// What Format writes parses to the same command.
		again := parseBaseline(t, FormatCommand(c))
		if FormatCommand(again) != q {
			t.Errorf("round trip of %s: %s", q, FormatCommand(again))
		}
	}
}

func TestBucketSpan(t *testing.T) {
	for s, want := range map[string]time.Duration{"": time.Hour, "1m": time.Minute, "15m": 15 * time.Minute, "2h": 2 * time.Hour, "1d": 24 * time.Hour} {
		got, err := BucketSpan(s)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"0", "30s", "7m", "90m", "5h", "2d", "x"} {
		if _, err := BucketSpan(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}
