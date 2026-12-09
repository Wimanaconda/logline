// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package limits

import (
	"strings"
	"testing"
	"time"
)

func TestClickHouseSettings(t *testing.T) {
	l := Defaults()
	got := map[string]Setting{}
	for _, s := range l.ClickHouseSettings() {
		if _, dup := got[s.Name]; dup {
			t.Errorf("setting %s listed twice", s.Name)
		}
		got[s.Name] = s
	}
	want := map[string]string{
		"readonly":              "2",
		"max_execution_time":    "120",
		"max_memory_usage":      "536870912",
		"max_rows_to_read":      "1000000000",
		"max_bytes_to_read":     "1099511627776",
		"max_result_rows":       "100001", // 2 × max(50000 table rows, 5000 events) + 1
		"max_result_bytes":      "134217728",
		"result_overflow_mode":  "throw",
		"timeout_overflow_mode": "throw",
		"read_overflow_mode":    "throw",
		"max_threads":           "1",
	}
	for name, v := range want {
		if got[name].Value != v {
			t.Errorf("%s = %q, want %q", name, got[name].Value, v)
		}
	}
	// Every limit is pinned; readonly needs no constraint (readonly=2
	// cannot change it) and the format settings must stay changeable for
	// spath's SETTINGS clause.
	for _, name := range []string{"max_execution_time", "max_memory_usage", "max_rows_to_read", "max_bytes_to_read",
		"max_result_rows", "max_result_bytes", "result_overflow_mode", "timeout_overflow_mode", "read_overflow_mode", "max_threads"} {
		if !got[name].Const {
			t.Errorf("%s is not const", name)
		}
	}
	for _, name := range []string{"readonly", "input_format_try_infer_datetimes", "input_format_try_infer_dates"} {
		if got[name].Const {
			t.Errorf("%s must stay changeable", name)
		}
	}
}

func TestEngineTimeout(t *testing.T) {
	cases := []struct{ ch, engine time.Duration }{
		{2 * time.Minute, 2*time.Minute + 6*time.Second},
		{30 * time.Second, 35 * time.Second},
		{10 * time.Minute, 10*time.Minute + 30*time.Second},
	}
	for _, c := range cases {
		l := Limits{Timeout: c.ch}
		if got := l.EngineTimeout(); got != c.engine {
			t.Errorf("EngineTimeout(%s) = %s, want %s", c.ch, got, c.engine)
		}
	}
}

func TestEnvRoundTrip(t *testing.T) {
	l := Defaults()
	env := map[string]string{}
	for _, kv := range l.Env() {
		env[kv[0]] = kv[1]
	}
	back, err := FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if back != l {
		t.Errorf("round trip:\n got %+v\nwant %+v", back, l)
	}
	// Unset fields stay zero and WithDefaults fills them.
	partial, err := FromEnv(func(k string) string {
		if k == EnvPerUser {
			return "7"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if partial.PerUser != 7 || partial.Concurrency != 0 {
		t.Errorf("partial = %+v", partial)
	}
	filled := partial.WithDefaults(Defaults())
	if filled.PerUser != 7 || filled.Concurrency != Defaults().Concurrency {
		t.Errorf("filled = %+v", filled)
	}
	for _, bad := range []string{"0", "-3", "lots", "1.5"} {
		_, err := FromEnv(func(k string) string {
			if k == EnvTableRows {
				return bad
			}
			return ""
		})
		if err == nil || !strings.Contains(err.Error(), EnvTableRows) {
			t.Errorf("FromEnv(%s=%q): err = %v", EnvTableRows, bad, err)
		}
	}
}
