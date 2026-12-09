// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/limits"
)

func TestDoctorSearchLimits(t *testing.T) {
	lim := limits.Defaults()
	env := map[string]string{"LOGLINE_CH_SEARCH_USER": "logline_search", "LOGLINE_CH_SEARCH_PASSWORD": "pw"}
	for _, kv := range lim.Env() {
		env[kv[0]] = kv[1]
	}
	get := func(k string) string { return env[k] }
	// ClickHouse answers getSetting with the profile it applies, the
	// limits and readonly in the order the check asks for them; booleans
	// would print as true and false.
	var applied []limits.Setting
	for _, s := range lim.ClickHouseSettings() {
		if s.Const || s.Name == "readonly" {
			applied = append(applied, s)
		}
	}
	var asUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asUser = r.Header.Get("X-ClickHouse-User")
		vals := make([]string, len(applied))
		cols := make([]string, len(applied))
		types := make([]string, len(applied))
		for i, s := range applied {
			vals[i], cols[i], types[i] = `"`+s.Value+`"`, `"c`+s.Name+`"`, `"String"`
		}
		io.WriteString(w, "["+strings.Join(cols, ",")+"]\n["+strings.Join(types, ",")+"]\n["+strings.Join(vals, ",")+"]\n")
	}))
	defer srv.Close()
	client, _ := ch.Open(srv.URL, "logline")
	check := func() health.Check {
		c := &checker{p: Paths{Root: t.TempDir()}, client: client}
		c.searchLimits(context.Background(), get)
		return c.r[0]
	}
	got := check()
	if got.Status != health.OK || !strings.Contains(got.Message, "each search 2m0s, 512 MiB of memory") || !strings.Contains(got.Message, "3 at once (2 per user, 3 per admin)") || asUser != "logline_search" {
		t.Errorf("matching: %+v (as %s)", got, asUser)
	}
	// ClickHouse applies something else: someone edited one side only.
	applied[3].Value = "999" // max_memory_usage, after readonly, max_execution_time, timeout_overflow_mode
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "max_memory_usage is 999, the engine has 536870912") {
		t.Errorf("drift: %+v", got)
	}
	// No search user: limits on the engine side only.
	delete(env, "LOGLINE_CH_SEARCH_USER")
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "no search user") {
		t.Errorf("no search user: %+v", got)
	}
	// A bad value fails.
	env["LOGLINE_SEARCH_PER_USER"] = "-1"
	if got := check(); got.Status != health.Fail || !strings.Contains(got.Message, "LOGLINE_SEARCH_PER_USER") {
		t.Errorf("bad value: %+v", got)
	}
}
