// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/limits"
)

// searchLimits reports the limits searches run under: the engine's, from
// its environment (engine.env), and whether ClickHouse's search profile
// matches them, read back as the search user with getSetting.
func (c *checker) searchLimits(ctx context.Context, env func(string) string) {
	lim, err := limits.FromEnv(env)
	if err != nil {
		c.r.Add("search limits", health.Fail, err.Error(), "fix "+c.p.Host(c.p.EngineLocalEnv())+", then sudo logline tune")
		return
	}
	lim = lim.WithDefaults(limits.Defaults())
	user := env("LOGLINE_CH_SEARCH_USER")
	if user == "" {
		c.r.Add("search limits", health.Warn, lim.Summary()+"; no search user, so ClickHouse does not enforce them",
			"sudo logline install (re-run) adds the search user")
		return
	}
	if c.client == nil {
		c.r.Add("search limits", health.OK, lim.Summary(), "")
		return
	}
	// The limits and readonly bound a search; the rest of the profile
	// (format settings) does not, and ClickHouse prints booleans as
	// true/false, so only these are compared.
	var want []limits.Setting
	for _, s := range lim.ClickHouseSettings() {
		if s.Const || s.Name == "readonly" {
			want = append(want, s)
		}
	}
	exprs := make([]string, 0, len(want))
	for _, s := range want {
		exprs = append(exprs, fmt.Sprintf("toString(getSetting('%s'))", s.Name))
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	res, err := c.client.As(user, env("LOGLINE_CH_SEARCH_PASSWORD")).Query(cctx, "SELECT "+strings.Join(exprs, ", "))
	cancel()
	if err != nil || len(res.Rows) == 0 {
		c.r.Add("search limits", health.Fail, fmt.Sprintf("%s; ClickHouse refused the search user %s: %v", lim.Summary(), user, err),
			"sudo logline install (re-run) writes the user and its password again")
		return
	}
	var diff []string
	for i, s := range want {
		if got := settingValue(res.Rows[0][i]); got != s.Value {
			diff = append(diff, fmt.Sprintf("%s is %s, the engine has %s", s.Name, got, s.Value))
		}
	}
	if len(diff) > 0 {
		c.r.Add("search limits", health.Warn, "ClickHouse's search profile differs from the engine's limits: "+strings.Join(diff, "; "),
			"sudo logline tune writes both from the same limits")
		return
	}
	c.r.Add("search limits", health.OK, lim.Summary()+"; ClickHouse enforces the same for "+user, "")
}

// settingValue is a getSetting value as users.xml writes it.
func settingValue(v any) string {
	switch s := fmt.Sprint(v); s {
	case "true":
		return "1"
	case "false":
		return "0"
	default:
		return s
	}
}
