// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/release"
)

// egress reports the outbound setting (docs/OUTBOUND.md) as this
// process applies it.
func (c *checker) egress(now time.Time) {
	egressCheck(&c.r, egress.Default, os.Getenv, now)
	clickHouseEgressCheck(&c.r, c.p, egress.Default.Settings(), os.Getenv)
}

// clickHouseEgressCheck warns when ClickHouse's own outbound files (the
// cold tier's bucket) do not match the setting on this node, and about
// what ClickHouse cannot follow.
func clickHouseEgressCheck(r *health.Report, p Paths, set egress.Settings, getenv func(string) string) {
	const name = "outbound clickhouse"
	st := ClickHouseEgressState(p, set, getenv)
	switch {
	case st.Error != "":
		r.Add(name, health.Warn, "ClickHouse's outbound configuration cannot be rendered: "+st.Error, "")
		return
	case len(st.Endpoints) == 0 && st.Current:
		return // no cold tier in a bucket, nothing written
	case !st.Current:
		r.Add(name, health.Warn, "ClickHouse uses an older proxy setting for the cold tier's bucket than the outbound setting says",
			"Apply to ClickHouse under Settings, Outbound and proxy, or run: sudo logline egress clickhouse apply (ClickHouse restarts)")
	}
	for _, n := range st.Notes {
		r.Add(name, health.Warn, n, "")
	}
	if st.Current && len(st.Notes) == 0 {
		r.Add(name, health.OK, "ClickHouse follows the outbound setting for the cold tier: "+st.Reason, "")
	}
}

// listSome joins at most five items and says how many more.
func listSome(items []string) string {
	if len(items) <= 5 {
		return strings.Join(items, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(items[:5], "; "), len(items)-5)
}

// egressCheck warns about a trusted CA that expired or expires within
// 30 days, and about a manual proxy whose last call to the release
// server (the update check) failed; it notes an environment proxy the off mode ignores.
func egressCheck(r *health.Report, m *egress.Manager, getenv func(string) string, now time.Time) {
	const name = "outbound"
	fix := "Settings, Outbound and proxy (logline egress show)"
	set := m.Settings()
	if err := m.LoadError(); err != nil {
		r.Add(name, health.Warn, "the outbound setting could not be read in full: "+egress.Redact(err.Error()), fix)
	}
	issues := 0
	for _, ca := range egress.DescribeBundle(set.CABundle, now) {
		switch {
		case ca.Expired:
			issues++
			r.Add(name, health.Warn, fmt.Sprintf("the trusted CA %s expired on %s; connections it vouched for fail", ca.Subject, ca.NotAfter.Format("2006-01-02")),
				"add the proxy's new root CA and remove this one (logline egress ca remove "+ca.SHA256+")")
		case ca.ExpiresSoon:
			issues++
			r.Add(name, health.Warn, fmt.Sprintf("the trusted CA %s expires on %s", ca.Subject, ca.NotAfter.Format("2006-01-02")),
				"add its successor before then, under "+fix)
		}
	}
	origin := release.DefaultServer
	if v := strings.TrimSpace(getenv(release.ServerEnv)); v != "" {
		origin = v
	}
	if set.Proxy.Mode == egress.ModeManual {
		if u, err := url.Parse(origin); err == nil && u.Host != "" {
			if o, ok := m.Last(egress.PurposeRelease, egress.HostKey(u)); ok && o.Via == "proxy" && !o.OK() {
				issues++
				detail := o.Error
				if detail == "" {
					detail = fmt.Sprintf("HTTP %d", o.Status)
				}
				r.Add(name, health.Warn, fmt.Sprintf("the last call to %s through the proxy failed (%s): %s", u.Host, o.At.Format(time.RFC3339), detail),
					"test it under "+fix+" or with logline egress test")
			}
		}
	}
	// The allow-list's refusals in the last day, as this process saw
	// them (the engine's for the Health page).
	var blocked, would []string
	for _, b := range m.Blocks() {
		what := fmt.Sprintf("%s (%s)", b.Host, strings.Join(b.Purposes, ", "))
		if b.Blocked > 0 {
			blocked = append(blocked, fmt.Sprintf("%s, %d calls", what, b.Blocked))
		}
		if b.WouldBlock > 0 {
			would = append(would, fmt.Sprintf("%s, %d calls", what, b.WouldBlock))
		}
	}
	if len(blocked) > 0 {
		issues++
		r.Add("outbound allow-list", health.Warn, fmt.Sprintf("the outbound allow-list blocked calls in the last day: %s", listSome(blocked)),
			"add the hosts the features need under "+fix+", or change the features' settings")
	}
	if set.Allow.Mode == egress.AllowMonitor && len(would) > 0 {
		r.Add("outbound allow-list", health.OK, fmt.Sprintf("monitor: enforcing the allow-list would have blocked in the last day: %s", listSome(would)),
			"add them under "+fix+" before enforcing it")
	}
	// The address policy's line comes after the outbound one, however
	// this function returns.
	defer policyCheck(r, m, set, fix)
	envProxy := ""
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := getenv(k); v != "" {
			envProxy = k
			break
		}
	}
	if issues > 0 {
		return
	}
	switch set.Proxy.Mode {
	case egress.ModeOff:
		msg := "off: every outbound call is direct"
		if envProxy != "" {
			msg += "; the environment names a proxy (" + envProxy + "), which the off mode ignores"
		}
		r.Add(name, health.OK, msg+summary(set), "")
	case egress.ModeManual:
		u := set.Proxy.URL
		if pu, err := url.Parse(u); err == nil {
			pu.User = nil
			u = pu.String()
		}
		r.Add(name, health.OK, "manual: through "+u+summary(set), "")
	default:
		if envProxy != "" {
			r.Add(name, health.OK, "environment: through "+egress.Redact(getenv(envProxy))+" ("+envProxy+")"+summary(set), "")
		} else {
			r.Add(name, health.OK, "environment: no proxy variable, so direct"+summary(set), "")
		}
	}
}

// policyCheck reports the outbound address policy (#416) as this
// process applied it in the last day: a warning naming the addresses
// it refused and the features that tried; in the private monitor mode
// (the default) the private addresses enforcing would refuse, as a note;
// otherwise the mode and the internal services.
func policyCheck(r *health.Report, m *egress.Manager, set egress.Settings, fix string) {
	const name = "outbound address policy"
	var refused, would []string
	for _, b := range m.PolicyBlocks() {
		what := fmt.Sprintf("%s (%s; %s)", b.Host, strings.Join(b.Rules, ", "), strings.Join(b.Purposes, ", "))
		if b.Blocked > 0 {
			refused = append(refused, fmt.Sprintf("%s, %d calls", what, b.Blocked))
		}
		if b.WouldBlock > 0 {
			would = append(would, fmt.Sprintf("%s, %d calls", what, b.WouldBlock))
		}
	}
	mode := set.Policy.PrivateMode()
	if n := len(set.Policy.Kept); n > 0 {
		// What the first start of 1.6.0 kept working (D416-15).
		r.Add("outbound internal services", health.Warn, fmt.Sprintf("%d internal services kept from before 1.6 so the webhooks, destinations or connectors that reached loopback keep working; review: %s", n, listSome(set.Policy.Kept)),
			"remove an entry no longer needed, or mark them reviewed, under "+fix+" (logline egress policy internal reviewed)")
	}
	if len(refused) > 0 {
		r.Add(name, health.Warn, fmt.Sprintf("the outbound address policy refused calls in the last day: %s", listSome(refused)),
			"a feature pointed at a metadata, link-local or loopback address or at this deployment's own ports is refused for good; for a service inside your network, name it as an internal service under "+fix+" (or mark the destination as one)")
	}
	if len(would) > 0 && mode == egress.PrivateMonitor {
		r.Add(name, health.OK, fmt.Sprintf("monitor: webhooks, destinations or connectors reached private addresses in the last day, which the enforce mode would refuse: %s", listSome(would)),
			"name them as internal services under "+fix+" before choosing enforce")
		return
	}
	if len(refused) > 0 {
		return
	}
	msg := fmt.Sprintf("private addresses for webhooks, destinations and connectors: %s", mode)
	if n := len(set.Policy.Internal); n > 0 {
		msg += fmt.Sprintf("; %d internal services", n)
	}
	r.Add(name, health.OK, msg+"; metadata, link-local and this deployment's own ports are refused for every feature", "")
}

func summary(s egress.Settings) string {
	var parts []string
	if n := len(s.Proxy.NoProxy); n > 0 && s.Proxy.Mode == egress.ModeManual {
		parts = append(parts, fmt.Sprintf("%d no_proxy entries", n))
	}
	if n := len(egress.DescribeBundle(s.CABundle, time.Now())); n > 0 {
		parts = append(parts, fmt.Sprintf("%d trusted CA certificates beyond the system's", n))
	}
	if s.Allow.Mode == egress.AllowMonitor || s.Allow.Mode == egress.AllowEnforce {
		parts = append(parts, fmt.Sprintf("the allow-list in %s with %d hosts", s.Allow.Mode, len(s.Allow.Hosts)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, ", ")
}
