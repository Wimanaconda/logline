// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"
)

// maxBlockHosts bounds the hosts the counts are kept for; the one
// refused longest ago goes first.
const maxBlockHosts = 512

// blockStats counts the allow-list's refusals per host in hourly
// buckets over the last day: what the destinations list and Health show.
type blockStats struct {
	mu    sync.Mutex
	hosts map[string]*hostCounts
}

type hostCounts struct {
	purposes map[string]bool
	rules    map[string]bool
	hours    [24]hourCount
	last     time.Time
}

type hourCount struct {
	hour           int64
	blocked, would int64
}

func (s *blockStats) note(purpose, host string, would bool, now time.Time) {
	s.noteRule(purpose, host, "", would, now)
}

// noteRule counts one call refused (or, would, let through by a monitor
// mode) under a rule of the address policy; "" is the allow-list's.
func (s *blockStats) noteRule(purpose, host, rule string, would bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hosts == nil {
		s.hosts = map[string]*hostCounts{}
	}
	hc := s.hosts[host]
	if hc == nil {
		if len(s.hosts) >= maxBlockHosts {
			oldest := ""
			var at time.Time
			for h, c := range s.hosts {
				if oldest == "" || c.last.Before(at) {
					oldest, at = h, c.last
				}
			}
			delete(s.hosts, oldest)
		}
		hc = &hostCounts{purposes: map[string]bool{}, rules: map[string]bool{}}
		s.hosts[host] = hc
	}
	hc.purposes[purpose] = true
	if rule != "" {
		hc.rules[rule] = true
	}
	hc.last = now
	hour := now.Unix() / 3600
	b := &hc.hours[hour%24]
	if b.hour != hour {
		*b = hourCount{hour: hour}
	}
	if would {
		b.would++
	} else {
		b.blocked++
	}
}

func (s *blockStats) list(now time.Time) []HostBlocks {
	s.mu.Lock()
	defer s.mu.Unlock()
	hour := now.Unix() / 3600
	out := []HostBlocks{}
	for h, c := range s.hosts {
		hb := HostBlocks{Host: h, Last: c.last.UTC()}
		for _, b := range c.hours {
			if b.hour > hour-24 && b.hour <= hour {
				hb.Blocked += b.blocked
				hb.WouldBlock += b.would
			}
		}
		if hb.Blocked+hb.WouldBlock == 0 {
			continue
		}
		for p := range c.purposes {
			hb.Purposes = append(hb.Purposes, p)
		}
		sort.Strings(hb.Purposes)
		for r := range c.rules {
			hb.Rules = append(hb.Rules, r)
		}
		sort.Strings(hb.Rules)
		out = append(out, hb)
	}
	sortBlocks(out)
	return out
}

// MaxBlockLinesPerMinute is the most allow-list lines an engine writes
// to its log (index=_internal) a minute.
const MaxBlockLinesPerMinute = 100

// blockLog writes the lines about refusals: at most one per host (and
// mode) a minute, carrying how many calls it stands for, and at most
// MaxBlockLinesPerMinute a minute; past that, one line a minute says how
// many more hosts were refused. The firewall's lines (#401) are kept the
// same way.
type blockLog struct {
	mu      sync.Mutex
	logger  *slog.Logger
	window  time.Time
	lines   int
	more    map[string]bool
	last    map[blockKey]time.Time
	pending map[blockKey]int64
}

type blockKey struct {
	host  string
	would bool
}

func (l *blockLog) setLogger(lg *slog.Logger) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logger = lg
}

func (l *blockLog) note(purpose, host string, would bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.logger == nil {
		return
	}
	n, ok := l.admit(host, would, now)
	if !ok {
		return
	}
	if would {
		l.logger.Info("egress: would block", "purpose", purpose, "host", host, "count", n)
		return
	}
	l.logger.Warn("egress: blocked", "purpose", purpose, "host", host, "count", n)
}

// noteRule is note for the address policy's lines (#416): the same
// bounds, its own words and the rule.
func (l *blockLog) noteRule(purpose, host, rule string, would bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.logger == nil {
		return
	}
	n, ok := l.admit(host, would, now)
	if !ok {
		return
	}
	if would {
		l.logger.Info("egress: the address policy would refuse", "purpose", purpose, "address", host, "rule", rule, "count", n)
		return
	}
	l.logger.Warn("egress: refused by the address policy", "purpose", purpose, "address", host, "rule", rule, "count", n)
}

// admit counts a call and says whether a line is due now, with the
// calls it stands for; the caller holds l.mu and has a logger.
func (l *blockLog) admit(host string, would bool, now time.Time) (int64, bool) {
	if l.last == nil {
		l.more, l.last, l.pending = map[string]bool{}, map[blockKey]time.Time{}, map[blockKey]int64{}
	}
	l.roll(now)
	k := blockKey{host, would}
	l.pending[k]++
	if t, ok := l.last[k]; ok && now.Sub(t) < time.Minute {
		return 0, false
	}
	if l.lines >= MaxBlockLinesPerMinute {
		l.more[host] = true
		return 0, false
	}
	n := l.pending[k]
	delete(l.pending, k)
	l.last[k] = now
	l.lines++
	return n, true
}

func (l *blockLog) roll(now time.Time) {
	if now.Sub(l.window) < time.Minute {
		return
	}
	if len(l.more) > 0 {
		l.logger.Warn(fmt.Sprintf("egress: blocked %d more hosts", len(l.more)), "count", len(l.more))
	}
	l.window, l.lines = now, 0
	l.more = map[string]bool{}
	for k, t := range l.last {
		if now.Sub(t) >= 10*time.Minute {
			delete(l.last, k)
			delete(l.pending, k)
		}
	}
	if len(l.pending) > 4*maxBlockHosts {
		l.pending = map[blockKey]int64{}
	}
}

// SetLogger names the log the allow-list's lines go to: the engine's,
// which reaches index=_internal. A process without one (a command) logs
// nothing; the refusal is its error.
func SetLogger(lg *slog.Logger) { Default.SetLogger(lg) }

// SetLogger is the package function on m.
func (m *Manager) SetLogger(lg *slog.Logger) {
	m.blockLog.setLogger(lg)
	m.pblockLog.setLogger(lg)
}
