// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package bench drives and measures Logline under load: Load sends
// events at a set rate to the inputs as real senders would (syslog, HEC,
// JSON over TCP), and Measure reports what the pipeline did with them:
// ingest lag, ClickHouse's inserts, parts and merges, Vector's drops and
// buffers, each service's CPU and memory, and search latency. The lines
// are the fixture dataset's (internal/devdata), stamped with the time
// they are sent, so lag is _indextime minus _time.
package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/devdata"
)

// Target is one place to send to.
type Target struct {
	// Kind is syslog-udp, syslog-tcp, tcp-json or hec.
	Kind string
	// Addr is host:port, or for hec the base URL (http://host:8088).
	Addr string
	// Token is the HEC token.
	Token string
	// Hosts, for hec, spreads the events over this many host names
	// (bench-001, bench-002, ...), so a cluster of shards takes them on
	// every shard; 0 keeps the generator's three web hosts.
	Hosts int
}

// Kinds lists the target kinds and what they send.
var Kinds = map[string]string{
	"syslog-udp": "sshd lines as RFC 3164 syslog datagrams (linux_secure)",
	"syslog-tcp": "sshd lines as RFC 3164 syslog, newline-framed over TCP (linux_secure)",
	"tcp-json":   "an application's JSON lines over TCP (json)",
	"hec":        "nginx access lines as HEC events in batches (nginx:access, index web)",
}

// LoadOptions say how much to send.
type LoadOptions struct {
	Targets []Target
	// Rate is events per second across all targets, split evenly.
	Rate int
	// Duration is how long to send; 0 sends until ctx ends.
	Duration time.Duration
	// BurstFactor multiplies the rate for BurstFor out of every
	// BurstEvery; 0 or 1 is no burst.
	BurstFactor float64
	BurstEvery  time.Duration
	BurstFor    time.Duration
	// Report is called every ReportEvery with the totals so far.
	Report      func(Stats)
	ReportEvery time.Duration
	// Seed makes the lines reproducible.
	Seed int64
}

// Stats are a run's totals, and the same figures for the stretch since
// the previous report, where a stall shows while the totals still
// average over the whole run.
type Stats struct {
	Elapsed time.Duration
	Sent    int64
	Errors  int64
	// Reconnects counts the TCP connections dialed again after one broke.
	Reconnects int64
	// LastError is the most recent send error.
	LastError string
	// Rate is what was achieved, events per second.
	Rate float64
	// Interval is the time since the previous report (the whole run
	// before the first); IntervalSent, IntervalErrors and IntervalRate
	// are what happened in it.
	Interval       time.Duration
	IntervalSent   int64
	IntervalErrors int64
	IntervalRate   float64
}

// tick is how often senders wake up; each sends the events due since the
// last tick, so the rate holds without a timer per event.
const tick = 10 * time.Millisecond

// Load sends events until the duration passes or ctx ends, and returns
// the totals. A sender that falls behind (the input is slower than the
// rate) sends as fast as it can; the shortfall shows in the achieved rate.
// A TCP sender whose connection breaks redials it, after a backoff, and
// keeps going; the events that did not get out count as errors.
func Load(ctx context.Context, o LoadOptions) (Stats, error) {
	if len(o.Targets) == 0 || o.Rate <= 0 {
		return Stats{}, errors.New("need at least one target and a rate above 0")
	}
	if o.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.Duration)
		defer cancel()
	}
	var sent, errs, reconnects atomic.Int64
	var lastErr atomic.Value
	start := time.Now()
	per := float64(o.Rate) / float64(len(o.Targets))
	var wg sync.WaitGroup
	for i, t := range o.Targets {
		s, err := newSender(t, &reconnects)
		if err != nil {
			return Stats{}, fmt.Errorf("%s %s: %w", t.Kind, t.Addr, err)
		}
		wg.Add(1)
		go func(i int, s sender) {
			defer wg.Done()
			defer s.close()
			r := rand.New(rand.NewSource(o.Seed + int64(i)))
			due := 0.0
			last := time.Now()
			tk := time.NewTicker(tick)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-tk.C:
					rate := per
					if o.BurstFactor > 1 && o.BurstEvery > 0 && now.Sub(start)%o.BurstEvery < o.BurstFor {
						rate *= o.BurstFactor
					}
					due += rate * now.Sub(last).Seconds()
					last = now
					n := int(due)
					if n == 0 {
						continue
					}
					due -= float64(n)
					k, err := s.send(r, now, n)
					sent.Add(int64(k))
					if err != nil {
						errs.Add(int64(n - k))
						lastErr.Store(err.Error())
					}
				}
			}
		}(i, s)
	}
	// stats are the totals so far, and the interval since prev, the
	// previous report.
	var prev Stats
	stats := func() Stats {
		st := Stats{Elapsed: time.Since(start), Sent: sent.Load(), Errors: errs.Load(), Reconnects: reconnects.Load()}
		if v, ok := lastErr.Load().(string); ok {
			st.LastError = v
		}
		if st.Elapsed > 0 {
			st.Rate = float64(st.Sent) / st.Elapsed.Seconds()
		}
		st.Interval, st.IntervalSent, st.IntervalErrors = st.Elapsed-prev.Elapsed, st.Sent-prev.Sent, st.Errors-prev.Errors
		if st.Interval > 0 {
			st.IntervalRate = float64(st.IntervalSent) / st.Interval.Seconds()
		}
		prev = st
		return st
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	if o.Report != nil && o.ReportEvery > 0 {
		rt := time.NewTicker(o.ReportEvery)
		defer rt.Stop()
		for {
			select {
			case <-done:
				return stats(), nil
			case <-rt.C:
				o.Report(stats())
			}
		}
	}
	<-done
	return stats(), nil
}

// sender sends n events at t to one target and says how many got out;
// the rest are the error's.
type sender interface {
	send(r *rand.Rand, t time.Time, n int) (int, error)
	close()
}

// dialTimeout bounds a TCP dial, first and again after a break.
const dialTimeout = 5 * time.Second

func newSender(t Target, reconnects *atomic.Int64) (sender, error) {
	switch t.Kind {
	case "syslog-udp":
		c, err := net.Dial("udp", t.Addr)
		if err != nil {
			return nil, err
		}
		return &datagrams{c: c}, nil
	case "syslog-tcp", "tcp-json":
		c, err := net.DialTimeout("tcp", t.Addr, dialTimeout)
		if err != nil {
			return nil, err
		}
		return &stream{addr: t.Addr, c: c, json: t.Kind == "tcp-json", reconnects: reconnects}, nil
	case "hec":
		if t.Token == "" {
			return nil, errors.New("a HEC target needs its token")
		}
		// logline bench loads the HEC it is pointed at; not the engine's own outbound traffic.
		// nosemgrep: logline-http-outside-egress
		return &hec{url: strings.TrimRight(t.Addr, "/") + "/services/collector/event", token: t.Token, hosts: t.Hosts, client: &http.Client{Timeout: 10 * time.Second}}, nil
	}
	return nil, fmt.Errorf("unknown target kind %q", t.Kind)
}

// syslogLine is an sshd line as a syslog client writes it: auth.info.
// An RFC 3164 stamp has no zone, and Vector reads one in the zone it
// runs in (its timezone setting, the local zone unless set), so the
// line is stamped in UTC rather than the load host's zone: the lag then
// reads right when the services' host is on UTC wherever the generator
// runs, and is off by the host's offset otherwise.
func syslogLine(r *rand.Rand, t time.Time) string {
	return "<38>" + devdata.Auth(r, t.UTC()).Raw
}

type datagrams struct{ c net.Conn }

func (d *datagrams) send(r *rand.Rand, t time.Time, n int) (int, error) {
	for i := 0; i < n; i++ {
		if _, err := d.c.Write([]byte(syslogLine(r, t))); err != nil {
			return i, err
		}
	}
	return n, nil
}
func (d *datagrams) close() { d.c.Close() }

// stream is a newline-framed TCP sender. A broken connection is dropped
// and dialed again on a later send, after a backoff that doubles from
// 100 ms to 5 s, so one break does not fail the rest of the run.
type stream struct {
	addr       string
	c          net.Conn // nil between a break and the redial
	json       bool
	buf        bytes.Buffer
	reconnects *atomic.Int64
	backoff    time.Duration
	retryAt    time.Time
	down       error // why the connection is down, for the sends skipped meanwhile
}

func (s *stream) send(r *rand.Rand, t time.Time, n int) (int, error) {
	if s.c == nil {
		if time.Now().Before(s.retryAt) {
			return 0, s.down
		}
		c, err := net.DialTimeout("tcp", s.addr, dialTimeout)
		if err != nil {
			s.broke(err)
			return 0, s.down
		}
		s.c = c
		s.reconnects.Add(1)
	}
	s.buf.Reset()
	for i := 0; i < n; i++ {
		if s.json {
			s.buf.WriteString(devdata.App(r, t).Raw)
		} else {
			s.buf.WriteString(syslogLine(r, t))
		}
		s.buf.WriteByte('\n')
	}
	_ = s.c.SetWriteDeadline(time.Now().Add(5 * time.Second)) // best effort: a connection that refuses a deadline fails the write that follows
	w, err := s.c.Write(s.buf.Bytes())
	if err == nil {
		s.backoff = 0
		return n, nil
	}
	s.c.Close()
	s.c = nil
	s.broke(err)
	// The lines written whole got out; a line cut by the break is lost
	// with the connection.
	return bytes.Count(s.buf.Bytes()[:w], []byte{'\n'}), err
}

// broke notes a failed write or dial and when to try the dial again.
func (s *stream) broke(err error) {
	switch {
	case s.backoff == 0:
		s.backoff = 100 * time.Millisecond
	case s.backoff < 5*time.Second:
		s.backoff *= 2
	}
	s.retryAt = time.Now().Add(s.backoff)
	s.down = fmt.Errorf("%v (redialing in %s)", err, s.backoff)
}

func (s *stream) close() {
	if s.c != nil {
		s.c.Close()
	}
}

type hec struct {
	url, token string
	hosts      int
	client     *http.Client
	buf        bytes.Buffer
}

// send posts the events as one HEC batch: JSON objects one after the
// other, each with its time, sourcetype and index. HEC takes the batch
// whole or not at all.
func (h *hec) send(r *rand.Rand, t time.Time, n int) (int, error) {
	h.buf.Reset()
	enc := json.NewEncoder(&h.buf)
	for i := 0; i < n; i++ {
		ev := devdata.Web(r, t)
		if h.hosts > 0 {
			ev.Host = fmt.Sprintf("bench-%03d", r.Intn(h.hosts)+1)
		}
		_ = enc.Encode(map[string]any{"time": float64(t.UnixMilli()) / 1000, "host": ev.Host, "source": ev.Source, // cannot fail: strings and a float
			"sourcetype": ev.Sourcetype, "index": ev.Index, "event": ev.Raw})
	}
	req, err := http.NewRequest(http.MethodPost, h.url, bytes.NewReader(h.buf.Bytes()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Splunk "+h.token)
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HEC answered %s", resp.Status)
	}
	return n, nil
}
func (h *hec) close() {}
