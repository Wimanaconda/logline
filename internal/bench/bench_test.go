// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParsePrometheus(t *testing.T) {
	text := `# HELP vector_buffer_size_events Number of events in a buffer.
# TYPE vector_buffer_size_events gauge
vector_buffer_size_events{buffer_type="disk",component_id="clickhouse",component_kind="sink",stage="0"} 1234 1731030000000
vector_component_discarded_events_total{component_id="finalize",intentional="false"} 7
up 1
broken{a="b" 3
`
	ms := ParsePrometheus(strings.NewReader(text))
	if len(ms) != 3 {
		t.Fatalf("%d metrics: %+v", len(ms), ms)
	}
	if ms[0].Name != "vector_buffer_size_events" || ms[0].Value != 1234 || ms[0].Labels["component_id"] != "clickhouse" || ms[0].Labels["buffer_type"] != "disk" {
		t.Errorf("first: %+v", ms[0])
	}
	if ms[1].Value != 7 || ms[2].Name != "up" {
		t.Errorf("rest: %+v", ms[1:])
	}
}

// An RFC 3164 line is stamped in UTC whatever zone the generator runs in.
func TestSyslogLineUTC(t *testing.T) {
	at := time.Date(2026, 11, 8, 23, 30, 0, 0, time.FixedZone("west", -5*3600))
	line := syslogLine(rand.New(rand.NewSource(1)), at)
	if !strings.HasPrefix(line, "<38>Nov  9 04:30:00 ") {
		t.Errorf("line = %q", line)
	}
}

// Load holds its rate across targets of every kind, and HEC batches
// carry the token and one event object per line.
func TestLoad(t *testing.T) {
	var udp, tcp, hecEvents atomic.Int64
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if strings.HasPrefix(string(buf[:n]), "<38>") {
				udp.Add(1)
			}
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					var m map[string]any
					if json.Unmarshal(sc.Bytes(), &m) == nil && m["service"] != nil {
						tcp.Add(1)
					}
				}
			}(c)
		}
	}()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Splunk tok" || r.URL.Path != "/services/collector/event" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		dec := json.NewDecoder(r.Body)
		for {
			var ev map[string]any
			if err := dec.Decode(&ev); err == io.EOF {
				break
			} else if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if ev["sourcetype"] == "nginx:access" && ev["index"] == "web" {
				hecEvents.Add(1)
			}
		}
		io.WriteString(w, `{"text":"Success","code":0}`)
	}))
	defer srv.Close()
	st, err := Load(context.Background(), LoadOptions{
		Targets: []Target{{Kind: "syslog-udp", Addr: pc.LocalAddr().String()}, {Kind: "tcp-json", Addr: ln.Addr().String()}, {Kind: "hec", Addr: srv.URL, Token: "tok"}},
		Rate:    900, Duration: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // let the readers drain
	if st.Errors != 0 || st.Rate < 700 || st.Rate > 1000 {
		t.Errorf("stats: %+v", st)
	}
	// Without reports the one interval is the whole run.
	if st.Interval != st.Elapsed || st.IntervalSent != st.Sent || st.IntervalRate != st.Rate {
		t.Errorf("interval: %+v", st)
	}
	for name, n := range map[string]int64{"udp": udp.Load(), "tcp": tcp.Load(), "hec": hecEvents.Load()} {
		if n < 400 || n > 700 {
			t.Errorf("%s received %d, want about 600", name, n)
		}
	}
	// A wrong token is an error the stats show.
	st, _ = Load(context.Background(), LoadOptions{Targets: []Target{{Kind: "hec", Addr: srv.URL, Token: "bad"}}, Rate: 100, Duration: 300 * time.Millisecond})
	if st.Errors == 0 || !strings.Contains(st.LastError, "401") {
		t.Errorf("bad token: %+v", st)
	}
	if _, err := Load(context.Background(), LoadOptions{Targets: []Target{{Kind: "nope", Addr: "x"}}, Rate: 1}); err == nil {
		t.Error("unknown kind accepted")
	}
}

// Two HEC targets share the rate, and Hosts spreads the events over
// generated host names.
func TestLoadHECHosts(t *testing.T) {
	var mu sync.Mutex
	hosts := map[string]int{}
	var posts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		dec := json.NewDecoder(r.Body)
		for {
			var ev map[string]any
			if err := dec.Decode(&ev); err != nil {
				break
			}
			mu.Lock()
			hosts[fmt.Sprint(ev["host"])]++
			mu.Unlock()
		}
		io.WriteString(w, `{"text":"Success","code":0}`)
	}))
	defer srv.Close()
	st, err := Load(context.Background(), LoadOptions{
		Targets: []Target{{Kind: "hec", Addr: srv.URL, Token: "tok", Hosts: 8}, {Kind: "hec", Addr: srv.URL + "/", Token: "tok", Hosts: 8}},
		Rate:    800, Duration: time.Second,
	})
	if err != nil || st.Errors != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hosts) != 8 {
		t.Errorf("hosts %v, want bench-001 to bench-008", hosts)
	}
	for h := range hosts {
		if !strings.HasPrefix(h, "bench-00") {
			t.Errorf("host %q", h)
		}
	}
}

// A TCP sender whose connection the receiver drops redials it and keeps
// sending; the run reports the reconnect and only the lines that did not
// get out count as errors.
func TestLoadRedials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns, lines atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// The first connection is dropped at once; the rest are read.
			if conns.Add(1) == 1 {
				c.Close()
				continue
			}
			go func(c net.Conn) {
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					if strings.HasPrefix(sc.Text(), "<38>") {
						lines.Add(1)
					}
				}
			}(c)
		}
	}()
	st, err := Load(context.Background(), LoadOptions{Targets: []Target{{Kind: "syslog-tcp", Addr: ln.Addr().String()}}, Rate: 500, Duration: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if st.Reconnects < 1 || st.Errors == 0 || st.Sent == 0 || !strings.Contains(st.LastError, "redialing") {
		t.Errorf("stats: %+v", st)
	}
	if n := lines.Load(); n == 0 || n > st.Sent {
		t.Errorf("received %d lines after the break, sent %d", n, st.Sent)
	}
}
