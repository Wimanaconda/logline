// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// Limits on one events request from an agent.
const (
	MaxBatchBody    = 8 << 20  // compressed
	MaxBatchRaw     = 32 << 20 // decompressed
	MaxBatchEvents  = 10000
	ackWait         = 45 * time.Second
	forwardInFlight = 32
)

// Errors of the forwarder.
var (
	ErrBusy     = errors.New("the engine is busy; try again shortly")
	ErrNotReady = errors.New("collectors are not set up on this engine: an administrator sets them up on the Collectors page")
)

// InputID is the loopback HEC input the engine forwards agents' events
// to, made by the Agents page's setup; AgentsToken is its token.
const (
	InputID     = ingest.AgentsInputID
	AgentsToken = "agents"
	InputPort   = 18089
)

// ReadBatch decodes an agent's gzip-compressed NDJSON body, bounded.
func ReadBatch(r io.Reader, gz bool) ([]agent.Event, error) {
	if gz {
		// Read below through an io.LimitedReader of MaxBatchRaw.
		// nosemgrep: logline-unbounded-decompression
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, invalid("the body is not gzip: %v", err)
		}
		defer zr.Close()
		r = zr
	}
	lr := &io.LimitedReader{R: r, N: MaxBatchRaw + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), agent.MaxEventBytes*2+4096)
	var out []agent.Event
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev agent.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, invalid("event %d is not JSON: %v", len(out)+1, err)
		}
		out = append(out, ev)
		if len(out) > MaxBatchEvents {
			return nil, invalid("a batch has at most %d events", MaxBatchEvents)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, invalid("reading the batch: %v", err)
	}
	if lr.N <= 0 {
		return nil, invalid("the batch is over %d MiB uncompressed", MaxBatchRaw>>20)
	}
	return out, nil
}

// HECEvent is one event as Vector's HEC source takes it.
type HECEvent struct {
	Time       float64        `json:"time"`
	Host       string         `json:"host"`
	Source     string         `json:"source,omitempty"`
	Sourcetype string         `json:"sourcetype,omitempty"`
	Index      string         `json:"index,omitempty"`
	Event      string         `json:"event"`
	Fields     map[string]any `json:"fields"`
}

// Rewrite makes an agent's event the engine's (D118-4): the host is the
// agent's name, agent_id and the input are fields, and the index is held
// to the agent's settings, an index not allowed going to the default
// index with the one asked for in index_denied.
func Rewrite(a *Agent, s agent.Settings, ev agent.Event, now time.Time) HECEvent {
	h := HECEvent{Time: ev.Time, Host: a.Name, Source: clip(ev.Source, 1024), Sourcetype: clip(ev.Sourcetype, 128), Index: ev.Index,
		Event: ev.Raw, Fields: map[string]any{"agent_id": a.ID, "agent_input": clip(ev.Input, 160)}}
	// A time far from now is the agent's clock, not the event's: kept
	// within a day ahead and ten years back.
	if h.Time <= 0 || h.Time > float64(now.Add(24*time.Hour).Unix()) || h.Time < float64(now.AddDate(-10, 0, 0).Unix()) {
		h.Time = float64(now.UnixMilli()) / 1000
	}
	n := 0
	for k, v := range ev.Fields {
		if n >= 64 {
			break
		}
		k = strings.TrimSpace(k)
		if k == "" || len(k) > 128 || k == "agent_id" || k == "agent_input" || k == "index_denied" {
			continue
		}
		h.Fields[k] = clip(v, 4096)
		n++
	}
	asked := h.Index
	if h.Index == "" {
		h.Index = s.DefaultIndex
	}
	// A list holds the agent to its indexes; without one it may write
	// any but the platform's own (#416, D-SEC-4), judged on the index the
	// agent named, not the group's default.
	if (len(s.Indexes) > 0 && h.Index != "" && !contains(s.Indexes, h.Index)) || (len(s.Indexes) == 0 && ingest.ReservedIndex(asked)) {
		h.Fields["index_denied"] = h.Index
		h.Index = s.DefaultIndex
		if h.Index == "" && len(s.Indexes) > 0 {
			h.Index = s.Indexes[0]
		}
	}
	if h.Index == "" && len(s.Indexes) > 0 {
		h.Index = s.Indexes[0]
	}
	// Every event names its index, source and sourcetype: the HEC source
	// gives an event that leaves one out the value of the event before it
	// in the same request, so a file's line after a journal record would
	// take the journal's sourcetype. These are what the pipeline would
	// give them.
	if h.Index == "" {
		h.Index = "main"
	}
	if h.Sourcetype == "" {
		h.Sourcetype = "unknown"
	}
	if h.Source == "" {
		h.Source = "agent:" + clip(ev.Input, 160)
	}
	if len(h.Event) > agent.MaxEventBytes {
		h.Event = h.Event[:agent.MaxEventBytes]
		h.Fields["truncated"] = "true"
	}
	h.Event = strings.ToValidUTF8(h.Event, "�")
	return h
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Upstream is where the agents' HEC source listens and its token.
type Upstream struct {
	Addr  string // host:port on loopback
	Token string
}

// Forwarder posts events to Vector's HEC source and waits for its
// acknowledgement, so an agent's batch is answered only once the events
// are in Vector's disk buffer (D118-3).
type Forwarder struct {
	Upstream func() (Upstream, error)
	Client   *http.Client
	Channel  string

	sem chan struct{}
}

// NewForwarder makes a forwarder with its own channel.
func NewForwarder(up func() (Upstream, error)) *Forwarder {
	return &Forwarder{Upstream: up, Client: &http.Client{Timeout: 60 * time.Second, Transport: egress.Direct()}, Channel: channelID(), sem: make(chan struct{}, forwardInFlight)}
}

func channelID() string {
	h := randomHex(16)
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

// Send forwards events and waits for them to be durable.
func (f *Forwarder) Send(ctx context.Context, evs []HECEvent) error {
	if len(evs) == 0 {
		return nil
	}
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	default:
		return ErrBusy
	}
	up, err := f.Upstream()
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed) // cannot fail: a valid level
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	for i := range evs {
		if err := enc.Encode(&evs[i]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	var res struct {
		Text  string `json:"text"`
		Code  int    `json:"code"`
		AckID *int64 `json:"ackId"`
	}
	if err := f.post(ctx, up, "/services/collector/event", "gzip", buf.Bytes(), &res); err != nil {
		return err
	}
	if res.AckID == nil {
		// Acknowledgements off (they are on for the agents' input): the
		// answer is all there is.
		return nil
	}
	return f.awaitAck(ctx, up, *res.AckID)
}

func (f *Forwarder) post(ctx context.Context, up Upstream, path, enc string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+up.Addr+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Splunk "+up.Token)
	req.Header.Set("X-Splunk-Request-Channel", f.Channel)
	req.Header.Set("Content-Type", "application/json")
	if enc != "" {
		req.Header.Set("Content-Encoding", enc)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return fmt.Errorf("%w (Vector's agents source: %v)", ErrBusy, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // best effort: the status says what matters
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return fmt.Errorf("%w (Vector answered %d: %s)", ErrBusy, resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return fmt.Errorf("Vector refused the events: %d %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// awaitAck polls the acknowledgement until it is true or ackWait passes.
func (f *Forwarder) awaitAck(ctx context.Context, up Upstream, id int64) error {
	body := []byte(`{"acks":[` + strconv.FormatInt(id, 10) + `]}`)
	deadline := time.Now().Add(ackWait)
	wait := 50 * time.Millisecond
	for {
		var res struct {
			Acks map[string]bool `json:"acks"`
		}
		if err := f.post(ctx, up, "/services/collector/ack", "", body, &res); err != nil {
			return err
		}
		if res.Acks[strconv.FormatInt(id, 10)] {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w (the events were not acknowledged within %s)", ErrBusy, ackWait)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		if wait < 500*time.Millisecond {
			wait *= 2
		}
	}
}

// StatusEvent is an agent's check-in as an event in _internal (D118-11).
func StatusEvent(a *Agent, req agent.CheckinRequest, groups []string, configHash string, now time.Time) HECEvent {
	type inputBrief struct {
		ID      string `json:"id"`
		State   string `json:"state"`
		Error   string `json:"error,omitempty"`
		Note    string `json:"note,omitempty"`
		Events  int64  `json:"events"`
		Bytes   int64  `json:"bytes,omitempty"`
		Sources int    `json:"sources,omitempty"`
		Lag     int64  `json:"lag_bytes,omitempty"`
		Dropped int64  `json:"dropped,omitempty"`
	}
	st := req.Status
	var ins []inputBrief
	failed := 0
	for _, in := range st.Inputs {
		if len(ins) >= 100 {
			break
		}
		if in.State == "failed" || in.Error != "" {
			failed++
		}
		ins = append(ins, inputBrief{ID: clip(in.ID, 160), State: clip(in.State, 16), Error: clip(in.Error, 500), Note: clip(in.Note, 500), Events: in.Events,
			Bytes: in.Bytes, Sources: in.Sources, Lag: in.LagBytes, Dropped: in.Dropped})
	}
	body := map[string]any{
		"time": now.UTC().Format(time.RFC3339Nano), "agent_id": a.ID, "name": a.Name, "version": clip(req.Facts.Version, 40), "os": clip(req.Facts.OS, 16),
		"arch": clip(req.Facts.Arch, 16), "os_version": clip(req.Facts.OSVersion, 120), "uptime_s": st.UptimeS, "events_sent": st.EventsSent,
		"bytes_sent": st.BytesSent, "send_errors": st.SendErrors, "last_send_error": clip(st.LastSendErr, 500), "cpu_percent": st.CPUPercent,
		"memory_mb": st.MemoryMB, "throttled": st.Throttled, "paused": clip(st.Paused, 200), "config_error": clip(st.ConfigError, 500),
		"dropped": st.Dropped, "restarts": st.Restarts, "inputs": ins, "inputs_failed": failed, "groups": groups,
		"config_hash": configHash, "config_current": req.ConfigHash == configHash, "upgrade_state": clip(st.UpgradeState, 500),
		"config_reported": clip(req.ConfigHash, 64), "collection": clip(st.Collection, 16), "config_rolled_back": clip(st.ConfigRolledBack, 64),
	}
	if len(req.Facts.Capabilities) > 0 {
		body["capabilities"] = req.Facts.Capabilities
	}
	raw, _ := json.Marshal(body) // cannot fail: plain data
	return HECEvent{Time: float64(now.UnixMilli()) / 1000, Host: a.Name, Source: "logline-agent", Sourcetype: "logline:agent", Index: "_internal",
		Event: string(raw), Fields: map[string]any{"agent_id": a.ID}}
}
