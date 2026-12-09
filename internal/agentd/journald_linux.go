// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

func init() {
	newJournaldInput = func(spec agent.Input, e *env) (inputRunner, error) {
		path, err := exec.LookPath("journalctl")
		if err != nil {
			return nil, errors.New("journalctl is not on this host; a journald input needs systemd's journal")
		}
		in := &journaldInput{spec: spec, env: e, bin: path}
		in.state.Store("starting")
		in.note.Store("")
		return in, nil
	}
}

// journalSource is the one source a journald input has, in the positions.
const journalSource = "journal"

// journalLineMax is the longest journal record read; a longer one is
// skipped and counted.
const journalLineMax = 1 << 20

// journaldInput follows the journal with journalctl, from the cursor the
// engine last acknowledged.
type journaldInput struct {
	spec agent.Input
	env  *env
	bin  string

	state, note            atomic.Value
	events, bytes, dropped atomic.Int64

	mu     sync.Mutex
	stderr bytes.Buffer
}

// baseArgs are the filters every journalctl call carries.
func (in *journaldInput) baseArgs() []string {
	args := []string{"--output=json", "--no-pager", "--quiet"}
	for _, u := range in.spec.Units {
		args = append(args, "--unit="+u)
	}
	if in.spec.Priority != "" {
		args = append(args, "--priority="+in.spec.Priority)
	}
	return args
}

// latestCursor is the journal's newest record's cursor (with the
// filters), or "" when there is none.
func (in *journaldInput) latestCursor(ctx context.Context) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, in.bin, append(in.baseArgs(), "--lines=1", "--reverse")...) // #nosec G204 -- journalctl, found on the host's path, with the arguments the input builds, without a shell
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("journalctl: %v %s", err, tail(errOutput(err)))
	}
	line, _, _ := bytes.Cut(out, []byte{'\n'})
	if len(bytes.TrimSpace(line)) == 0 {
		return "", nil
	}
	var rec struct {
		Cursor string `json:"__CURSOR"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return "", err
	}
	return rec.Cursor, nil
}

func errOutput(err error) []byte {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.Stderr
	}
	return nil
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[len(s)-300:]
	}
	return s
}

// Run follows the journal until ctx ends or journalctl stops.
func (in *journaldInput) Run(ctx context.Context) error {
	var cursor string
	known := in.env.state.Position(in.spec.ID, journalSource, &cursor)
	args := append(in.baseArgs(), "--follow")
	switch {
	case known && cursor != "":
		args = append(args, "--after-cursor="+cursor)
	case in.spec.StartAt == "beginning":
		args = append(args, "--no-tail")
	default:
		// From the end: the newest record's cursor is the first
		// position, saved at once, so a restart before anything is
		// sent misses nothing written in between.
		c, err := in.latestCursor(ctx)
		if err != nil {
			return err
		}
		if c != "" {
			in.env.state.SetPosition(in.spec.ID, journalSource, c)
			args = append(args, "--after-cursor="+c)
		} else {
			args = append(args, "--lines=0")
		}
	}
	cmd := exec.CommandContext(ctx, in.bin, args...)                   // #nosec G204 -- journalctl, found on the host's path, with the arguments the input builds, without a shell
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} // journalctl goes with the agent
	cmd.WaitDelay = 5 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = &limitedWriter{in: in}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting journalctl: %w", err)
	}
	in.state.Store("reading")
	readErr := in.read(ctx, stdout)
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	in.mu.Lock()
	msg := tail(in.stderr.Bytes())
	in.mu.Unlock()
	if readErr != nil {
		return readErr
	}
	return fmt.Errorf("journalctl stopped: %v %s", waitErr, msg)
}

// limitedWriter keeps the last few KiB journalctl writes to its stderr.
type limitedWriter struct{ in *journaldInput }

func (w *limitedWriter) Write(p []byte) (int, error) {
	w.in.mu.Lock()
	defer w.in.mu.Unlock()
	w.in.stderr.Write(p)
	if w.in.stderr.Len() > 4096 {
		b := append([]byte(nil), w.in.stderr.Bytes()[w.in.stderr.Len()-2048:]...)
		w.in.stderr.Reset()
		w.in.stderr.Write(b)
	}
	return len(p), nil
}

// read turns journalctl's JSON lines into events.
func (in *journaldInput) read(ctx context.Context, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	n := 0
	for {
		line, err := readLine(br, journalLineMax)
		if errors.Is(err, errTooLong) {
			in.dropped.Add(1)
			in.note.Store("a journal record over 1 MiB was skipped")
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(line) == 0 {
			continue
		}
		if err := in.record(ctx, line); err != nil {
			return err
		}
		n++
		if n%256 == 0 {
			if err := in.env.gov.Pace(ctx); err != nil {
				return err
			}
		}
	}
}

var errTooLong = errors.New("line too long")

// readLine reads one line, refusing (and skipping) one longer than max.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		part, err := br.ReadSlice('\n')
		if len(buf)+len(part) > max {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			return nil, errTooLong
		}
		buf = append(buf, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return bytes.TrimSpace(buf), err
		}
		return bytes.TrimRight(buf, "\r\n"), nil
	}
}

// record is one journal record.
func (in *journaldInput) record(ctx context.Context, line []byte) error {
	var rec map[string]json.RawMessage
	if err := json.Unmarshal(line, &rec); err != nil {
		in.dropped.Add(1)
		in.note.Store("a journal record that is not JSON was skipped")
		return nil
	}
	cursor := journalString(rec["__CURSOR"])
	msg := journalString(rec["MESSAGE"])
	ev := agent.Event{Raw: msg, Input: in.spec.ID, Sourcetype: in.spec.Sourcetype, Index: in.spec.Index, Source: in.spec.Source}
	if ev.Sourcetype == "" {
		ev.Sourcetype = "journald"
	}
	if us, err := strconv.ParseInt(journalString(rec["__REALTIME_TIMESTAMP"]), 10, 64); err == nil {
		ev.Time = float64(us) / 1e6
	} else {
		ev.Time = float64(time.Now().UnixMilli()) / 1000
	}
	f := map[string]string{}
	if u := journalString(rec["_SYSTEMD_UNIT"]); u != "" {
		f["unit"] = u
		if ev.Source == "" {
			ev.Source = u
		}
	}
	if p := journalString(rec["SYSLOG_IDENTIFIER"]); p != "" {
		f["process"] = p
	} else if p := journalString(rec["_COMM"]); p != "" {
		f["process"] = p
	}
	if p := journalString(rec["_PID"]); p != "" {
		f["pid"] = p
	}
	if p := journalString(rec["PRIORITY"]); p != "" {
		f["priority"] = p
	}
	if ev.Source == "" {
		ev.Source = "journald"
	}
	if len(f) > 0 {
		ev.Fields = f
	}
	if msg == "" {
		// A record with no message still moves the cursor with the next.
		return nil
	}
	if len(ev.Raw) > agent.MaxEventBytes {
		ev.Raw = ev.Raw[:agent.MaxEventBytes]
		if ev.Fields == nil {
			ev.Fields = map[string]string{}
		}
		ev.Fields["truncated"] = "true"
	}
	if err := in.env.pipe.Emit(ctx, item{ev: ev, c: in, source: journalSource, pos: cursor}); err != nil {
		return err
	}
	in.events.Add(1)
	in.bytes.Add(int64(len(msg)))
	return nil
}

// journalString reads a journal field: a string, an array of bytes (a
// value that is not UTF-8), or an array of values (a field set more than
// once, of which the first is taken).
func journalString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []int
	if json.Unmarshal(raw, &b) == nil {
		out := make([]byte, 0, len(b))
		for _, c := range b {
			if c >= 0 && c < 256 {
				out = append(out, byte(c))
			}
		}
		return strings.ToValidUTF8(string(out), "�")
	}
	var many []json.RawMessage
	if json.Unmarshal(raw, &many) == nil && len(many) > 0 {
		return journalString(many[0])
	}
	return ""
}

// Commit records the acknowledged cursor.
func (in *journaldInput) Commit(source string, pos any) {
	if c, ok := pos.(string); ok && c != "" {
		in.env.state.SetPosition(in.spec.ID, journalSource, c)
	}
}

// Status is the input's state.
func (in *journaldInput) Status() agent.InputStatus {
	st, _ := in.state.Load().(string)
	note, _ := in.note.Load().(string)
	return agent.InputStatus{ID: in.spec.ID, Type: in.spec.Type, State: st, Sources: 1, Events: in.events.Load(), Bytes: in.bytes.Load(), Dropped: in.dropped.Load(), Note: note}
}
